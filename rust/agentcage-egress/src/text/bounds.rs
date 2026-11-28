//! The bounds every whole-buffer decode of a message body runs under.
//!
//! A decoded copy of a compressed body is bounded twice, as the body
//! itself is when the transport buffers it: by the per-body cap
//! (`egress.max_body_bytes`, [`TransportSettings::max_body`]) and by the
//! process-wide body budget (`egress.body_budget_bytes`,
//! [`BodyBudget`]). [`DecodeBounds`] carries both to the places that
//! decode (the pipeline, the injector's redaction and injection), and
//! charges the copy to the budget *while* it is decoded: each growth of
//! the output is reserved before it is allocated, so a body that
//! inflates past the cap, or past what the budget has left, stops there.
//!
//! Until the proxy is bound (unit tests, tools) there is no budget and
//! the cap is [`DEFAULT_MAX_BODY`].

use std::borrow::Cow;
use std::sync::{Arc, OnceLock};

use arc_swap::ArcSwap;

use super::{DecodeError, OutputLimit, Strictness, decoded_body_with};
use crate::message::Headers;
use crate::proxy::{BodyBudget, DEFAULT_MAX_BODY, Reservation, TransportSettings};

/// A shared handle on the per-body cap and the body budget.
#[derive(Clone, Debug, Default)]
pub struct DecodeBounds {
    inner: Arc<Inner>,
}

#[derive(Debug, Default)]
struct Inner {
    settings: OnceLock<Arc<ArcSwap<TransportSettings>>>,
    budget: OnceLock<Arc<BodyBudget>>,
}

/// A body with its Content-Encoding removed, and what its decoded copy
/// holds on the body budget (released when this drops).
#[derive(Debug)]
pub struct Decoded<'a> {
    /// The body: borrowed when it had no Content-Encoding.
    pub body: Cow<'a, [u8]>,
    /// The decoded copy's reservation; `None` without a copy or a
    /// budget.
    pub reservation: Option<Reservation>,
}

impl DecodeBounds {
    /// Follow the bound proxy's settings (the per-body cap, which a
    /// reload may change). Once; a second call is ignored.
    pub fn bind_settings(&self, settings: &Arc<ArcSwap<TransportSettings>>) {
        let _ = self.inner.settings.set(Arc::clone(settings));
    }

    /// Account decoded copies on `budget`. Once; a second call is
    /// ignored.
    pub fn bind_budget(&self, budget: &Arc<BodyBudget>) {
        let _ = self.inner.budget.set(Arc::clone(budget));
    }

    /// The most a decoded body may be: the transport's per-body cap.
    #[must_use]
    pub fn max_body(&self) -> usize {
        self.inner
            .settings
            .get()
            .map_or(DEFAULT_MAX_BODY, |s| s.load().max_body)
    }

    /// The body budget's limit, when there is a budget.
    #[must_use]
    pub fn budget_limit(&self) -> Option<usize> {
        self.inner.budget.get().map(|b| b.limit())
    }

    fn reservation(&self) -> Option<Reservation> {
        self.inner.budget.get().map(Reservation::new)
    }

    /// One attempt: decode to at most `max` bytes, growing `held` (when
    /// there is a budget) without waiting.
    fn attempt<'a>(
        headers: &Headers,
        raw: &'a [u8],
        strictness: Strictness,
        max: usize,
        held: Option<&mut Reservation>,
    ) -> Result<Cow<'a, [u8]>, DecodeError> {
        match held {
            Some(held) => {
                let mut charge = |total: usize| held.try_grow_to(total);
                let limit = OutputLimit::charged(max, &mut charge);
                decoded_body_with(headers, raw, strictness, limit)
            }
            None => decoded_body_with(headers, raw, strictness, OutputLimit::new(max)),
        }
    }

    /// What a finished decode keeps holding: the copy's capacity (the
    /// decoder's own buffers are gone), nothing for a borrowed body.
    fn settle(body: Cow<'_, [u8]>, mut held: Option<Reservation>) -> Decoded<'_> {
        match &body {
            Cow::Owned(copy) => {
                if let Some(held) = &mut held {
                    held.shrink_to(copy.capacity());
                }
            }
            Cow::Borrowed(_) => held = None,
        }
        Decoded {
            body,
            reservation: held,
        }
    }

    /// The body with its Content-Encoding removed leniently (a body an
    /// upstream sent), to at most [`DecodeBounds::max_body`] bytes, the
    /// copy reserved on the budget as it grows. Never waits: a full
    /// budget refuses at once.
    ///
    /// # Errors
    ///
    /// As [`decoded_body`](super::decoded_body).
    pub fn decode<'a>(&self, headers: &Headers, raw: &'a [u8]) -> Result<Decoded<'a>, DecodeError> {
        self.decode_with(headers, raw, Strictness::Lenient)
    }

    /// [`DecodeBounds::decode`] with the strictness named:
    /// [`Strictness::Strict`] for a body the cage sends.
    ///
    /// # Errors
    ///
    /// As [`decoded_body_with`].
    pub fn decode_with<'a>(
        &self,
        headers: &Headers,
        raw: &'a [u8],
        strictness: Strictness,
    ) -> Result<Decoded<'a>, DecodeError> {
        let mut held = self.reservation();
        let body = Self::attempt(headers, raw, strictness, self.max_body(), held.as_mut())?;
        Ok(Self::settle(body, held))
    }

    /// [`DecodeBounds::decode`], waiting (the budget's bounded wait) for
    /// other flows to release bytes when the budget is full, as a
    /// buffered body does.
    ///
    /// A decode the budget refuses is started again once the bytes it
    /// asked for are held; the output grows by a quarter at a time, so
    /// the restarts are few and only happen under a full budget.
    ///
    /// # Errors
    ///
    /// As [`decoded_body_with`]; [`DecodeError::OverBudget`] once the
    /// wait has run out.
    pub async fn decode_waiting<'a>(
        &self,
        headers: &Headers,
        raw: &'a [u8],
        strictness: Strictness,
    ) -> Result<Decoded<'a>, DecodeError> {
        let max = self.max_body();
        let mut held = self.reservation();
        loop {
            match Self::attempt(headers, raw, strictness, max, held.as_mut()) {
                Err(DecodeError::OverBudget { needed }) => {
                    let granted = match held.as_mut() {
                        Some(held) => held.grow_to(needed).await,
                        None => false,
                    };
                    if !granted {
                        return Err(DecodeError::OverBudget { needed });
                    }
                }
                Ok(body) => return Ok(Self::settle(body, held)),
                Err(e) => return Err(e),
            }
        }
    }

    /// [`DecodeBounds::decode`], or `raw` itself when it cannot be
    /// decoded (the lenient view capture records): also when it is over
    /// the cap or the budget has no room for it.
    #[must_use]
    pub fn decode_lenient<'a>(&self, headers: &Headers, raw: &'a [u8]) -> Decoded<'a> {
        self.decode(headers, raw).unwrap_or(Decoded {
            body: Cow::Borrowed(raw),
            reservation: None,
        })
    }
}

#[cfg(test)]
mod tests {
    use std::io::Write as _;
    use std::time::Duration;

    use super::*;

    const MIB: usize = 1024 * 1024;

    fn gzip(payload: &[u8]) -> Vec<u8> {
        let mut e = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::best());
        e.write_all(payload).unwrap();
        e.finish().unwrap()
    }

    fn gzip_headers() -> Headers {
        let mut headers = Headers::new();
        headers.add("Content-Encoding", "gzip");
        headers
    }

    fn bounds(max_body: usize, budget: &Arc<BodyBudget>) -> DecodeBounds {
        let bounds = DecodeBounds::default();
        bounds.bind_settings(&Arc::new(ArcSwap::from_pointee(TransportSettings {
            max_body,
            ..TransportSettings::default()
        })));
        bounds.bind_budget(budget);
        bounds
    }

    #[test]
    fn unbound_bounds_use_the_default_cap_and_no_budget() {
        let bounds = DecodeBounds::default();
        assert_eq!(bounds.max_body(), DEFAULT_MAX_BODY);
        assert_eq!(bounds.budget_limit(), None);
        let body = gzip(b"hello");
        let decoded = bounds.decode(&gzip_headers(), &body).unwrap();
        assert_eq!(decoded.body.as_ref(), b"hello");
        assert!(decoded.reservation.is_none());
    }

    #[test]
    fn a_decoded_copy_is_held_on_the_budget_until_it_drops() {
        let budget = BodyBudget::new(64 * MIB);
        let bounds = bounds(16 * MIB, &budget);
        let body = gzip(&vec![b'a'; 4 * MIB]);
        let decoded = bounds.decode(&gzip_headers(), &body).unwrap();
        assert_eq!(decoded.body.len(), 4 * MIB);
        assert!(budget.used() >= 4 * MIB, "{}", budget.used());
        assert!(budget.used() <= 6 * MIB, "{}", budget.used());
        drop(decoded);
        assert_eq!(budget.used(), 0);
        // A body without a Content-Encoding is borrowed and holds nothing.
        let plain = bounds.decode(&Headers::new(), &body).unwrap();
        assert!(matches!(plain.body, Cow::Borrowed(_)));
        assert_eq!(budget.used(), 0);
    }

    #[test]
    fn a_body_over_the_cap_stops_there_and_releases_what_it_held() {
        let budget = BodyBudget::new(64 * MIB);
        let bounds = bounds(2 * MIB, &budget);
        let bomb = gzip(&vec![0u8; 48 * MIB]);
        assert!(bomb.len() < 64 * 1024, "{}", bomb.len());
        assert_eq!(
            bounds.decode(&gzip_headers(), &bomb).unwrap_err(),
            DecodeError::TooLarge { limit: 2 * MIB }
        );
        assert_eq!(budget.used(), 0);
        // Leniently, it is the body as it arrived.
        let lenient = bounds.decode_lenient(&gzip_headers(), &bomb);
        assert_eq!(lenient.body.as_ref(), bomb.as_slice());
        assert_eq!(budget.used(), 0);
    }

    #[tokio::test]
    async fn a_full_budget_refuses_the_copy_after_the_bounded_wait() {
        let budget = BodyBudget::with_wait(8 * MIB, Duration::from_millis(30));
        let bounds = bounds(64 * MIB, &budget);
        let mut other = Reservation::new(&budget);
        assert!(other.try_grow_to(6 * MIB));
        let body = gzip(&vec![b'a'; 4 * MIB]);
        // Without waiting: refused at once.
        assert!(matches!(
            bounds.decode(&gzip_headers(), &body),
            Err(DecodeError::OverBudget { .. })
        ));
        let started = std::time::Instant::now();
        assert!(matches!(
            bounds
                .decode_waiting(&gzip_headers(), &body, Strictness::Lenient)
                .await,
            Err(DecodeError::OverBudget { .. })
        ));
        assert!(started.elapsed() >= Duration::from_millis(30));
        assert_eq!(budget.used(), 6 * MIB);
    }

    #[tokio::test]
    async fn a_waiting_decode_finishes_once_room_is_released() {
        let budget = BodyBudget::with_wait(8 * MIB, Duration::from_secs(5));
        let bounds = bounds(64 * MIB, &budget);
        let mut other = Reservation::new(&budget);
        assert!(other.try_grow_to(6 * MIB));
        let body = gzip(&vec![b'a'; 4 * MIB]);
        let waiter = tokio::spawn(async move {
            let headers = gzip_headers();
            let decoded = bounds
                .decode_waiting(&headers, &body, Strictness::Strict)
                .await;
            decoded.map(|d| d.body.len())
        });
        tokio::time::sleep(Duration::from_millis(50)).await;
        drop(other);
        assert_eq!(waiter.await.unwrap(), Ok(4 * MIB));
        assert_eq!(budget.used(), 0);
    }
}
