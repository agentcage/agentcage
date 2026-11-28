//! Secret injection and redaction: placeholder → real value on the way
//! out for hosts in `inject_to`, real value → placeholder everywhere a
//! record is kept, Basic-auth aware, in literal and encoded forms.
//!
//! The cage only ever holds placeholders (`agentcage:secret:<ENV>:<hex>`).
//! On a request to a host a rule's `inject_to` covers, the placeholder is
//! swapped for the rule's real value, or for the value its transform
//! derives (a minted access token). Strict mode, the default, only touches
//! credential-bearing headers (see [`AUTH_HEADER_KEYWORDS`]; or a name
//! listed in `inject_headers`), including inside `Authorization: Basic`;
//! `inject_body: true` also rewrites the URL's path and query (never its
//! scheme, host or port: a placeholder there fails the request), every
//! other header and the body. Neither mode writes into a
//! header the upstream stores or derives a reply from (object metadata,
//! the WebSocket handshake, …: [`is_content_header`]) unless
//! `inject_headers` names it, and nothing is injected into a request that
//! leaves in cleartext (`http://`, `ws://`) unless the rule sets
//! `allow_plain_http: true`; the placeholder then goes out as it came and
//! the request is flagged.
//!
//! The other direction is redaction: every real value, and every token a
//! transform minted that may still be live, is swapped back to its
//! placeholder in responses, in what capture stores, in WebSocket frames
//! and in every audit record. Redaction also matches each secret's
//! *encoded* forms — percent-encoded (either hex case, `+` for a space),
//! JSON-escaped, HTML-escaped, and inside a standard or URL-safe base64
//! blob at any byte offset, also one wrapped over several lines — and
//! writes the placeholder in the same encoding, so a server echoing a URL
//! or a header in an error body cannot carry the value back to the cage
//! (see [`SecretForms`]). A value too short for its base64 forms to be
//! matched is still redacted inside the `Authorization: Basic` credentials
//! it was injected into, which the injector remembers. A response's
//! HTTP/1 reason phrase is redacted like a header value.
//!
//! Before anything is mutated, [`Injector::check_injection_policy`] blocks
//! a request that carries a real value (in any of those forms) to a host
//! outside its rule's `inject_to`, and flags a placeholder sent where it
//! will not be injected.
//!
//! Headers are read the way the pipeline's multidict reads them: one value
//! per distinct name, duplicates folded with `", "`; writing a header
//! collapses its duplicates into that one folded value at the first
//! occurrence's position. Bodies are read with their Content-Encoding
//! removed; a body that was rewritten is sent identity-encoded, with
//! `Content-Encoding` dropped and `Content-Length` fixed. An unmodified
//! body is forwarded byte for byte.

use std::borrow::Cow;
use std::collections::HashMap;
use std::sync::{Arc, Mutex, PoisonError, RwLock};

use memchr::memmem;
use regex::bytes::{Captures, Regex};

use crate::config::{self, Mapping, Value};
use crate::inspect::{Action, Severity, Verdict};
use crate::json::Json;
use crate::message::{Headers, Request, Response};
use crate::text::bounds::DecodeBounds;
use crate::text::{DecodeError, Strictness};
use crate::transforms::{Transform, TransformError};

pub mod stream;

pub use stream::{StreamRedactError, StreamRedactor};

/// The keywords that make a header credential-bearing under strict
/// injection.
///
/// The header's name is lower-cased and split on `-` and `_`; it is
/// credential-bearing when one of its words equals or ends with a keyword
/// (`x-api-key`, `apikey`, `private-token`, `x-auth-token`, `x-authtoken`,
/// `ocp-apim-subscription-key`, …) or is one of [`AUTH_HEADER_WORDS`]
/// (`Authorization`, `Proxy-Authorization`), and the name is not a content
/// header ([`is_content_header`]). A keyword in the middle of a word does
/// not count (`x-keyboard-layout`, `www-authenticate`). Headers without a
/// keyword (Honeycomb's `x-honeycomb-team`) go in a rule's
/// `inject_headers`.
///
/// The cage chooses the header its placeholder sits in, so this match is
/// what keeps the real value out of the headers a server treats as data.
pub const AUTH_HEADER_KEYWORDS: [&str; 3] = ["auth", "key", "token"];

/// Whole words that make a header credential-bearing without ending in
/// one of [`AUTH_HEADER_KEYWORDS`].
pub const AUTH_HEADER_WORDS: [&str; 2] = ["authorization", "authentication"];

/// Words that mark a header as content wherever they appear in its name:
/// user metadata the upstream stores with an object and serves back to
/// whoever can read it (`x-goog-meta-*`, `x-amz-meta-*`, `x-ms-meta-*`,
/// `x-oss-meta-*`, `x-object-meta-*`, any `…-meta-…`), and idempotency
/// keys (`Idempotency-Key`), which are request identifiers.
const CONTENT_HEADER_WORDS: [&str; 2] = ["meta", "idempotency"];

/// Name prefixes of content headers: the WebSocket handshake (the server
/// answers `Sec-WebSocket-Key` with a SHA-1 of it, an offline hash of the
/// secret, and echoes `Sec-WebSocket-Protocol`), Cloud Storage's custom
/// audit-log fields and Backblaze B2's file info.
const CONTENT_HEADER_PREFIXES: [&str; 3] = ["sec-websocket-", "x-goog-custom-audit-", "x-bz-info-"];

/// A header name as the match reads it: lower-cased, `_` as `-` (gateways
/// that fold the two treat `x_amz_meta_key` as `x-amz-meta-key`).
fn header_match_name(name: &str) -> String {
    name.to_ascii_lowercase().replace('_', "-")
}

/// Whether `name` is a header whose value the upstream stores, echoes or
/// derives a reply from rather than checks as a credential. Injection
/// never writes into one, in strict mode or with `inject_body`, unless
/// the rule's `inject_headers` names it exactly.
#[must_use]
pub fn is_content_header(name: &str) -> bool {
    let n = header_match_name(name);
    CONTENT_HEADER_PREFIXES.iter().any(|p| n.starts_with(p))
        || n.split('-').any(|w| CONTENT_HEADER_WORDS.contains(&w))
}

/// Whether `name` is credential-bearing by the keyword match alone (see
/// [`AUTH_HEADER_KEYWORDS`]); content headers are not.
#[must_use]
pub fn is_credential_header(name: &str) -> bool {
    let n = header_match_name(name);
    !is_content_header(&n)
        && n.split('-').any(|w| {
            AUTH_HEADER_WORDS.contains(&w) || AUTH_HEADER_KEYWORDS.iter().any(|kw| w.ends_with(kw))
        })
}

/// The inspector name injection-policy verdicts carry.
pub const INSPECTOR_NAME: &str = "secret-injector";

// ── Errors ───────────────────────────────────────────────

/// Why a request could not be injected or redacted. The pipeline fails
/// closed on either (plan D1).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum InjectError {
    /// The body's Content-Encoding could not be removed.
    Body(DecodeError),
    /// Rewriting the URL produced one that does not parse.
    Url(String),
    /// Injecting into the URL would have changed where the request goes
    /// (its scheme, host or port).
    Retarget(String),
}

impl std::fmt::Display for InjectError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Body(e) => write!(f, "{e}"),
            Self::Url(e) => write!(f, "invalid URL after rewrite: {e}"),
            Self::Retarget(e) => write!(
                f,
                "injecting into the URL would change the request's destination: {e}"
            ),
        }
    }
}

impl std::error::Error for InjectError {}

impl From<DecodeError> for InjectError {
    fn from(e: DecodeError) -> Self {
        Self::Body(e)
    }
}

// ── Base64 ───────────────────────────────────────────────

/// Standard base64, padded.
#[must_use]
pub(crate) fn b64_encode_std(data: &[u8]) -> String {
    use base64::Engine as _;
    base64::engine::general_purpose::STANDARD.encode(data)
}

fn b64_value(c: u8) -> Option<u32> {
    Some(u32::from(match c {
        b'A'..=b'Z' => c - b'A',
        b'a'..=b'z' => c - b'a' + 26,
        b'0'..=b'9' => c - b'0' + 52,
        b'+' => 62,
        b'/' => 63,
        _ => return None,
    }))
}

/// `base64.b64decode(data, validate=True)`: the standard alphabet only,
/// exactly the padding the length needs, nothing after it; stray low bits
/// in the last character are ignored.
#[must_use]
pub(crate) fn b64_decode_strict(data: &[u8]) -> Option<Vec<u8>> {
    let pads = data.iter().rev().take_while(|&&c| c == b'=').count();
    let body = &data[..data.len() - pads];
    let needed = match body.len() % 4 {
        0 => 0,
        1 => return None,
        2 => 2,
        _ => 1,
    };
    if pads != needed {
        return None;
    }
    let mut out = Vec::with_capacity(body.len() * 3 / 4);
    let (mut acc, mut bits) = (0u32, 0u32);
    for &c in body {
        acc = (acc << 6) | b64_value(c)?;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            #[allow(clippy::cast_possible_truncation)]
            out.push((acc >> bits) as u8);
            acc &= (1 << bits) - 1;
        }
    }
    Some(out)
}

/// [`b64_decode_strict`] for text.
#[must_use]
pub(crate) fn b64_decode_std(text: &str) -> Option<Vec<u8>> {
    b64_decode_strict(text.as_bytes())
}

fn std_to_url(data: &mut [u8]) {
    for b in data {
        match *b {
            b'+' => *b = b'-',
            b'/' => *b = b'_',
            _ => {}
        }
    }
}

fn url_to_std(data: &mut [u8]) {
    for b in data {
        match *b {
            b'-' => *b = b'+',
            b'_' => *b = b'/',
            _ => {}
        }
    }
}

// ── Byte helpers ─────────────────────────────────────────

fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    memmem::find(haystack, needle).is_some()
}

/// `haystack.replace(needle, with)`: every non-overlapping occurrence,
/// left to right. `needle` is never empty here.
fn replace_all(haystack: &[u8], needle: &[u8], with: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(haystack.len());
    let mut last = 0;
    for i in memmem::find_iter(haystack, needle) {
        if i < last {
            continue;
        }
        out.extend_from_slice(&haystack[last..i]);
        out.extend_from_slice(with);
        last = i + needle.len();
    }
    out.extend_from_slice(&haystack[last..]);
    out
}

/// The distinct header names (first spelling, first-seen order) with their
/// folded values: what iterating the multidict's keys / values gives.
fn header_items(headers: &Headers) -> Vec<(Vec<u8>, Vec<u8>)> {
    let mut out: Vec<(Vec<u8>, Vec<u8>)> = Vec::new();
    for (k, v) in &headers.0 {
        if let Some((_, folded)) = out
            .iter_mut()
            .find(|(name, _)| name.eq_ignore_ascii_case(k))
        {
            folded.extend_from_slice(b", ");
            folded.extend_from_slice(v);
        } else {
            out.push((k.clone(), v.clone()));
        }
    }
    out
}

/// `headers[name] = value` by raw name: the first occurrence keeps its
/// position and spelling, the others are dropped.
fn set_header(headers: &mut Headers, name: &[u8], value: Vec<u8>) {
    let mut value = Some(value);
    headers.0.retain_mut(|(k, v)| {
        if !k.eq_ignore_ascii_case(name) {
            return true;
        }
        match value.take() {
            Some(new) => {
                *v = new;
                true
            }
            None => false,
        }
    });
    if let Some(new) = value {
        headers.0.push((name.to_vec(), new));
    }
}

/// Store a rewritten body: identity-encoded, `Content-Encoding` removed,
/// `Content-Length` fixed (left alone under `Transfer-Encoding`).
fn store_body(headers: &mut Headers, body: &mut Vec<u8>, new: Vec<u8>) {
    headers.remove("content-encoding");
    if !headers.contains("transfer-encoding") {
        headers.set("content-length", new.len().to_string());
    }
    *body = new;
}

/// A message body read lazily (decoding only when a check reaches it, as
/// the replaced implementation did) and written back once.
struct LazyBody {
    /// The decoded (or rewritten) body, when it differs from the raw one.
    decoded: Option<Vec<u8>>,
    /// The raw body needs no decoding: read it in place rather than copy
    /// it (a full copy of every body on every pass otherwise).
    identity: bool,
    modified: bool,
    /// How the body is decoded: strictly for a request (it must be all
    /// the upstream will decode), leniently for a response.
    strictness: Strictness,
    /// What bounds the decode: the per-body cap and the body budget.
    bounds: DecodeBounds,
    /// The decoded copy's hold on the body budget, while this lives.
    held: Option<crate::proxy::Reservation>,
}

impl LazyBody {
    /// The body of a request, not read yet, decoded (if it is) within
    /// `bounds`.
    fn request(bounds: &DecodeBounds) -> Self {
        Self::unread(Strictness::Strict, bounds.clone())
    }

    /// The body of a response, not read yet, decoded (if it is) within
    /// `bounds`.
    fn response(bounds: &DecodeBounds) -> Self {
        Self::unread(Strictness::Lenient, bounds.clone())
    }

    fn unread(strictness: Strictness, bounds: DecodeBounds) -> Self {
        Self {
            decoded: None,
            identity: false,
            modified: false,
            strictness,
            bounds,
            held: None,
        }
    }

    fn get<'s>(&'s mut self, headers: &Headers, raw: &'s [u8]) -> Result<&'s [u8], DecodeError> {
        if self.decoded.is_none() && !self.identity {
            let decoded = self.bounds.decode_with(headers, raw, self.strictness)?;
            match decoded.body {
                Cow::Borrowed(_) => self.identity = true,
                Cow::Owned(v) => {
                    self.decoded = Some(v);
                    self.held = decoded.reservation;
                }
            }
        }
        Ok(self.decoded.as_deref().unwrap_or(raw))
    }

    fn set(&mut self, new: Vec<u8>) {
        self.decoded = Some(new);
        self.modified = true;
    }

    /// A body already decoded by the caller: `Some(decoded)`, or `None`
    /// for one without a Content-Encoding (read in place).
    fn predecoded(decoded: Option<Vec<u8>>) -> Self {
        Self {
            identity: decoded.is_none(),
            decoded,
            ..Self::unread(Strictness::Lenient, DecodeBounds::default())
        }
    }

    fn finish(self, headers: &mut Headers, body: &mut Vec<u8>) {
        let _ = self.finish_keep(headers, body);
    }

    /// [`LazyBody::finish`], handing back the decoded body when it was
    /// not rewritten (and so still differs from the raw one).
    fn finish_keep(self, headers: &mut Headers, body: &mut Vec<u8>) -> Option<Vec<u8>> {
        if self.modified {
            store_body(headers, body, self.decoded.unwrap_or_default());
            None
        } else {
            self.decoded
        }
    }
}

// ── Basic auth ───────────────────────────────────────────

/// Rewrite `find` → `replace` inside an HTTP Basic credential.
///
/// A literal match cannot reach a placeholder (or a secret) inside
/// `Authorization: Basic base64("user:<secret>")`, which is how git over
/// HTTPS sends its token. The credential is decoded (strict base64, then
/// UTF-8), substituted and re-encoded; the scheme's spelling is kept.
/// `None` when the value is not Basic, does not decode, or does not hold
/// `find`.
#[must_use]
pub fn rewrite_basic_auth(value: &[u8], find: &[u8], replace: &[u8]) -> Option<Vec<u8>> {
    let space = memchr::memchr(b' ', value)?;
    let (scheme, rest) = (&value[..space], &value[space + 1..]);
    if !scheme.eq_ignore_ascii_case(b"basic") {
        return None;
    }
    let rest = std::str::from_utf8(rest).ok()?;
    let decoded = b64_decode_std(rest.trim_matches(crate::text::is_strip_space))?;
    std::str::from_utf8(&decoded).ok()?;
    if !contains(&decoded, find) {
        return None;
    }
    let mut out = scheme.to_vec();
    out.push(b' ');
    out.extend_from_slice(b64_encode_std(&replace_all(&decoded, find, replace)).as_bytes());
    Some(out)
}

/// The decoded credential (`user:password`) of an HTTP Basic header
/// value, read as [`rewrite_basic_auth`] reads it; `None` when the value
/// is not Basic or does not decode to text.
fn basic_credential(value: &[u8]) -> Option<String> {
    let space = memchr::memchr(b' ', value)?;
    if !value[..space].eq_ignore_ascii_case(b"basic") {
        return None;
    }
    let rest = std::str::from_utf8(&value[space + 1..]).ok()?;
    let decoded = b64_decode_std(rest.trim_matches(crate::text::is_strip_space))?;
    String::from_utf8(decoded).ok()
}

// ── Encoded forms of a secret ────────────────────────────

/// Characters no common encoder escapes (RFC 3986 unreserved minus `~`,
/// which form encoding does escape): matched only literally.
fn unescaped(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_')
}

/// Shortest value whose base64 forms are matched: its cores are at least
/// 10 characters, too long to turn up by chance.
///
/// A shorter value is not matched inside arbitrary base64 (its cores
/// would be found in unrelated base64 and binary-as-text data, and the
/// blob around each hit decoded). The one base64 form such a value is
/// known to take is the `Authorization: Basic` credential it was injected
/// into; those credentials are remembered ([`Rule::basic_credentials`])
/// and matched as a whole, `user:value`, which is subject to this same
/// minimum.
const B64_MIN_BYTES: usize = 8;

/// The Basic credentials remembered per rule (the most recently sent).
const BASIC_REMEMBERED: usize = 32;

fn b64_std_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'+' || b == b'/'
}

fn b64_url_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'-' || b == b'_'
}

/// A regex for `number` in `width` hex digits, either case.
fn hex_class(number: u32, width: usize) -> String {
    format!("{number:0width$X}")
        .chars()
        .map(|d| {
            if d.is_ascii_alphabetic() {
                format!("[{d}{}]", d.to_ascii_lowercase())
            } else {
                d.to_string()
            }
        })
        .collect()
}

/// The regex for one character of a secret, every way it may be spelled,
/// and whether it has a spelling besides the literal.
///
/// Every byte may be spelled `%XX` (either hex case), not only the bytes a
/// common encoder would escape: percent-encoding a value's unreserved
/// bytes (`A-Za-z0-9-._`) still decodes to the secret, so the literal-only
/// spelling is not enough. Bytes that have further spellings also keep
/// their `+`, `\uXXXX` and short escapes, and their HTML character
/// references: decimal (`&#43;`), hex (`&#x2B;`, either case) and, for
/// `& < > " '`, named.
fn char_pattern(ch: char) -> (String, bool) {
    let mut buf = [0u8; 4];
    let raw = ch.encode_utf8(&mut buf).as_bytes();
    let literal = regex::escape(ch.encode_utf8(&mut [0u8; 4]));
    let percent = raw.iter().fold(String::new(), |mut out, &b| {
        out.push('%');
        out.push_str(&hex_class(u32::from(b), 2));
        out
    });
    if raw.len() == 1 && unescaped(raw[0]) {
        // Anything but the literal begins with `%`, so a run of these
        // bytes still serves as a prefilter anchor: a match either spells
        // the run literally or contains a `%`.
        return (format!("(?:{literal}|{percent})"), true);
    }
    let mut alts = vec![literal, percent];
    if ch == ' ' {
        alts.push(r"\+".into());
    }
    let mut units = [0u16; 2];
    alts.push(
        ch.encode_utf16(&mut units)
            .iter()
            .fold(String::new(), |mut out, &u| {
                out.push_str(r"\\u");
                out.push_str(&hex_class(u32::from(u), 4));
                out
            }),
    );
    let short = match ch {
        '"' => Some(r#"\""#),
        '\\' => Some(r"\\"),
        '/' => Some(r"\/"),
        '\u{8}' => Some(r"\b"),
        '\u{c}' => Some(r"\f"),
        '\n' => Some(r"\n"),
        '\r' => Some(r"\r"),
        '\t' => Some(r"\t"),
        _ => None,
    };
    if let Some(short) = short {
        alts.push(regex::escape(short));
    }
    let code = u32::from(ch);
    alts.push(format!("&#0*{code};"));
    alts.push(format!("&#[xX]0*{};", hex_class(code, 1)));
    let named = match ch {
        '&' => Some("&amp;"),
        '<' => Some("&lt;"),
        '>' => Some("&gt;"),
        '"' => Some("&quot;"),
        '\'' => Some("&apos;"),
        _ => None,
    };
    if let Some(named) = named {
        alts.push(named.into());
    }
    (format!("(?:{})", alts.join("|")), true)
}

/// The base64 characters fixed by `raw` alone at each of the three byte
/// alignments, in the standard and the URL-safe alphabet.
fn base64_cores(raw: &[u8]) -> Vec<Vec<u8>> {
    let mut cores: Vec<Vec<u8>> = Vec::new();
    for shift in 0..3usize {
        let mut padded = vec![0u8; shift];
        padded.extend_from_slice(raw);
        let enc = b64_encode_std(&padded).into_bytes();
        let start = (8 * shift).div_ceil(6);
        let end = 8 * (shift + raw.len()) / 6;
        let core = enc[start..end].to_vec();
        let mut url = core.clone();
        std_to_url(&mut url);
        for c in [core, url] {
            if !cores.contains(&c) {
                cores.push(c);
            }
        }
    }
    cores
}

/// `blob` (base64 characters, no padding) re-encoded with `raw` in its
/// decoded bytes replaced by `ph_raw`; `None` when it does not decode to
/// bytes holding `raw`. Up to three leading characters that are not part
/// of the blob are tolerated (kept as they are).
fn replace_in_base64(
    blob: &[u8],
    raw: &[u8],
    ph_raw: &[u8],
    urlsafe: bool,
    padded: bool,
) -> Option<Vec<u8>> {
    for off in 0..4 {
        let mut body = blob.get(off..).unwrap_or_default();
        let mut tail: &[u8] = b"";
        if body.len() % 4 == 1 {
            tail = &body[body.len() - 1..];
            body = &body[..body.len() - 1];
        }
        let mut std = body.to_vec();
        if urlsafe {
            url_to_std(&mut std);
        }
        std.resize(std.len() + (4 - std.len() % 4) % 4, b'=');
        let Some(decoded) = b64_decode_strict(&std) else {
            continue;
        };
        if !contains(&decoded, raw) {
            continue;
        }
        let mut enc = b64_encode_std(&replace_all(&decoded, raw, ph_raw)).into_bytes();
        if urlsafe {
            std_to_url(&mut enc);
        }
        if !padded {
            while enc.last() == Some(&b'=') {
                enc.pop();
            }
        }
        let mut out = blob[..off.min(blob.len())].to_vec();
        out.extend_from_slice(&enc);
        out.extend_from_slice(tail);
        return Some(out);
    }
    None
}

/// `data` with every base64 blob that contains `core` and decodes to
/// bytes holding `raw` re-encoded with `ph_raw` in its place, and how
/// many were.
fn rewrite_base64(mut data: Vec<u8>, core: &[u8], raw: &[u8], ph_raw: &[u8]) -> (Vec<u8>, usize) {
    let mut count = 0;
    let mut pos = 0;
    while let Some(found) = data.get(pos..).and_then(|rest| memmem::find(rest, core)) {
        let i = pos + found;
        pos = i + 1;
        for (is_char, urlsafe) in [
            (b64_std_char as fn(u8) -> bool, false),
            (b64_url_char, true),
        ] {
            let mut start = i;
            while start > 0 && is_char(data[start - 1]) {
                start -= 1;
            }
            let mut end = i + core.len();
            while end < data.len() && is_char(data[end]) {
                end += 1;
            }
            let mut pad_end = end;
            while pad_end < data.len() && pad_end - end < 2 && data[pad_end] == b'=' {
                pad_end += 1;
            }
            // Re-encoded padded if the blob was, and when it needed no
            // padding (a multiple of four characters): standard base64 is
            // padded (`Authorization: Basic`), URL-safe usually not (JWT).
            let padded = pad_end > end || (!urlsafe && (end - start).is_multiple_of(4));
            if let Some(new) = replace_in_base64(&data[start..end], raw, ph_raw, urlsafe, padded) {
                let mut out = data[..start].to_vec();
                out.extend_from_slice(&new);
                out.extend_from_slice(&data[pad_end..]);
                pos = start + new.len();
                data = out;
                count += 1;
                break;
            }
        }
    }
    (data, count)
}

// ── Line-wrapped base64 ──────────────────────────────────

/// Fewest standard-alphabet base64 characters directly before a line
/// break for the break to count as base64 line wrapping. Encoders wrap at
/// 60, 64 or 76 columns; a shorter run before a newline is ordinary text.
pub(crate) const WRAP_MIN_LINE: usize = 16;

/// The most bytes of wrapped lines joined into one blob. A longer wrapped
/// blob is handled in pieces of this size, so a streamed one is never
/// held back whole.
pub(crate) const WRAP_MAX: usize = 8 * 1024 * 1024;

/// Two byte strings read as one: a stream's held tail and its next chunk,
/// or a whole body and nothing.
#[derive(Clone, Copy)]
pub(crate) struct Joined<'a>(pub(crate) &'a [u8], pub(crate) &'a [u8]);

impl Joined<'_> {
    pub(crate) fn len(&self) -> usize {
        self.0.len() + self.1.len()
    }

    pub(crate) fn get(&self, i: usize) -> Option<u8> {
        match i.checked_sub(self.0.len()) {
            None => self.0.get(i).copied(),
            Some(j) => self.1.get(j).copied(),
        }
    }

    /// The first `\n` or backslash at or after `from`.
    fn find_break(&self, from: usize) -> Option<usize> {
        let split = self.0.len();
        if from < split
            && let Some(i) = memchr::memchr2(b'\n', b'\\', &self.0[from..])
        {
            return Some(from + i);
        }
        let from = from.max(split) - split;
        memchr::memchr2(b'\n', b'\\', self.1.get(from..)?).map(|i| split + from + i)
    }
}

/// One line break inside a wrapped base64 blob.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Bridge {
    /// Where the base64 line before the break starts.
    line_start: usize,
    /// The break itself: `start..end`.
    pub(crate) start: usize,
    pub(crate) end: usize,
    /// The line before the break starts right after the previous bridged
    /// break: both belong to one blob.
    continues: bool,
}

/// Finds the line breaks that wrap base64, left to right.
///
/// A break is a line feed, CR LF, or either JSON-escaped (a backslash and
/// `n`, or backslash `r` backslash `n`). It is *bridged* (taken as
/// wrapping, not as the end of the data) when at least [`WRAP_MIN_LINE`]
/// standard base64 characters come directly before it and one comes
/// directly after, and the blob so far is shorter than [`WRAP_MAX`].
/// Whether a break is bridged depends only on the bytes since the last
/// byte that is neither base64 nor part of a bridged break, and on the one
/// byte after it, which is what lets a stream decide it as the bytes
/// arrive.
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct WrapScan {
    /// Breaks before this offset are decided.
    pos: usize,
    /// The end of the last bridged break (0: none).
    chain_end: usize,
    /// The blob's bytes up to `chain_end`.
    base: usize,
}

impl WrapScan {
    /// The next bridged break, `Ok(None)` when there is none in the data.
    /// With `complete` unset more data may follow: `Err(at)` is a break
    /// starting at `at` that cannot be decided until it does.
    pub(crate) fn next(
        &mut self,
        buf: Joined<'_>,
        complete: bool,
    ) -> Result<Option<Bridge>, usize> {
        let is_b64 = |i: usize| buf.get(i).is_some_and(b64_std_char);
        loop {
            let found = buf.find_break(self.pos);
            // A trailing CR may be the first half of CR LF.
            let trailing_cr = found.is_none()
                && !complete
                && buf.len() > self.pos
                && buf.get(buf.len() - 1) == Some(b'\r');
            let (p, start, end) = match found {
                Some(p) if buf.get(p) == Some(b'\n') => {
                    let cr = p > self.pos && buf.get(p - 1) == Some(b'\r');
                    (p, p - usize::from(cr), Some(p + 1))
                }
                Some(p) => match (buf.get(p + 1), buf.get(p + 2), buf.get(p + 3)) {
                    (Some(b'n'), ..) => (p, p, Some(p + 2)),
                    (Some(b'r'), Some(b'\\'), Some(b'n')) => (p, p, Some(p + 4)),
                    (None, ..) | (Some(b'r'), None, _) | (Some(b'r'), Some(b'\\'), None)
                        if !complete =>
                    {
                        (p, p, None)
                    }
                    _ => {
                        self.pos = p + 1;
                        continue;
                    }
                },
                None if trailing_cr => (buf.len() - 1, buf.len() - 1, None),
                None => {
                    self.pos = buf.len();
                    return Ok(None);
                }
            };
            let floor = if self.chain_end > 0 && self.chain_end <= start {
                self.chain_end
            } else {
                0
            };
            let mut line_start = start;
            while line_start > floor && is_b64(line_start - 1) {
                line_start -= 1;
            }
            let continues = floor > 0 && line_start == floor;
            let base = if continues { self.base } else { 0 };
            let line = start - line_start;
            if line < WRAP_MIN_LINE || base + line >= WRAP_MAX {
                if trailing_cr {
                    self.pos = buf.len();
                    return Ok(None);
                }
                self.pos = p + 1;
                continue;
            }
            let Some(end) = end else {
                return Err(start);
            };
            match buf.get(end) {
                None if !complete => return Err(start),
                Some(c) if b64_std_char(c) => {
                    self.chain_end = end;
                    self.base = base + (end - line_start);
                    self.pos = end;
                    return Ok(Some(Bridge {
                        line_start,
                        start,
                        end,
                        continues,
                    }));
                }
                _ => self.pos = p + 1,
            }
        }
    }

    /// The first `cut` bytes are gone (released just after a byte no
    /// blob contains).
    pub(crate) fn rebase(&mut self, cut: usize) {
        self.pos = self.pos.saturating_sub(cut);
        if self.chain_end > cut {
            self.chain_end -= cut;
        } else {
            self.chain_end = 0;
            self.base = 0;
        }
    }
}

/// A wrapped base64 blob in a body: where it is, and its line breaks.
struct WrappedRegion {
    start: usize,
    end: usize,
    breaks: Vec<(usize, usize)>,
}

/// Every wrapped base64 blob in `data`: the lines joined by bridged
/// breaks (see [`WrapScan`]), from the start of the first line's base64
/// run to the end of the last one's, padding included.
fn wrapped_regions(data: &[u8]) -> Vec<WrappedRegion> {
    let mut regions: Vec<WrappedRegion> = Vec::new();
    let mut scan = WrapScan::default();
    while let Ok(Some(bridge)) = scan.next(Joined(data, b""), true) {
        let mut end = bridge.end;
        while end < data.len() && b64_std_char(data[end]) {
            end += 1;
        }
        let run_end = end;
        while end < data.len() && end - run_end < 2 && data[end] == b'=' {
            end += 1;
        }
        match regions.last_mut() {
            Some(region) if bridge.continues => {
                region.breaks.push((bridge.start, bridge.end));
                region.end = end;
            }
            _ => regions.push(WrappedRegion {
                start: bridge.line_start,
                end,
                breaks: vec![(bridge.start, bridge.end)],
            }),
        }
    }
    regions
}

/// The pass over line-wrapped base64, run on a body before any other:
/// each wrapped blob in `data` that holds a value of `forms` is replaced
/// by the blob with the placeholder in the value's place, on one line
/// (it is not wrapped again; base64 decoders that accept line breaks
/// accept their absence). A blob holding no value is left as it is, line
/// breaks included. `None` when nothing was rewritten; else the new body
/// and which forms were found, by index.
pub(crate) fn redact_wrapped(
    forms: &[Arc<SecretForms>],
    data: &[u8],
) -> Option<(Vec<u8>, Vec<bool>)> {
    if !forms.iter().any(|f| !f.b64_cores.is_empty()) {
        return None;
    }
    memchr::memchr2(b'\n', b'\\', data)?;
    let mut found = vec![false; forms.len()];
    let mut out: Option<Vec<u8>> = None;
    let mut last = 0;
    for region in wrapped_regions(data) {
        let mut blob = Vec::with_capacity(region.end - region.start);
        let mut at = region.start;
        for &(start, end) in &region.breaks {
            blob.extend_from_slice(&data[at..start]);
            at = end;
        }
        blob.extend_from_slice(&data[at..region.end]);
        let mut hit = false;
        for (f, found) in forms.iter().zip(found.iter_mut()) {
            for core in &f.b64_cores {
                if contains(&blob, core) {
                    let (new, n) = rewrite_base64(blob, core, f.raw(), f.ph_raw());
                    blob = new;
                    if n > 0 {
                        *found = true;
                        hit = true;
                    }
                }
            }
        }
        if hit {
            let out = out.get_or_insert_with(|| Vec::with_capacity(data.len()));
            out.extend_from_slice(&data[last..region.start]);
            out.extend_from_slice(&blob);
            last = region.end;
        }
    }
    out.map(|mut out| {
        out.extend_from_slice(&data[last..]);
        (out, found)
    })
}

/// `data` redacted as a body is: the wrapped-base64 pass, then each of
/// `forms` in turn over the output of the one before. Sets `found` for
/// the forms that were in it; `None` when nothing was.
pub(crate) fn redact_all(
    forms: &[Arc<SecretForms>],
    data: &[u8],
    found: &mut [bool],
) -> Option<Vec<u8>> {
    let mut content: Option<Vec<u8>> = None;
    if let Some((new, wrapped)) = redact_wrapped(forms, data) {
        content = Some(new);
        for (found, hit) in found.iter_mut().zip(wrapped) {
            *found |= hit;
        }
    }
    for (f, found) in forms.iter().zip(found.iter_mut()) {
        if let Some(new) = f.redact(content.as_deref().unwrap_or(data)) {
            content = Some(new);
            *found = true;
        }
    }
    content
}

/// [`redact_all`] for text.
fn redact_str_all(forms: &[Arc<SecretForms>], text: &str, found: &mut [bool]) -> Option<String> {
    redact_all(forms, text.as_bytes(), found).map(|b| {
        String::from_utf8(b).unwrap_or_else(|e| String::from_utf8_lossy(e.as_bytes()).into_owned())
    })
}

/// The rule names of the forms marked in `found`, in form order, each
/// once, added to `names`.
fn add_names(names: &mut Vec<String>, forms: &[Arc<SecretForms>], found: &[bool]) {
    for (f, _) in forms.iter().zip(found).filter(|(_, hit)| **hit) {
        if !names.contains(&f.name) {
            names.push(f.name.clone());
        }
    }
}

static PERCENT_ESCAPE: std::sync::LazyLock<Regex> =
    std::sync::LazyLock::new(|| Regex::new("%[0-9A-Fa-f]{2}").expect("static regex"));
static LOWER_HEX_ESCAPE: std::sync::LazyLock<Regex> = std::sync::LazyLock::new(|| {
    Regex::new("%(?:[a-f][0-9a-fA-F]|[0-9A-F][a-f])").expect("static regex")
});
static HTML_REFERENCE: std::sync::LazyLock<Regex> = std::sync::LazyLock::new(|| {
    Regex::new("&(?:amp|lt|gt|quot|apos|#[0-9]+|#[xX][0-9A-Fa-f]+);").expect("static regex")
});

/// One secret value with what matching its derived forms needs, built
/// once per value and cached by the [`Injector`].
///
/// The forms (plan §5.4, Phase 0a.32):
///
/// * escaped: every character either literal or as one of its escapes —
///   `%XX` per UTF-8 byte (either hex case), `+` for a space, a JSON
///   `\uXXXX` (a surrogate pair past the BMP) or JSON short escape, or an
///   HTML character reference (decimal, hex, or named for `& < > " '`).
///   *Every* byte — including letters, digits and `-._` — may also be
///   spelled `%XX`, so a fully percent-encoded echo of the value matches.
///   The longest run of bytes that get no escape other than `%XX` is an
///   anchor every match without a `%` contains, so the pattern only runs
///   on content holding that anchor or any `%`.
/// * base64: the value at any byte offset of a standard or URL-safe blob,
///   padded or not, found by the three alignment cores, for values of at
///   least 8 bytes. In a body the blob may be wrapped over several lines
///   (see `redact_wrapped`).
///
/// The placeholder takes the match's encoding: percent-encoded (same hex
/// case) where it used `%XX` or `+`, JSON-escaped where it used a
/// backslash escape, HTML-escaped where it used a character reference,
/// literal otherwise.
///
/// Not matched: an encoding applied twice (a percent-encoded `%`, a
/// JSON-escaped backslash escape, an escaped `&` of a character
/// reference), JavaScript `\xXX` escapes, and base64 of base64.
#[derive(Debug)]
pub struct SecretForms {
    value: String,
    placeholder: String,
    name: String,
    /// A remembered Basic credential (`user:value`), matched literally
    /// and in base64 only.
    basic: bool,
    pattern: Option<Regex>,
    anchor: Option<Vec<u8>>,
    b64_cores: Vec<Vec<u8>>,
    ph_percent: Vec<u8>,
    ph_json: Vec<u8>,
    ph_html: Vec<u8>,
}

impl SecretForms {
    /// The forms of `value`, redacted to `placeholder`, for rule `name`.
    ///
    /// # Panics
    ///
    /// When the value is too long for its pattern to compile (tens of
    /// kilobytes); see [`SecretForms::try_new`].
    #[must_use]
    pub fn new(value: &str, placeholder: &str, name: &str) -> Self {
        Self::try_new(value, placeholder, name).expect("escaped secret pattern")
    }

    /// The source of the escaped-form pattern of `value`.
    fn pattern_source(value: &str) -> String {
        value.chars().map(|c| char_pattern(c).0).collect()
    }

    /// [`SecretForms::new`], or why the forms cannot be built: the
    /// value's escaped-form pattern is past the regex size limit.
    ///
    /// # Errors
    ///
    /// The pattern does not compile.
    pub fn try_new(value: &str, placeholder: &str, name: &str) -> Result<Self, String> {
        let raw = value.as_bytes();
        let (mut pattern, mut anchor) = (None, None);
        if !value.is_empty() {
            let source = Self::pattern_source(value);
            pattern = Some(Regex::new(&source).map_err(|e| match e {
                regex::Error::CompiledTooBig(limit) => format!(
                    "value too long to match its encoded forms (pattern over {limit} bytes)"
                ),
                other => other.to_string(),
            })?);
            // The longest run of bytes whose only escape is `%XX`; any
            // match spelling none of them with `%` contains it literally.
            let mut best: &[u8] = b"";
            for run in raw.split(|&b| !unescaped(b)) {
                if run.len() > best.len() {
                    best = run;
                }
            }
            anchor = (!best.is_empty()).then(|| best.to_vec());
        }
        let b64_cores = if raw.len() >= B64_MIN_BYTES {
            base64_cores(raw)
        } else {
            Vec::new()
        };
        let mut ph_percent = Vec::new();
        for b in placeholder.bytes() {
            if b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-' | b'~') {
                ph_percent.push(b);
            } else {
                ph_percent.extend_from_slice(format!("%{b:02X}").as_bytes());
            }
        }
        let quoted = crate::json::to_string(&Json::string(placeholder));
        let ph_json = quoted.as_bytes()[1..quoted.len() - 1].to_vec();
        let mut ph_html = Vec::new();
        for b in placeholder.bytes() {
            match b {
                b'&' => ph_html.extend_from_slice(b"&amp;"),
                b'<' => ph_html.extend_from_slice(b"&lt;"),
                b'>' => ph_html.extend_from_slice(b"&gt;"),
                b'"' => ph_html.extend_from_slice(b"&quot;"),
                b'\'' => ph_html.extend_from_slice(b"&#39;"),
                _ => ph_html.push(b),
            }
        }
        Ok(Self {
            value: value.to_owned(),
            placeholder: placeholder.to_owned(),
            name: name.to_owned(),
            basic: false,
            pattern,
            anchor,
            b64_cores,
            ph_percent,
            ph_json,
            ph_html,
        })
    }

    /// The forms of a Basic credential that was sent, `credential`
    /// (`user:value`), redacted to `redacted` (`user:<placeholder>`): the
    /// literal, and its base64 at any offset of a blob. This is how a
    /// value shorter than the base64 minimum is still found in an echoed
    /// `Authorization: Basic` header.
    #[must_use]
    pub fn basic(credential: &str, redacted: &str, name: &str) -> Self {
        let raw = credential.as_bytes();
        Self {
            value: credential.to_owned(),
            placeholder: redacted.to_owned(),
            name: name.to_owned(),
            basic: true,
            pattern: None,
            anchor: None,
            b64_cores: if raw.len() >= B64_MIN_BYTES {
                base64_cores(raw)
            } else {
                Vec::new()
            },
            ph_percent: Vec::new(),
            ph_json: Vec::new(),
            ph_html: Vec::new(),
        }
    }

    /// The rule name.
    #[must_use]
    pub fn name(&self) -> &str {
        &self.name
    }

    fn raw(&self) -> &[u8] {
        self.value.as_bytes()
    }

    fn ph_raw(&self) -> &[u8] {
        self.placeholder.as_bytes()
    }

    fn has_derived(&self) -> bool {
        self.pattern.is_some() || !self.b64_cores.is_empty()
    }

    /// Whether `data` can hold a match of the character pattern: the
    /// anchor (or, because a `%XX`-encoded spelling has no literal anchor
    /// but always contains `%`, any `%`) when the value has one, and
    /// anything when it has none.
    fn escaped_may_occur(&self, data: &[u8]) -> bool {
        self.anchor
            .as_deref()
            .is_none_or(|a| contains(data, a) || contains(data, b"%"))
    }

    /// The placeholder in the encoding of an escaped-form match `m`. A
    /// match equal to the value is the literal, and takes the literal
    /// placeholder whatever bytes it holds.
    fn placeholder_for(&self, m: &[u8]) -> Vec<u8> {
        if m == self.raw() {
            return self.ph_raw().to_vec();
        }
        let plus_for_space = contains(self.raw(), b" ")
            && !contains(m, b" ")
            && !contains(&m.to_ascii_uppercase(), b"%20")
            && !contains(&m.to_ascii_lowercase(), b"\\u0020");
        if PERCENT_ESCAPE.is_match(m) || plus_for_space {
            if LOWER_HEX_ESCAPE.is_match(m) {
                // Every `%XX` of the placeholder in lower-case hex; its
                // other characters are unreserved and stay as they are.
                let mut out = self.ph_percent.clone();
                let mut i = 0;
                while i + 2 < out.len() {
                    if out[i] == b'%' {
                        out[i + 1] = out[i + 1].to_ascii_lowercase();
                        out[i + 2] = out[i + 2].to_ascii_lowercase();
                        i += 3;
                    } else {
                        i += 1;
                    }
                }
                return out;
            }
            return self.ph_percent.clone();
        }
        if contains(m, b"\\") {
            return self.ph_json.clone();
        }
        if HTML_REFERENCE.is_match(m) {
            return self.ph_html.clone();
        }
        self.ph_raw().to_vec()
    }

    /// `data` with every derived form replaced, and whether any was.
    /// Borrowed data is copied only once a form is found in it.
    ///
    /// The character pattern spells the literal too (each byte's literal
    /// is one alternative), so a single pass covers the literal and every
    /// escape at once; a replacement is never rescanned, so a placeholder
    /// that itself contains the value is not redacted again.
    fn redact_derived<'a>(&self, data: Cow<'a, [u8]>) -> (Cow<'a, [u8]>, bool) {
        let mut data = data;
        let mut found = false;
        if let Some(pattern) = &self.pattern
            && self.escaped_may_occur(&data)
        {
            let mut n = 0usize;
            let replaced = pattern.replace_all(&data, |caps: &Captures<'_>| {
                n += 1;
                self.placeholder_for(&caps[0])
            });
            if n > 0 {
                let replaced = replaced.into_owned();
                data = Cow::Owned(replaced);
                found = true;
            }
        }
        for core in &self.b64_cores {
            if contains(&data, core) {
                let (new, n) = rewrite_base64(data.into_owned(), core, self.raw(), self.ph_raw());
                data = Cow::Owned(new);
                found = found || n > 0;
            }
        }
        (data, found)
    }

    /// Whether `data` can hold the value in any form: the literal, the
    /// escaped form's anchor (or an escaped form without one) or a base64
    /// core. Each is a substring every match of its form contains, so
    /// `false` means [`SecretForms::redact`] would find nothing — checked
    /// first, with a fast substring search, so a body without the secret
    /// is neither copied nor rewritten.
    #[must_use]
    pub fn may_occur(&self, data: &[u8]) -> bool {
        contains(data, self.raw())
            || self
                .pattern
                .as_ref()
                .is_some_and(|_| self.escaped_may_occur(data))
            || self.b64_cores.iter().any(|core| contains(data, core))
    }

    /// `data` with the literal and every derived form replaced by the
    /// placeholder; `None` when nothing matched.
    #[must_use]
    pub fn redact(&self, data: &[u8]) -> Option<Vec<u8>> {
        if !self.may_occur(data) {
            return None;
        }
        let mut found = false;
        // The pattern, when there is one, matches the literal as well, so
        // the literal is only replaced on its own for a value with no
        // pattern (a remembered Basic credential).
        let mut out = if self.pattern.is_none() && contains(data, self.raw()) {
            found = true;
            Cow::Owned(replace_all(data, self.raw(), self.ph_raw()))
        } else {
            Cow::Borrowed(data)
        };
        if self.has_derived() {
            let (new, derived) = self.redact_derived(out);
            out = new;
            found = found || derived;
        }
        found.then(|| out.into_owned())
    }

    /// [`SecretForms::redact`] without the [`SecretForms::may_occur`]
    /// prefilter: the reference the prefilter is tested against.
    #[cfg(test)]
    fn redact_unfiltered(&self, data: &[u8]) -> Option<Vec<u8>> {
        let mut found = false;
        let mut out = if self.pattern.is_none() && contains(data, self.raw()) {
            found = true;
            Cow::Owned(replace_all(data, self.raw(), self.ph_raw()))
        } else {
            Cow::Borrowed(data)
        };
        if self.has_derived() {
            let (new, derived) = self.redact_derived(out);
            out = new;
            found = found || derived;
        }
        found.then(|| out.into_owned())
    }

    /// [`SecretForms::redact`] for text.
    #[must_use]
    pub fn redact_text(&self, text: &str) -> Option<String> {
        self.redact(text.as_bytes()).map(|b| {
            String::from_utf8(b)
                .unwrap_or_else(|e| String::from_utf8_lossy(e.as_bytes()).into_owned())
        })
    }

    /// Whether `data` holds the literal or a derived form.
    #[must_use]
    pub fn occurs(&self, data: &[u8]) -> bool {
        contains(data, self.raw())
            || (self.has_derived()
                && self.may_occur(data)
                && self.redact_derived(Cow::Borrowed(data)).1)
    }
}

// ── URL re-parse ─────────────────────────────────────────

/// `urllib.parse.urlsplit`, for the URLs the pipeline writes and the
/// audience it validates.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct UrlParts {
    pub(crate) scheme: String,
    pub(crate) netloc: String,
    pub(crate) path: String,
    pub(crate) query: Option<String>,
    pub(crate) fragment: Option<String>,
}

impl UrlParts {
    fn host_and_port(&self) -> (&str, Option<&str>) {
        let hostinfo = self
            .netloc
            .rsplit_once('@')
            .map_or(self.netloc.as_str(), |(_, h)| h);
        if let Some(rest) = hostinfo.strip_prefix('[') {
            match rest.split_once(']') {
                Some((host, after)) => (host, after.strip_prefix(':')),
                None => (rest, None),
            }
        } else {
            match hostinfo.split_once(':') {
                Some((host, port)) => (host, Some(port)),
                None => (hostinfo, None),
            }
        }
    }

    /// `.hostname`: lower-cased, brackets removed, `None` when empty.
    pub(crate) fn hostname(&self) -> Option<String> {
        let (host, _) = self.host_and_port();
        (!host.is_empty()).then(|| host.to_lowercase())
    }
}

/// Split a URL the way `urlsplit` does (the scheme lower-cased; tabs and
/// newlines removed; leading C0 controls and spaces stripped).
pub(crate) fn urlsplit(url: &str) -> UrlParts {
    let cleaned: String = url
        .trim_start_matches(|c: char| c <= ' ')
        .chars()
        .filter(|c| !matches!(c, '\t' | '\r' | '\n'))
        .collect();
    let mut rest = cleaned.as_str();
    let mut parts = UrlParts::default();
    if let Some(i) = rest.find(':') {
        let scheme = &rest[..i];
        let valid = scheme
            .chars()
            .next()
            .is_some_and(|c| c.is_ascii_alphabetic())
            && scheme
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.'));
        if valid {
            parts.scheme = scheme.to_ascii_lowercase();
            rest = &rest[i + 1..];
        }
    }
    if let Some(after) = rest.strip_prefix("//") {
        let end = after.find(['/', '?', '#']).unwrap_or(after.len());
        after[..end].clone_into(&mut parts.netloc);
        rest = &after[end..];
    }
    if let Some((before, fragment)) = rest.split_once('#') {
        parts.fragment = Some(fragment.to_owned());
        rest = before;
    }
    if let Some((before, query)) = rest.split_once('?') {
        parts.query = Some(query.to_owned());
        rest = before;
    }
    rest.clone_into(&mut parts.path);
    parts
}

/// A DNS name or address literal the pipeline accepts as a request host.
fn is_valid_host(host: &str) -> bool {
    if host.is_empty() || host.len() > 255 || !host.is_ascii() {
        return false;
    }
    let trimmed = host.strip_suffix('.').unwrap_or(host);
    let label_ok = |l: &str| {
        (1..=63).contains(&l.len())
            && l.bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    };
    trimmed.split('.').all(label_ok) || host.parse::<std::net::IpAddr>().is_ok()
}

/// A URL as [`set_url`] assigns it to a request.
struct Target {
    scheme: String,
    host: String,
    port: u16,
    path: String,
}

/// Assign `url` to the request, as setting the URL did: scheme, host,
/// port and path re-parsed (the port defaulting from the scheme), and a
/// `Host` header, if present, rewritten to `host[:port]`.
fn set_url(req: &mut Request, url: &str) -> Result<(), String> {
    assign_target(req, parse_target(url)?);
    Ok(())
}

/// Replace `placeholder` with `value` in the request's path and query,
/// and nowhere else in its URL. Whether anything was replaced.
///
/// The destination (scheme, host and port) was judged by `inject_to` and
/// by every inspector before injection, so injection must not move it. A
/// placeholder in the host, or a rewritten URL that parses to another
/// scheme, host or port, is an error: the request is not sent.
fn inject_url(req: &mut Request, placeholder: &str, value: &str) -> Result<bool, InjectError> {
    let url = req.url();
    if !url.contains(placeholder) {
        return Ok(false);
    }
    let authority = url.strip_suffix(req.path.as_str()).unwrap_or(&url);
    if authority.contains(placeholder) || !req.path.contains(placeholder) {
        return Err(InjectError::Retarget(
            "the placeholder is in the host".into(),
        ));
    }
    if !req.path.starts_with('/') {
        return Err(InjectError::Retarget(
            "the request path does not start with '/'".into(),
        ));
    }
    let rewritten = format!("{authority}{}", req.path.replace(placeholder, value));
    let target = parse_target(&rewritten).map_err(InjectError::Url)?;
    if target.scheme != req.scheme
        || !target.host.eq_ignore_ascii_case(&req.host)
        || target.port != req.port
    {
        return Err(InjectError::Retarget(
            "the rewritten URL names another scheme, host or port".into(),
        ));
    }
    assign_target(req, target);
    Ok(true)
}

/// Scheme, host, port and path of `url`, as [`set_url`] assigns them.
fn parse_target(url: &str) -> Result<Target, String> {
    let parts = urlsplit(url);
    let host = parts.hostname().ok_or("no hostname given")?;
    if !is_valid_host(&host) {
        return Err(format!("invalid host {host:?}"));
    }
    let port = match parts.host_and_port().1 {
        None | Some("") => None,
        Some(p) if p.bytes().all(|b| b.is_ascii_digit()) => Some(
            p.parse::<u16>()
                .map_err(|_| format!("port out of range: {p}"))?,
        ),
        Some(p) => return Err(format!("port could not be cast to an integer: {p:?}")),
    };
    let port = match port {
        Some(p) if p != 0 => p,
        _ if parts.scheme == "https" => 443,
        _ => 80,
    };
    // urlparse splits `;params` off the last path segment and
    // urlunparse drops empty params, query and fragment.
    let (mut path, params) = {
        let from = parts.path.rfind('/').unwrap_or(0);
        match parts.path[from..].find(';') {
            Some(i) => (
                parts.path[..from + i].to_owned(),
                parts.path[from + i + 1..].to_owned(),
            ),
            None => (parts.path.clone(), String::new()),
        }
    };
    if !params.is_empty() {
        path = format!("{path};{params}");
    }
    if let Some(q) = parts.query.as_deref().filter(|q| !q.is_empty()) {
        path = format!("{path}?{q}");
    }
    if let Some(f) = parts.fragment.as_deref().filter(|f| !f.is_empty()) {
        path = format!("{path}#{f}");
    }
    if !path.starts_with('/') {
        path.insert(0, '/');
    }
    if !path.is_ascii() {
        return Err("non-ASCII path".into());
    }
    Ok(Target {
        scheme: parts.scheme,
        host,
        port,
        path,
    })
}

fn assign_target(req: &mut Request, target: Target) {
    req.scheme = target.scheme;
    req.host = target.host;
    req.port = target.port;
    req.path = target.path;
    if req.headers.contains("host") {
        let default = matches!(
            (req.scheme.as_str(), req.port),
            ("http", 80) | ("https", 443)
        );
        let shown = if req.host.contains(':') {
            format!("[{}]", req.host)
        } else {
            req.host.clone()
        };
        let value = if default {
            shown
        } else {
            format!("{shown}:{}", req.port)
        };
        req.headers.set("host", value);
    }
}

// ── Rules ────────────────────────────────────────────────

/// One injection rule, resolved.
#[derive(Debug)]
pub struct Rule {
    /// The secret's env name, e.g. `ANTHROPIC_API_KEY`.
    pub name: String,
    /// The placeholder the cage holds. Never empty.
    pub placeholder: String,
    /// The resolved secret. Never empty. With a transform, this is the
    /// underlying credential (kept so its literal bytes are still blocked).
    pub real_value: String,
    /// Lower-cased domains the value is injected for (suffix match);
    /// empty means never.
    pub inject_to: Vec<String>,
    /// The transform's config name, or `""`.
    pub transform: String,
    /// The live transform, if any.
    pub transform_impl: Option<Arc<dyn Transform>>,
    /// Loose mode: inject into the URL, every header, the body and
    /// WebSocket frames too.
    pub inject_body: bool,
    /// Extra credential-bearing header names (case-insensitive).
    pub inject_headers: Vec<String>,
    /// Also inject into a request that leaves in cleartext (`http://`,
    /// `ws://`). Off by default: the value would cross the network
    /// unencrypted.
    pub allow_plain_http: bool,
    /// The last two derived values, for a transform that does not list
    /// its own.
    recent: Mutex<Vec<String>>,
    /// The Basic credentials this rule's value was sent in while the
    /// value is too short for its own base64 forms to be matched, most
    /// recent first: `(decoded credential, the value in it)`.
    basic: Mutex<Vec<(String, String)>>,
}

impl Rule {
    /// A static rule (no transform). `inject_to` is taken as given;
    /// [`Injector::configure`] lower-cases it, matching hosts does not.
    #[must_use]
    pub fn new(name: &str, placeholder: &str, real_value: &str, inject_to: &[&str]) -> Self {
        Self {
            name: name.to_owned(),
            placeholder: placeholder.to_owned(),
            real_value: real_value.to_owned(),
            inject_to: inject_to.iter().map(|d| (*d).to_owned()).collect(),
            transform: String::new(),
            transform_impl: None,
            inject_body: false,
            inject_headers: Vec::new(),
            allow_plain_http: false,
            recent: Mutex::new(Vec::new()),
            basic: Mutex::new(Vec::new()),
        }
    }

    /// The same rule with `inject_body` set.
    #[must_use]
    pub fn with_inject_body(mut self, on: bool) -> Self {
        self.inject_body = on;
        self
    }

    /// The same rule with extra credential header names.
    #[must_use]
    pub fn with_inject_headers(mut self, headers: &[&str]) -> Self {
        self.inject_headers = headers.iter().map(|h| (*h).to_owned()).collect();
        self
    }

    /// The same rule with `allow_plain_http` set.
    #[must_use]
    pub fn with_allow_plain_http(mut self, on: bool) -> Self {
        self.allow_plain_http = on;
        self
    }

    /// The same rule with a transform.
    #[must_use]
    pub fn with_transform(mut self, name: &str, transform: Arc<dyn Transform>) -> Self {
        name.clone_into(&mut self.transform);
        self.transform_impl = Some(transform);
        self
    }

    /// Whether the rule's `inject_headers` names `name` (exactly,
    /// case-insensitively): the operator's explicit allow, which wins over
    /// every heuristic.
    fn lists_header(&self, name: &str) -> bool {
        let n = name.to_lowercase();
        self.inject_headers
            .iter()
            .any(|extra| n == extra.to_lowercase())
    }

    /// Whether `name` is a credential-bearing header this rule injects
    /// into under the strict default: one `inject_headers` lists, or one
    /// the keyword match accepts ([`is_credential_header`]).
    #[must_use]
    pub fn is_auth_header(&self, name: &str) -> bool {
        self.lists_header(name) || is_credential_header(name)
    }

    /// Whether this rule may write into header `name` at all: what
    /// `inject_body` reaches. Every header but the content ones
    /// ([`is_content_header`]), unless `inject_headers` lists it.
    #[must_use]
    pub fn may_inject_header(&self, name: &str) -> bool {
        self.lists_header(name) || !is_content_header(name)
    }

    /// Whether this rule injects into a request with this scheme: only
    /// one that leaves over TLS, unless the rule opts in to cleartext.
    #[must_use]
    pub fn injects_over(&self, scheme: &str) -> bool {
        self.allow_plain_http || is_tls_scheme(scheme)
    }

    /// The transform's value for the wire.
    fn derive_value(&self, transform: &dyn Transform) -> Result<String, TransformError> {
        let value = transform.get_value()?;
        if transform.active_values().is_none() {
            let mut recent = self.recent.lock().unwrap_or_else(PoisonError::into_inner);
            if recent.first() != Some(&value) {
                let previous = recent.first().cloned();
                *recent = std::iter::once(value.clone()).chain(previous).collect();
            }
        }
        Ok(value)
    }

    /// Values the transform produced that may still be on the wire (none
    /// without a transform).
    #[must_use]
    pub fn minted_values(&self) -> Vec<String> {
        let Some(transform) = &self.transform_impl else {
            return Vec::new();
        };
        let values = transform.active_values().unwrap_or_else(|| {
            self.recent
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .clone()
        });
        values
            .into_iter()
            .filter(|v| !v.is_empty() && *v != self.real_value)
            .collect()
    }

    /// Remember that `value` went out inside the Basic credential
    /// `credential` (the [`BASIC_REMEMBERED`] most recent are kept).
    fn remember_basic(&self, credential: &str, value: &str) {
        let mut sent = self.basic.lock().unwrap_or_else(PoisonError::into_inner);
        sent.retain(|(c, _)| c != credential);
        sent.insert(0, (credential.to_owned(), value.to_owned()));
        sent.truncate(BASIC_REMEMBERED);
    }

    /// The Basic credentials this rule's value was sent in that redaction
    /// must still find, each with its redacted spelling: `(user:value,
    /// user:<placeholder>)`. Only kept for a value shorter than the
    /// base64 minimum (a longer one is found in any base64 by its own
    /// forms), and for as long as the value is a secret: the rule's real
    /// value, or a minted token that may still be live.
    #[must_use]
    pub fn basic_credentials(&self) -> Vec<(String, String)> {
        if self
            .basic
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .is_empty()
        {
            return Vec::new();
        }
        let minted = self.minted_values();
        let mut sent = self.basic.lock().unwrap_or_else(PoisonError::into_inner);
        sent.retain(|(_, v)| *v == self.real_value || minted.contains(v));
        sent.iter()
            .map(|(c, v)| (c.clone(), c.replace(v.as_str(), &self.placeholder)))
            .collect()
    }

    fn the_value(&self) -> Option<String> {
        match &self.transform_impl {
            Some(transform) => match self.derive_value(transform.as_ref()) {
                Ok(v) => Some(v),
                Err(e) => {
                    eprintln!(
                        "secret_injection: transform {} ({}) failed: {e} — leaving placeholder in place",
                        self.transform, self.name
                    );
                    None
                }
            },
            None => Some(self.real_value.clone()),
        }
    }
}

/// Whether a request with this scheme leaves over TLS. The proxy opens
/// the upstream connection from the same field, so `https` (and `wss`,
/// should a caller pass a WebSocket URL's scheme) is the encrypted case
/// and anything else is cleartext.
fn is_tls_scheme(scheme: &str) -> bool {
    scheme.eq_ignore_ascii_case("https") || scheme.eq_ignore_ascii_case("wss")
}

/// Suffix match on dot boundaries, case-insensitive: `example.com`
/// covers itself and every subdomain, never `notexample.com`.
#[must_use]
pub fn domain_matches(host: &str, domains: &[String]) -> bool {
    let host = host.to_lowercase();
    let parts: Vec<&str> = host.split('.').collect();
    (0..parts.len()).any(|i| {
        let suffix = parts[i..].join(".");
        domains.contains(&suffix)
    })
}

// ── The injector ─────────────────────────────────────────

#[derive(Debug, Default)]
struct RuleSet {
    rules: Vec<Arc<Rule>>,
    redact_to: Vec<String>,
}

type TransformKey = (String, String, String, String);
/// `(value, placeholder, rule name, a Basic credential)`.
type FormsKey = (String, String, String, bool);

/// Builds a transform: `(name, secret, transform_config)`.
pub type TransformFactory<'a> =
    &'a dyn Fn(&str, &str, &Value) -> Result<Arc<dyn Transform>, TransformError>;

/// Secret injection and redaction over the live rule set.
///
/// Shared by every flow (`Arc<Injector>`); [`Injector::configure`] swaps
/// the rules in place on reload, keeping each unchanged rule's transform
/// (its cached token, rate bucket and minted tokens) and keeping a
/// replaced transform's still-valid tokens redacted until they expire.
#[derive(Debug, Default)]
pub struct Injector {
    state: RwLock<Arc<RuleSet>>,
    transforms: Mutex<HashMap<TransformKey, Arc<dyn Transform>>>,
    /// Rules dropped or replaced by a reload whose transform minted a
    /// token that is still valid: it may be on a flow in flight or echoed
    /// back later, so it stays a secret until it expires.
    retired: Mutex<Vec<Arc<Rule>>>,
    forms: Mutex<HashMap<FormsKey, Arc<SecretForms>>>,
    /// What bounds every body this decodes to look for a placeholder or
    /// a secret.
    bounds: DecodeBounds,
}

impl Injector {
    /// An injector with no rules.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// An injector with no rules that decodes bodies within `bounds`
    /// (the per-body cap and the body budget) rather than the defaults.
    #[must_use]
    pub fn bounded(bounds: DecodeBounds) -> Self {
        Self {
            bounds,
            ..Self::default()
        }
    }

    /// An injector holding `rules` as given (no secret lookup).
    #[must_use]
    pub fn with_rules(rules: Vec<Rule>, redact_to: &[&str]) -> Self {
        let inj = Self::new();
        *inj.state.write().unwrap_or_else(PoisonError::into_inner) = Arc::new(RuleSet {
            rules: rules.into_iter().map(Arc::new).collect(),
            redact_to: redact_to.iter().map(|d| d.to_lowercase()).collect(),
        });
        inj
    }

    fn snapshot(&self) -> Arc<RuleSet> {
        self.state
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    /// The live rules.
    #[must_use]
    pub fn rules(&self) -> Vec<Arc<Rule>> {
        self.snapshot().rules.clone()
    }

    /// The `redact_to` domains, lower-cased.
    #[must_use]
    pub fn redact_to(&self) -> Vec<String> {
        self.snapshot().redact_to.clone()
    }

    /// Load the `secret_injection` section (a mapping with `rules` and
    /// `redact_to`, or a bare rule list), resolving every secret through
    /// [`crate::secret_lookup::read_secret`] and building transforms with
    /// [`crate::transforms::build`].
    pub fn configure(&self, section: Option<&Value>) {
        self.configure_with(
            section,
            &crate::secret_lookup::read_secret,
            &crate::transforms::build,
        );
    }

    /// [`Injector::configure`] with an explicit secret lookup and
    /// transform factory.
    ///
    /// A rule is skipped (with a log line) when its placeholder is empty
    /// (an empty needle would match everywhere), its secret resolves to
    /// `""` (unset or tombstoned: never fall back to a stale value), or its
    /// transform fails to build.
    pub fn configure_with(
        &self,
        section: Option<&Value>,
        lookup: &dyn Fn(&str) -> String,
        build: TransformFactory<'_>,
    ) {
        let empty = Vec::new();
        let (entries, redact_to): (&Vec<Value>, Vec<String>) = match section {
            Some(Value::Mapping(m)) => (
                match m.get("rules") {
                    Some(Value::Sequence(s)) => s,
                    _ => &empty,
                },
                config::str_list(m.get("redact_to"))
                    .iter()
                    .map(|d| d.to_lowercase())
                    .collect(),
            ),
            Some(Value::Sequence(s)) => (s, Vec::new()),
            _ => (&empty, Vec::new()),
        };

        let previous: Vec<Arc<Rule>> = {
            let state = self.snapshot();
            let retired = self.retired.lock().unwrap_or_else(PoisonError::into_inner);
            state.rules.iter().chain(retired.iter()).cloned().collect()
        };
        let mut old_transforms = std::mem::take(
            &mut *self
                .transforms
                .lock()
                .unwrap_or_else(PoisonError::into_inner),
        );
        let mut new_transforms: HashMap<TransformKey, Arc<dyn Transform>> = HashMap::new();
        let mut rules = Vec::new();
        for entry in entries {
            let Value::Mapping(entry) = entry else {
                eprintln!("secret_injection: rule is not a mapping, skipping");
                continue;
            };
            if let Some(rule) = build_rule(
                entry,
                lookup,
                build,
                &mut old_transforms,
                &mut new_transforms,
            ) {
                // A value whose forms cannot be built could be injected
                // but never redacted: the rule is not loaded.
                if let Err(e) = self.try_forms_for(&rule.real_value, &rule.placeholder, &rule.name)
                {
                    eprintln!("secret_injection: rule {}: {e}, skipping rule", rule.name);
                    continue;
                }
                // An unchanged rule keeps the Basic credentials it sent.
                if let Some(old) = previous.iter().find(|old| {
                    old.name == rule.name
                        && old.placeholder == rule.placeholder
                        && old.real_value == rule.real_value
                        && match (&old.transform_impl, &rule.transform_impl) {
                            (None, None) => true,
                            (Some(a), Some(b)) => Arc::ptr_eq(a, b),
                            _ => false,
                        }
                }) {
                    rule.basic
                        .lock()
                        .unwrap_or_else(PoisonError::into_inner)
                        .clone_from(&old.basic.lock().unwrap_or_else(PoisonError::into_inner));
                }
                rules.push(Arc::new(rule));
            }
        }

        let live: Vec<&Arc<dyn Transform>> = rules
            .iter()
            .filter_map(|r| r.transform_impl.as_ref())
            .collect();
        let retired: Vec<Arc<Rule>> = previous
            .into_iter()
            .filter(|r| {
                r.transform_impl
                    .as_ref()
                    .is_some_and(|t| !live.iter().any(|l| Arc::ptr_eq(l, t)))
                    && !r.minted_values().is_empty()
            })
            .collect();

        *self
            .transforms
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = new_transforms;
        *self.retired.lock().unwrap_or_else(PoisonError::into_inner) = retired;
        *self.state.write().unwrap_or_else(PoisonError::into_inner) =
            Arc::new(RuleSet { rules, redact_to });
        // Build each value's derived forms now rather than on the first
        // flow, and drop those of values no longer configured.
        self.redaction_forms();
    }

    fn has_anything(&self, state: &RuleSet) -> bool {
        !state.rules.is_empty()
            || !self
                .retired
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .is_empty()
    }

    /// Retired rules that still have a valid minted token; the rest are
    /// forgotten here.
    fn live_retired(&self) -> Vec<Arc<Rule>> {
        let mut retired = self.retired.lock().unwrap_or_else(PoisonError::into_inner);
        retired.retain(|r| !r.minted_values().is_empty());
        retired.clone()
    }

    /// `(rule, token)` for every valid minted token, live rules first.
    fn minted(&self, state: &RuleSet) -> Vec<(Arc<Rule>, String)> {
        state
            .rules
            .iter()
            .cloned()
            .chain(self.live_retired())
            .flat_map(|rule| {
                rule.minted_values()
                    .into_iter()
                    .map(move |v| (rule.clone(), v))
                    .collect::<Vec<_>>()
            })
            .collect()
    }

    /// The cached forms of `value`, built on first use.
    fn try_forms_for(
        &self,
        value: &str,
        placeholder: &str,
        name: &str,
    ) -> Result<Arc<SecretForms>, String> {
        let key = (
            value.to_owned(),
            placeholder.to_owned(),
            name.to_owned(),
            false,
        );
        let mut cache = self.forms.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(forms) = cache.get(&key) {
            return Ok(forms.clone());
        }
        let forms = Arc::new(SecretForms::try_new(value, placeholder, name)?);
        cache.insert(key, forms.clone());
        Ok(forms)
    }

    /// [`Injector::try_forms_for`] for a value that must be matched
    /// whatever its size (a configured value was checked at load; this is
    /// reached by a minted token): one whose pattern cannot be built is
    /// matched literally and in base64 only.
    fn forms_for(&self, value: &str, placeholder: &str, name: &str) -> Arc<SecretForms> {
        self.try_forms_for(value, placeholder, name)
            .unwrap_or_else(|e| {
                eprintln!(
                    "secret_injection: {name}: {e}; matching it literally and in base64 only"
                );
                let key = (
                    value.to_owned(),
                    placeholder.to_owned(),
                    name.to_owned(),
                    false,
                );
                let mut forms = SecretForms::basic(value, placeholder, name);
                forms.basic = false;
                let forms = Arc::new(forms);
                self.forms
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .insert(key, forms.clone());
                forms
            })
    }

    /// The cached forms of a remembered Basic credential.
    fn basic_forms_for(&self, credential: &str, redacted: &str, name: &str) -> Arc<SecretForms> {
        let key = (
            credential.to_owned(),
            redacted.to_owned(),
            name.to_owned(),
            true,
        );
        let mut cache = self.forms.lock().unwrap_or_else(PoisonError::into_inner);
        cache
            .entry(key)
            .or_insert_with(|| Arc::new(SecretForms::basic(credential, redacted, name)))
            .clone()
    }

    /// The forms of every value redaction swaps back to a placeholder —
    /// each rule's real value, each live minted token (also a retired
    /// rule's) and each remembered Basic credential holding one of them —
    /// longest value first (in characters, ties in rule order), so a
    /// value that is a substring of another never splits it. Forms of
    /// values no longer secret are dropped from the cache.
    fn redaction_forms(&self) -> Vec<Arc<SecretForms>> {
        let state = self.snapshot();
        let mut targets: Vec<FormsKey> = Vec::new();
        let mut push = |value: &str, placeholder: &str, rule: &Rule, basic: bool| {
            if !value.is_empty() && !targets.iter().any(|(v, ..)| v == value) {
                targets.push((
                    value.to_owned(),
                    placeholder.to_owned(),
                    rule.name.clone(),
                    basic,
                ));
            }
        };
        for rule in &state.rules {
            push(&rule.real_value, &rule.placeholder, rule, false);
        }
        for (rule, token) in self.minted(&state) {
            push(&token, &rule.placeholder, &rule, false);
        }
        for rule in state.rules.iter().cloned().chain(self.live_retired()) {
            for (credential, redacted) in rule.basic_credentials() {
                push(&credential, &redacted, &rule, true);
            }
        }
        targets.sort_by_key(|(v, ..)| std::cmp::Reverse(v.chars().count()));
        let forms: Vec<Arc<SecretForms>> = targets
            .iter()
            .map(|(v, p, n, basic)| {
                if *basic {
                    self.basic_forms_for(v, p, n)
                } else {
                    self.forms_for(v, p, n)
                }
            })
            .collect();
        let mut cache = self.forms.lock().unwrap_or_else(PoisonError::into_inner);
        *cache = forms
            .iter()
            .map(|f| {
                (
                    (
                        f.value.clone(),
                        f.placeholder.clone(),
                        f.name.clone(),
                        f.basic,
                    ),
                    f.clone(),
                )
            })
            .collect();
        forms
    }

    // ── Policy ──

    /// Whether `forms`' value is in the request: in the URL, a header
    /// (also inside a Basic credential) or the body.
    fn find_value(
        req: &Request,
        body: &mut LazyBody,
        forms: &SecretForms,
    ) -> Result<bool, DecodeError> {
        if forms.occurs(req.url().as_bytes()) {
            return Ok(true);
        }
        for (_, v) in header_items(&req.headers) {
            if forms.occurs(&v) || rewrite_basic_auth(&v, forms.raw(), forms.raw()).is_some() {
                return Ok(true);
            }
        }
        let content = body.get(&req.headers, &req.body)?;
        Ok(!content.is_empty() && forms.occurs(content))
    }

    /// Whether `rule`'s placeholder is in the request (also inside a Basic
    /// credential, so the Basic-aware substitution is reached).
    fn find_placeholder(
        req: &Request,
        body: &mut LazyBody,
        rule: &Rule,
    ) -> Result<bool, DecodeError> {
        let ph = rule.placeholder.as_bytes();
        if contains(req.url().as_bytes(), ph) {
            return Ok(true);
        }
        for (_, v) in header_items(&req.headers) {
            if contains(&v, ph) || rewrite_basic_auth(&v, ph, ph).is_some() {
                return Ok(true);
            }
        }
        let content = body.get(&req.headers, &req.body)?;
        Ok(!content.is_empty() && contains(content, ph))
    }

    fn literal_block(rule: &Rule, host: &str, what: &str) -> Verdict {
        Verdict::new(
            INSPECTOR_NAME,
            Action::Block,
            format!(
                "literal secret value {} found in outbound {what} to {host}",
                rule.name
            ),
            Severity::Critical,
        )
    }

    fn minted_block(rule: &Rule, host: &str, what: &str) -> Verdict {
        Verdict::new(
            INSPECTOR_NAME,
            Action::Block,
            format!(
                "literal secret value {} (a token its {} transform minted) found in outbound {what} to {host}",
                rule.name, rule.transform
            ),
            Severity::Critical,
        )
    }

    fn placeholder_flag(rule: &Rule, host: &str) -> Verdict {
        Verdict::new(
            INSPECTOR_NAME,
            Action::Flag,
            format!(
                "placeholder {} sent to unauthorized domain {host}",
                rule.name
            ),
            Severity::Error,
        )
    }

    fn plain_http_flag(rule: &Rule, host: &str, what: &str) -> Verdict {
        Verdict::new(
            INSPECTOR_NAME,
            Action::Flag,
            format!(
                "placeholder {} not injected: {what} to {host} is not encrypted (set allow_plain_http on the rule to inject over plain http)",
                rule.name
            ),
            Severity::Error,
        )
    }

    /// Check the request against the rules without modifying it.
    ///
    /// Block when a real value (in any of its forms) heads for a host
    /// outside its rule's `inject_to`, or anywhere at all for a rule with
    /// a transform (the cage never legitimately holds the underlying
    /// credential); block a minted token outside `inject_to`; flag a
    /// placeholder sent where it will not be injected: to a host outside
    /// `inject_to`, or in a cleartext request the rule does not allow.
    /// `redact_to` hosts are not checked.
    ///
    /// # Errors
    ///
    /// The body had to be read and its Content-Encoding cannot be removed.
    pub fn check_injection_policy(&self, req: &Request) -> Result<Option<Verdict>, DecodeError> {
        let state = self.snapshot();
        if !self.has_anything(&state) {
            return Ok(None);
        }
        let host = req.host.to_lowercase();
        if !state.redact_to.is_empty() && domain_matches(&host, &state.redact_to) {
            return Ok(None);
        }
        let mut body = LazyBody::request(&self.bounds);
        for rule in &state.rules {
            let forms = self.forms_for(&rule.real_value, &rule.placeholder, &rule.name);
            if Self::find_value(req, &mut body, &forms)? {
                if rule.transform_impl.is_none()
                    && !rule.inject_to.is_empty()
                    && domain_matches(&host, &rule.inject_to)
                {
                    continue;
                }
                return Ok(Some(Self::literal_block(rule, &host, "request")));
            }
        }
        for (rule, token) in self.minted(&state) {
            let forms = self.forms_for(&token, &rule.placeholder, &rule.name);
            if !Self::find_value(req, &mut body, &forms)? {
                continue;
            }
            if !rule.inject_to.is_empty() && domain_matches(&host, &rule.inject_to) {
                continue;
            }
            return Ok(Some(Self::minted_block(&rule, &host, "request")));
        }
        for rule in &state.rules {
            if !Self::find_placeholder(req, &mut body, rule)? {
                continue;
            }
            if rule.inject_to.is_empty() || !domain_matches(&host, &rule.inject_to) {
                return Ok(Some(Self::placeholder_flag(rule, &host)));
            }
            if !rule.injects_over(&req.scheme) {
                return Ok(Some(Self::plain_http_flag(rule, &host, "request")));
            }
        }
        Ok(None)
    }

    // ── Injection ──

    /// Replace placeholders with real values for every rule whose
    /// `inject_to` covers the request's host; on a `redact_to` host,
    /// redact real values instead. Returns the names acted on.
    ///
    /// A rule is skipped, its placeholder left as sent, for a request that
    /// leaves in cleartext unless it sets `allow_plain_http`
    /// ([`Injector::check_injection_policy`] flags that request).
    ///
    /// A rule with a transform calls it here (possibly a blocking mint);
    /// a transform failure leaves that rule's placeholder in place.
    ///
    /// # Errors
    ///
    /// The body could not be decoded, or a rewritten URL does not parse.
    pub fn inject_request(&self, req: &mut Request) -> Result<Vec<String>, InjectError> {
        let state = self.snapshot();
        if !self.has_anything(&state) {
            return Ok(Vec::new());
        }
        let host = req.host.to_lowercase();
        if !state.redact_to.is_empty() && domain_matches(&host, &state.redact_to) {
            return self.redact_request(req);
        }
        let mut body = LazyBody::request(&self.bounds);
        let result = Self::inject_rules(&state, &host, req, &mut body);
        body.finish(&mut req.headers, &mut req.body);
        if let Ok(names) = &result
            && !names.is_empty()
        {
            Self::remember_basic(&state, names, &req.headers);
        }
        result
    }

    /// After injection: remember each Basic credential now in `headers`
    /// that holds a short value of a rule in `injected`, so that a
    /// response echoing the header's base64 is redacted (see
    /// [`Rule::basic_credentials`]).
    fn remember_basic(state: &RuleSet, injected: &[String], headers: &Headers) {
        for (_, v) in header_items(headers) {
            let Some(credential) = basic_credential(&v) else {
                continue;
            };
            if credential.len() < B64_MIN_BYTES {
                continue;
            }
            for rule in state.rules.iter().filter(|r| injected.contains(&r.name)) {
                let mut values = rule.minted_values();
                if rule.transform_impl.is_none() {
                    values.push(rule.real_value.clone());
                }
                for value in values {
                    if value.len() < B64_MIN_BYTES && credential.contains(&value) {
                        rule.remember_basic(&credential, &value);
                    }
                }
            }
        }
    }

    fn inject_rules(
        state: &RuleSet,
        host: &str,
        req: &mut Request,
        body: &mut LazyBody,
    ) -> Result<Vec<String>, InjectError> {
        let mut names = Vec::new();
        for rule in &state.rules {
            if !Self::find_placeholder(req, body, rule)? {
                continue;
            }
            if rule.inject_to.is_empty() || !domain_matches(host, &rule.inject_to) {
                continue;
            }
            // Before the transform runs: a request that will not be
            // injected must not mint a token either.
            if !rule.injects_over(&req.scheme) {
                continue;
            }
            let Some(value) = rule.the_value() else {
                continue;
            };
            let mut injected = false;
            if rule.inject_body {
                // Path and query only: the destination was judged
                // before injection and must not move.
                injected |= inject_url(req, &rule.placeholder, &value)?;
            }
            let (ph, value) = (rule.placeholder.as_bytes(), value.as_bytes());
            if rule.inject_body {
                for (k, v) in header_items(&req.headers) {
                    if !rule.may_inject_header(&String::from_utf8_lossy(&k)) {
                        continue;
                    }
                    if contains(&v, ph) {
                        set_header(&mut req.headers, &k, replace_all(&v, ph, value));
                        injected = true;
                    }
                }
                let content = body.get(&req.headers, &req.body)?;
                if !content.is_empty() && contains(content, ph) {
                    let new = replace_all(content, ph, value);
                    body.set(new);
                    injected = true;
                }
            } else {
                for (k, v) in header_items(&req.headers) {
                    if !rule.is_auth_header(&String::from_utf8_lossy(&k)) {
                        continue;
                    }
                    if contains(&v, ph) {
                        set_header(&mut req.headers, &k, replace_all(&v, ph, value));
                        injected = true;
                    } else if let Some(new) = rewrite_basic_auth(&v, ph, value) {
                        set_header(&mut req.headers, &k, new);
                        injected = true;
                    }
                }
            }
            if injected {
                names.push(rule.name.clone());
            }
        }
        Ok(names)
    }

    // ── Redaction ──

    /// Swap every secret (real values and live minted tokens, in every
    /// form) in the request's URL, headers (also inside a Basic
    /// credential) and body back to its placeholder. Used for `redact_to`
    /// hosts at injection time and on every request before capture stores
    /// it. Returns the names of the rules whose values were found.
    ///
    /// # Errors
    ///
    /// The body could not be decoded, or the redacted URL does not parse.
    pub fn redact_request(&self, req: &mut Request) -> Result<Vec<String>, InjectError> {
        let mut body = LazyBody::request(&self.bounds);
        let result = self.redact_request_values(req, &mut body);
        body.finish(&mut req.headers, &mut req.body);
        result
    }

    fn redact_request_values(
        &self,
        req: &mut Request,
        body: &mut LazyBody,
    ) -> Result<Vec<String>, InjectError> {
        let mut names: Vec<String> = Vec::new();
        let all = self.redaction_forms();
        if all.is_empty() {
            return Ok(names);
        }
        let mut found = vec![false; all.len()];
        for (forms, found) in all.iter().zip(found.iter_mut()) {
            if let Some(url) = forms.redact_text(&req.url()) {
                set_url(req, &url).map_err(InjectError::Url)?;
                *found = true;
            }
            *found |= redact_headers(&mut req.headers, forms);
        }
        let content = body.get(&req.headers, &req.body)?;
        if !content.is_empty()
            && let Some(new) = redact_all(&all, content, &mut found)
        {
            body.set(new);
        }
        add_names(&mut names, &all, &found);
        Ok(names)
    }

    /// Swap every secret in the response's headers and body back to its
    /// placeholder, regardless of host. Returns the names found.
    ///
    /// # Errors
    ///
    /// The body could not be decoded (only read when there is a secret to
    /// look for).
    pub fn redact_response(&self, resp: &mut Response) -> Result<Vec<String>, DecodeError> {
        let body = LazyBody::response(&self.bounds);
        self.redact_response_body(resp, body).0
    }

    /// [`Injector::redact_response`] for a body the caller already
    /// decoded (`None`: it has no Content-Encoding), so it is not decoded
    /// again. Also hands the decoded body back when redaction did not
    /// rewrite it, for the caller to reuse (capture records it); `None`
    /// when the response body is itself the decoded one.
    pub fn redact_response_decoded(
        &self,
        resp: &mut Response,
        decoded: Option<Vec<u8>>,
    ) -> (Result<Vec<String>, DecodeError>, Option<Vec<u8>>) {
        self.redact_response_body(resp, LazyBody::predecoded(decoded))
    }

    fn redact_response_body(
        &self,
        resp: &mut Response,
        mut body: LazyBody,
    ) -> (Result<Vec<String>, DecodeError>, Option<Vec<u8>>) {
        let mut names: Vec<String> = Vec::new();
        let result = (|| {
            let all = self.redaction_forms();
            if all.is_empty() {
                return Ok(());
            }
            let mut found = Self::redact_headers_with(&mut resp.headers, &all);
            for (hit, reason) in found
                .iter_mut()
                .zip(Self::redact_reason_with(&mut resp.reason, &all))
            {
                *hit |= reason;
            }
            let content = body.get(&resp.headers, &resp.body)?;
            if !content.is_empty()
                && let Some(new) = redact_all(&all, content, &mut found)
            {
                body.set(new);
            }
            add_names(&mut names, &all, &found);
            Ok(())
        })();
        let decoded = body.finish_keep(&mut resp.headers, &mut resp.body);
        (result.map(|()| names), decoded)
    }

    /// A redactor for a response body relayed in chunks, over the forms
    /// redaction swaps back right now; `None` when there is nothing to
    /// redact. Its output is byte-for-byte what
    /// [`Injector::redact_response`] makes of the whole (decoded) body.
    #[must_use]
    pub fn stream_redactor(&self) -> Option<StreamRedactor> {
        let forms = self.redaction_forms();
        (!forms.is_empty()).then(|| StreamRedactor::new(forms))
    }

    /// Redact a response's headers with `forms` (a stream redactor's),
    /// exactly as [`Injector::redact_response`] does; which forms were
    /// found, by index.
    #[must_use]
    pub fn redact_headers_with(headers: &mut Headers, forms: &[Arc<SecretForms>]) -> Vec<bool> {
        forms.iter().map(|f| redact_headers(headers, f)).collect()
    }

    /// Redact a response's HTTP/1 reason phrase with `forms`, as a header
    /// value is (the upstream chooses it, and it reaches the client and
    /// the capture file); which forms were found, by index.
    #[must_use]
    pub fn redact_reason_with(reason: &mut String, forms: &[Arc<SecretForms>]) -> Vec<bool> {
        forms
            .iter()
            .map(|f| f.redact_text(reason).map(|new| *reason = new).is_some())
            .collect()
    }

    /// `text` with every secret, in every form, swapped for its rule's
    /// placeholder, and the names of the rules whose secrets were found.
    #[must_use]
    pub fn redact_text(&self, text: &str) -> (String, Vec<String>) {
        let mut names: Vec<String> = Vec::new();
        if !self.has_anything(&self.snapshot()) {
            return (text.to_owned(), names);
        }
        let all = self.redaction_forms();
        let mut found = vec![false; all.len()];
        let text = redact_str_all(&all, text, &mut found).unwrap_or_else(|| text.to_owned());
        add_names(&mut names, &all, &found);
        (text, names)
    }

    /// [`Injector::redact_text`] without the names.
    #[must_use]
    pub fn redact_str(&self, text: &str) -> String {
        self.redact_text(text).0
    }

    /// Redact every string value in `record`, at any depth (object keys
    /// are left alone): what every audit record and capture inspector
    /// reason goes through before any sink.
    pub fn redact_json(&self, record: &mut Json) {
        fn walk(value: &mut Json, targets: &[Arc<SecretForms>]) {
            match value {
                Json::Str(s) => {
                    let mut found = vec![false; targets.len()];
                    if let Some(new) = redact_str_all(targets, s, &mut found) {
                        *s = new;
                    }
                }
                Json::Array(items) => items.iter_mut().for_each(|v| walk(v, targets)),
                Json::Object(pairs) => pairs.iter_mut().for_each(|(_, v)| walk(v, targets)),
                _ => {}
            }
        }
        if !self.has_anything(&self.snapshot()) {
            return;
        }
        let targets = self.redaction_forms();
        if targets.is_empty() {
            return;
        }
        walk(record, &targets);
    }

    // ── WebSocket ──

    /// [`Injector::check_injection_policy`] for one outbound WebSocket
    /// message on a connection whose upgrade request had `scheme`.
    #[must_use]
    pub fn check_ws_injection_policy(
        &self,
        content: &[u8],
        host: &str,
        scheme: &str,
    ) -> Option<Verdict> {
        let state = self.snapshot();
        if !self.has_anything(&state) {
            return None;
        }
        let host = host.to_lowercase();
        if !state.redact_to.is_empty() && domain_matches(&host, &state.redact_to) {
            return None;
        }
        for rule in &state.rules {
            if self
                .forms_for(&rule.real_value, &rule.placeholder, &rule.name)
                .occurs(content)
            {
                if rule.transform_impl.is_none()
                    && !rule.inject_to.is_empty()
                    && domain_matches(&host, &rule.inject_to)
                {
                    continue;
                }
                return Some(Self::literal_block(rule, &host, "WebSocket frame"));
            }
        }
        for (rule, token) in self.minted(&state) {
            if !self
                .forms_for(&token, &rule.placeholder, &rule.name)
                .occurs(content)
            {
                continue;
            }
            if !rule.inject_to.is_empty() && domain_matches(&host, &rule.inject_to) {
                continue;
            }
            return Some(Self::minted_block(&rule, &host, "WebSocket frame"));
        }
        for rule in &state.rules {
            if !contains(content, rule.placeholder.as_bytes()) {
                continue;
            }
            if rule.inject_to.is_empty() || !domain_matches(&host, &rule.inject_to) {
                return Some(Self::placeholder_flag(rule, &host));
            }
            // Only an `inject_body` rule injects into a frame at all.
            if rule.inject_body && !rule.injects_over(scheme) {
                return Some(Self::plain_http_flag(rule, &host, "WebSocket frame"));
            }
        }
        None
    }

    /// Inject into one outbound WebSocket message: only rules with
    /// `inject_body` (strict injection has no header to target here), for
    /// hosts in their `inject_to`, on a connection that is encrypted
    /// (`scheme` is the upgrade request's) or whose rule sets
    /// `allow_plain_http`; on a `redact_to` host, redact instead.
    #[must_use]
    pub fn inject_ws_content(
        &self,
        content: &[u8],
        host: &str,
        scheme: &str,
    ) -> (Vec<u8>, Vec<String>) {
        let state = self.snapshot();
        if !self.has_anything(&state) {
            return (content.to_vec(), Vec::new());
        }
        let host = host.to_lowercase();
        if !state.redact_to.is_empty() && domain_matches(&host, &state.redact_to) {
            return self.redact_ws_content(content);
        }
        let mut content = content.to_vec();
        let mut names = Vec::new();
        for rule in &state.rules {
            let ph = rule.placeholder.as_bytes();
            if !rule.inject_body || !contains(&content, ph) {
                continue;
            }
            if rule.inject_to.is_empty() || !domain_matches(&host, &rule.inject_to) {
                continue;
            }
            if !rule.injects_over(scheme) {
                continue;
            }
            let Some(value) = rule.the_value() else {
                continue;
            };
            content = replace_all(&content, ph, value.as_bytes());
            names.push(rule.name.clone());
        }
        (content, names)
    }

    /// Redact every secret in one WebSocket message.
    #[must_use]
    pub fn redact_ws_content(&self, content: &[u8]) -> (Vec<u8>, Vec<String>) {
        let mut names: Vec<String> = Vec::new();
        let all = self.redaction_forms();
        let mut found = vec![false; all.len()];
        let content = redact_all(&all, content, &mut found).unwrap_or_else(|| content.to_vec());
        add_names(&mut names, &all, &found);
        (content, names)
    }
}

impl crate::audit::Redactor for Injector {
    fn redact(&self, entry: &mut Json) {
        self.redact_json(entry);
    }
}

/// Redact one secret in every header (literal and encoded forms, else
/// inside a Basic credential); whether any changed.
fn redact_headers(headers: &mut Headers, forms: &SecretForms) -> bool {
    let mut found = false;
    for (k, v) in header_items(headers) {
        if let Some(new) = forms.redact(&v) {
            set_header(headers, &k, new);
            found = true;
        } else if let Some(new) = rewrite_basic_auth(&v, forms.raw(), forms.ph_raw()) {
            set_header(headers, &k, new);
            found = true;
        }
    }
    found
}

/// `str(value)` for a config scalar.
fn coerce_to_string(value: &Value) -> Option<String> {
    match value {
        Value::String(s) => Some(s.clone()),
        Value::Number(n) => Some(n.to_string()),
        Value::Bool(b) => Some(if *b { "True" } else { "False" }.into()),
        _ => None,
    }
}

/// A stable spelling of a config value with mapping keys sorted, for
/// telling an unchanged `transform_config` from a changed one.
fn canonical(value: &Value) -> String {
    match value {
        Value::Null => "null".into(),
        Value::Bool(b) => b.to_string(),
        Value::Number(n) => n.to_string(),
        Value::String(s) => format!("{s:?}"),
        Value::Sequence(items) => format!(
            "[{}]",
            items.iter().map(canonical).collect::<Vec<_>>().join(",")
        ),
        Value::Mapping(m) => {
            let mut pairs: Vec<String> = m
                .iter()
                .map(|(k, v)| format!("{}:{}", canonical(k), canonical(v)))
                .collect();
            pairs.sort();
            format!("{{{}}}", pairs.join(","))
        }
        Value::Tagged(t) => canonical(&t.value),
    }
}

fn build_rule(
    entry: &Mapping,
    lookup: &dyn Fn(&str) -> String,
    build: TransformFactory<'_>,
    old_transforms: &mut HashMap<TransformKey, Arc<dyn Transform>>,
    new_transforms: &mut HashMap<TransformKey, Arc<dyn Transform>>,
) -> Option<Rule> {
    let env_name = config::as_str(entry.get("env"))
        .unwrap_or_default()
        .to_owned();
    let placeholder = config::as_str(entry.get("placeholder"))
        .unwrap_or_default()
        .to_owned();
    if placeholder.is_empty() {
        eprintln!("secret_injection: rule {env_name} has no placeholder, skipping");
        return None;
    }
    let inject_to: Vec<String> = config::str_list(entry.get("inject_to"))
        .iter()
        .map(|d| d.to_lowercase())
        .collect();
    let real_value = lookup(&env_name);
    if real_value.is_empty() {
        eprintln!(
            "secret_injection: no value for {env_name} (unset, or staged file empty/unreadable), skipping rule"
        );
        return None;
    }
    // The value is first seen here for the sources the host never reads
    // (`env:`, `cmd:`, a store written by hand).
    if let Some(warning) =
        agentcage_core::config::secret::weak_secret_warning(&env_name, &real_value)
    {
        eprintln!("secret_injection: warning: {warning}");
    }
    let inject_body = entry.get("inject_body").is_some_and(config::truthy);
    let inject_headers: Vec<String> = match entry.get("inject_headers") {
        Some(Value::Sequence(items)) => items
            .iter()
            .filter_map(coerce_to_string)
            .map(|h| h.trim_matches(crate::text::is_strip_space).to_owned())
            .collect(),
        _ => Vec::new(),
    };
    // A real boolean only: `"false"` is a truthy string, and this key
    // sends a credential in cleartext.
    let allow_plain_http = matches!(entry.get("allow_plain_http"), Some(Value::Bool(true)));
    let transform = config::as_str(entry.get("transform"))
        .unwrap_or_default()
        .to_owned();
    let mut transform_impl = None;
    if !transform.is_empty() {
        let tcfg = match entry.get("transform_config") {
            Some(v) if config::truthy(v) => v.clone(),
            _ => Value::Mapping(Mapping::new()),
        };
        let key = (
            env_name.clone(),
            transform.clone(),
            canonical(&tcfg),
            real_value.clone(),
        );
        let instance = match new_transforms
            .get(&key)
            .cloned()
            .or_else(|| old_transforms.remove(&key))
        {
            Some(instance) => instance,
            None => match build(&transform, &real_value, &tcfg) {
                Ok(instance) => instance,
                Err(e) => {
                    eprintln!(
                        "secret_injection: transform {transform} for {env_name} failed to initialize: {e} — skipping rule"
                    );
                    return None;
                }
            },
        };
        new_transforms.insert(key, instance.clone());
        transform_impl = Some(instance);
    }
    Some(Rule {
        name: env_name,
        placeholder,
        real_value,
        inject_to,
        transform,
        transform_impl,
        inject_body,
        inject_headers,
        allow_plain_http,
        recent: Mutex::new(Vec::new()),
        basic: Mutex::new(Vec::new()),
    })
}

#[cfg(test)]
mod tests;
