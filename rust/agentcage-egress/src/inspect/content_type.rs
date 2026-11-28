//! The content-type mismatch inspector.
//!
//! A body declared as text (JSON, XML, `text/*`, form data) that is
//! actually high-entropy, or that carries a large base64 blob, is a
//! common way to disguise exfiltration as ordinary API traffic. On by
//! default; `content_type: false` turns it off.
//!
//! The declared media type is the `type/subtype` of the `Content-Type`
//! value, trimmed and lowercased. A request whose `Content-Type` values
//! name different media types is held to the text rules whatever they
//! are: which one the server honours is the sender's secret.

use std::sync::LazyLock;

use regex::Regex;

use super::config_values::{self, Num};
use super::{Action, Context, Inspector, Severity, Verdict};
use crate::config::Value;
use crate::json::Json;

/// The name verdicts and config sections use.
pub const NAME: &str = "content-type";

/// Content-type prefixes treated as text.
const TEXT_CT_PREFIXES: [&str; 5] = [
    "application/json",
    "application/xml",
    "text/",
    "application/x-www-form-urlencoded",
    "multipart/form-data",
];

/// `^[A-Za-z0-9+/=\-_\s]{64,}$`, multi-line. The pattern earlier releases
/// used counted U+001C–U+001F as `\s` too, which the `regex` crate's
/// Unicode `\s` does not, so they are added to the class explicitly. The
/// rest is a regular language, so the leftmost-first match the `regex`
/// crate finds is the one a backtracking search finds.
static BASE64_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(&format!("(?m)^[{BASE64_CLASS}]{{64,}}$")).expect("static pattern compiles")
});

/// The base64 scan's character class (without brackets).
pub(crate) const BASE64_CLASS: &str = r"A-Za-z0-9+/=\-_\s\x1C-\x1F";

/// Map a configured `action` string to a verdict action: `"block"`
/// blocks, anything else flags (the pipeline treats every non-`block`
/// verdict as a flag).
pub(crate) fn action_of(action: &str) -> Action {
    if action == "block" {
        Action::Block
    } else {
        Action::Flag
    }
}

/// What a request says its body's media type is.
#[derive(Debug, PartialEq, Eq)]
enum Declared {
    /// No `Content-Type`.
    None,
    /// One media type: `type/subtype`, trimmed and lowercased, parameters
    /// dropped.
    One(String),
    /// Several `Content-Type` values naming different media types.
    Conflicting,
}

/// `type/subtype` of one `Content-Type` value: what precedes the first
/// `;`, trimmed and lowercased (media types are case-insensitive).
fn media_type(value: &str) -> String {
    let main = value.split(';').next().unwrap_or_default();
    config_values::strip_space(main).to_lowercase()
}

/// The media type `ctx` declares.
///
/// [`Context::content_type`] is the `Content-Type` values folded with
/// `", "`, so it alone cannot tell two headers from one. The headers
/// themselves decide: values naming different media types conflict, and
/// so does a comma in a single value's media type, which is the same
/// thing spelt on one line.
fn declared_media_type(ctx: &Context) -> Declared {
    let own = media_type(&ctx.content_type);
    let mut from_headers = ctx
        .headers
        .iter()
        .filter(|(k, _)| k.eq_ignore_ascii_case("content-type"))
        .map(|(_, v)| media_type(v));
    let first = from_headers.next();
    if let Some(first) = &first
        && from_headers.any(|t| t != *first)
    {
        return Declared::Conflicting;
    }
    if !own.contains(',') {
        return if own.is_empty() {
            Declared::None
        } else {
            Declared::One(own)
        };
    }
    // The fold of a header repeated with one media type, or a comma
    // inside a single value.
    match first {
        Some(first) if !first.is_empty() && !first.contains(',') => Declared::One(first),
        _ => Declared::Conflicting,
    }
}

/// The content-type mismatch inspector.
#[derive(Clone, Debug, PartialEq)]
pub struct ContentTypeInspector {
    entropy_ceiling: Num,
    detect_base64: bool,
    base64_min_len: Num,
    action: Action,
    host_exempt_content_types: Vec<(String, Vec<String>)>,
}

impl ContentTypeInspector {
    /// Build from a config section. Defaults: `entropy_ceiling` 6.5,
    /// `detect_base64` true, `base64_min_len` 256, `action` block, no
    /// host exemptions.
    ///
    /// # Errors
    ///
    /// A key holds a value of the wrong type.
    pub fn from_config(section: &Value) -> Result<Self, String> {
        let map = config_values::section(section, NAME)?;
        Ok(Self {
            entropy_ceiling: config_values::num(map, "entropy_ceiling", Num::float(6.5), NAME)?,
            detect_base64: config_values::flag(map, "detect_base64", true),
            base64_min_len: config_values::num(map, "base64_min_len", Num::int(256), NAME)?,
            action: action_of(&config_values::string(map, "action", "block", NAME)?),
            host_exempt_content_types: config_values::host_lists(
                map,
                "host_exempt_content_types",
                NAME,
            )?,
        })
    }
}

impl Inspector for ContentTypeInspector {
    fn name(&self) -> &str {
        NAME
    }

    fn inspect_request(&self, ctx: &Context) -> Option<Verdict> {
        let raw = ctx.raw_body_text();
        let text = ctx.body_text.as_deref().filter(|t| !t.is_empty());
        if text.is_none() && raw.is_none() {
            return None;
        }
        let ct = ctx.content_type.as_str();
        match declared_media_type(ctx) {
            Declared::None => return None,
            // Which of the declared types the server honours is unknown,
            // so the body is held to the text rules and no host exemption
            // applies.
            Declared::Conflicting => {}
            Declared::One(media) => {
                if !TEXT_CT_PREFIXES.iter().any(|p| media.starts_with(p)) {
                    return None;
                }
                let host = ctx.host.to_lowercase();
                for (h, prefixes) in &self.host_exempt_content_types {
                    if config_values::host_matches(&host, h)
                        && prefixes
                            .iter()
                            .any(|p| media.starts_with(p.to_lowercase().as_str()))
                    {
                        return None;
                    }
                }
            }
        }

        if let Some(entropy) = ctx.body_entropy
            && entropy > self.entropy_ceiling.value
        {
            let mut v = Verdict::new(
                NAME,
                self.action,
                format!(
                    "content-type mismatch: {ct} declared but body entropy is {entropy:.2} (expected <{})",
                    self.entropy_ceiling.text
                ),
                Severity::Error,
            );
            v.metadata = vec![
                ("content_type".to_owned(), Json::string(ct)),
                ("entropy".to_owned(), Json::Float(entropy)),
                ("ceiling".to_owned(), self.entropy_ceiling.json.clone()),
            ];
            return Some(v);
        }

        // Both readings of the body: the charset is the sender's claim.
        if self.detect_base64
            && let Some(m) = [text, raw.as_deref()]
                .into_iter()
                .flatten()
                .find_map(|view| BASE64_RE.find(view))
        {
            // `len(match.group())`: code points.
            let len = m.as_str().chars().count();
            #[allow(clippy::cast_precision_loss)] // a body length, far below 2^53
            let long_enough = len as f64 >= self.base64_min_len.value;
            if long_enough {
                let mut v = Verdict::new(
                    NAME,
                    self.action,
                    format!("large base64 blob ({len} chars) in {ct} body"),
                    Severity::Warning,
                );
                v.metadata = vec![
                    ("content_type".to_owned(), Json::string(ct)),
                    (
                        "base64_length".to_owned(),
                        Json::Int(i64::try_from(len).unwrap_or(i64::MAX)),
                    ),
                ];
                return Some(v);
            }
        }
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 300 base64 characters on one line.
    fn blob() -> String {
        "QUJD".repeat(75)
    }

    /// The context the pipeline builds for a request with these
    /// `Content-Type` headers and this body.
    fn ctx(content_types: &[&str], body: &[u8]) -> Context {
        let content_type = content_types.join(", ");
        Context {
            host: "api.example.com".to_owned(),
            headers: content_types
                .iter()
                .map(|v| ("content-type".to_owned(), (*v).to_owned()))
                .collect(),
            body_text: Some(crate::text::decode_text(&content_type, body)),
            content_type,
            body_bytes: Some(bytes::Bytes::copy_from_slice(body)),
            body_size: body.len(),
            body_entropy: Some(super::super::shannon_entropy(body)),
            ..Context::default()
        }
    }

    fn inspect(config: &str, ctx: &Context) -> Option<Verdict> {
        let section: Value = serde_norway::from_str(config).unwrap();
        ContentTypeInspector::from_config(&section)
            .unwrap()
            .inspect_request(ctx)
    }

    fn blocked(content_types: &[&str], body: &[u8]) -> bool {
        inspect("{}", &ctx(content_types, body)).is_some_and(|v| v.action == Action::Block)
    }

    #[test]
    fn the_media_type_is_matched_whatever_its_case_and_spacing() {
        let body = blob();
        for ct in [
            "application/json",
            "Application/JSON",
            " APPLICATION/JSON ; charset=utf-8",
            "Text/Plain",
            "MULTIPART/form-data; boundary=x",
        ] {
            assert!(blocked(&[ct], body.as_bytes()), "{ct}");
        }
        assert!(!blocked(&["image/png"], body.as_bytes()));
        assert!(!blocked(&[], body.as_bytes()));
    }

    #[test]
    fn conflicting_content_types_are_held_to_the_text_rules() {
        let body = blob();
        for types in [
            &["image/png", "application/json"][..],
            &["application/json", "image/png"],
            &["image/png; a=1", "application/json"],
            &["image/png", "IMAGE/gif"],
            // The same conflict spelt in one header.
            &["image/png, application/json"],
        ] {
            assert!(blocked(types, body.as_bytes()), "{types:?}");
        }
        // A header repeated with one media type declares that type.
        assert!(!blocked(&["image/png", "Image/PNG; x=1"], body.as_bytes()));
        assert!(blocked(
            &["application/json", "application/json"],
            body.as_bytes()
        ));
    }

    #[test]
    fn a_host_exemption_needs_one_unambiguous_type() {
        let config = "host_exempt_content_types: {api.example.com: [Application/JSON]}";
        let body = blob();
        let exempt = |types: &[&str]| inspect(config, &ctx(types, body.as_bytes())).is_none();
        assert!(exempt(&["application/json"]));
        assert!(exempt(&["APPLICATION/json; charset=utf-8"]));
        assert!(!exempt(&["text/plain"]));
        assert!(!exempt(&["application/json", "text/plain"]));
    }

    #[test]
    fn a_claimed_charset_does_not_hide_a_base64_blob() {
        let body = blob();
        assert_eq!(body.len() % 4, 0);
        for ct in [
            "application/json; charset=utf-16le",
            "application/json; charset=utf-16be",
        ] {
            let c = ctx(&[ct], body.as_bytes());
            assert!(!c.body_text.as_deref().unwrap().contains("QUJD"), "{ct}");
            assert!(blocked(&[ct], body.as_bytes()), "{ct}");
        }
        let mut with_bom = b"\xff\xfe".to_vec();
        with_bom.extend_from_slice(format!("\n{body}").as_bytes());
        assert!(blocked(&["application/json"], &with_bom));
    }
}
