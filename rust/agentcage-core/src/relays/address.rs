//! The SMTP envelope address grammar the relay and its config share.
//!
//! The SMTP relay decides who a cage may write to from the text of
//! `MAIL FROM:` and `RCPT TO:`, and then sends an address upstream. Both
//! have to read that text the same way the upstream will, so the grammar
//! is the strict one of RFC 5321 §4.1.2 and nothing else is let through:
//! an address the relay cannot parse is refused, never guessed at and
//! never forwarded. A lenient reading is what made the recipient
//! allowlist bypassable: `<evil@evil.test (.example.com>` "ended with"
//! `.example.com`, and a mail server that still honours RFC 822 comments
//! delivered it to `evil@evil.test`.
//!
//! The same parser checks the addresses and domains an operator writes
//! under `policy.sender_allowlist` and `policy.recipient_allowlist`, so a
//! config entry that could never match an envelope address is refused
//! when the config is read.
//!
//! What is accepted:
//!
//! - `Mailbox` = `Local-part "@" ( Domain / address-literal )`.
//! - `Local-part` is a dot-atom or a quoted string. Non-ASCII characters
//!   are allowed in it (the relay advertises `SMTPUTF8`), but no control
//!   or whitespace character of any script.
//! - `Domain` is dot-separated letter-digit-hyphen labels, ASCII only: an
//!   internationalised domain is written in its `xn--` form, which is the
//!   only form an allowlist entry can take. No trailing dot.
//! - An address literal is `[1.2.3.4]` or `[IPv6:…]`. It never matches a
//!   domain allowlist.
//!
//! Source routes (`<@a,@b:user@c>`), comments, whitespace, control
//! characters and a second unquoted `@` are all refused.

use std::fmt;
use std::net::{Ipv4Addr, Ipv6Addr};

/// Why some text is not an address, a domain or a path argument.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AddressError(&'static str);

impl AddressError {
    /// The reason, as a phrase that completes "…: {reason}".
    #[must_use]
    pub fn reason(&self) -> &'static str {
        self.0
    }
}

impl fmt::Display for AddressError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.0)
    }
}

/// One parsed `local@domain`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Mailbox {
    /// The local part in canonical form: a dot-atom as is, anything else
    /// as a quoted string with only `"` and `\` escaped.
    local: String,
    /// The domain as written (its case kept), or the address literal
    /// with its brackets.
    domain: String,
    literal: bool,
}

impl Mailbox {
    /// Parse `local@domain`, the whole of `text`.
    ///
    /// # Errors
    ///
    /// `text` is not exactly one RFC 5321 `Mailbox`.
    pub fn parse(text: &str) -> Result<Self, AddressError> {
        let (local, rest) = parse_local(text)?;
        let Some(domain) = rest.strip_prefix('@') else {
            return Err(AddressError("no @domain"));
        };
        Self::build(local, domain)
    }

    fn build(local: String, domain: &str) -> Result<Self, AddressError> {
        let literal = domain.starts_with('[');
        if literal {
            check_literal(domain)?;
        } else {
            check_domain(domain)?;
        }
        Ok(Self {
            local,
            domain: domain.to_owned(),
            literal,
        })
    }

    /// The canonical `local@domain`: what is sent upstream and recorded.
    #[must_use]
    pub fn address(&self) -> String {
        format!("{}@{}", self.local, self.domain)
    }

    /// [`Self::address`] lower-cased: what exact-address lists compare.
    #[must_use]
    pub fn key(&self) -> String {
        self.address().to_lowercase()
    }

    /// The domain, unless the mailbox names an address literal.
    #[must_use]
    pub fn domain(&self) -> Option<&str> {
        (!self.literal).then_some(self.domain.as_str())
    }

    /// Whether the local part holds a character mail servers have used
    /// to route through one domain to another: `%` (`user%other@here`),
    /// `!` (`other!user@here`) or, inside quotes, `@`
    /// (`"user@other"@here`). A server that is the final destination for
    /// `here` may strip its own domain and deliver to `other` (Postfix's
    /// `allow_percent_hack` and `swap_bangpath` are on by default), so
    /// such an address being "at" a domain says little about where the
    /// mail ends up.
    #[must_use]
    pub fn has_routing_local_part(&self) -> bool {
        self.local.contains(['%', '!', '@'])
    }

    /// Whether the mailbox is at `allowed` or at a subdomain of it,
    /// compared label by label and case-insensitively. An address
    /// literal is in no domain.
    #[must_use]
    pub fn in_domain(&self, allowed: &str) -> bool {
        let Some(domain) = self.domain() else {
            return false;
        };
        let mut have = domain.rsplit('.');
        !allowed.is_empty()
            && allowed.rsplit('.').all(|want| {
                have.next()
                    .is_some_and(|got| got.eq_ignore_ascii_case(want))
            })
    }
}

/// Check that `text` is a domain an allowlist can name: dot-separated
/// letter-digit-hyphen labels, ASCII only.
///
/// # Errors
///
/// `text` is not such a domain.
pub fn check_domain(text: &str) -> Result<(), AddressError> {
    if text.is_empty() {
        return Err(AddressError("empty domain"));
    }
    if !text.is_ascii() {
        return Err(AddressError(
            "domain is not ASCII (write an internationalised domain in its xn-- form)",
        ));
    }
    if text.len() > 255 {
        return Err(AddressError("domain longer than 255 characters"));
    }
    if text.ends_with('.') {
        return Err(AddressError("domain ends with a dot"));
    }
    if text.split('.').all(is_label) {
        Ok(())
    } else {
        Err(AddressError(
            "domain is not dot-separated labels of letters, digits and hyphens",
        ))
    }
}

/// One label: 1 to 63 letters, digits and hyphens, no hyphen at either
/// end.
fn is_label(label: &str) -> bool {
    let bytes = label.as_bytes();
    (1..=63).contains(&bytes.len())
        && bytes
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || *b == b'-')
        && bytes.first() != Some(&b'-')
        && bytes.last() != Some(&b'-')
}

/// `[1.2.3.4]` or `[IPv6:…]`.
fn check_literal(text: &str) -> Result<(), AddressError> {
    let bad = AddressError("address literal is not [IPv4] or [IPv6:address]");
    let inner = text
        .strip_prefix('[')
        .and_then(|rest| rest.strip_suffix(']'))
        .ok_or(bad)?;
    if inner.parse::<Ipv4Addr>().is_ok() {
        return Ok(());
    }
    match (inner.get(..5), inner.get(5..)) {
        (Some(tag), Some(address))
            if tag.eq_ignore_ascii_case("IPv6:") && address.parse::<Ipv6Addr>().is_ok() =>
        {
            Ok(())
        }
        _ => Err(bad),
    }
}

/// A character outside ASCII that may appear in a local part: anything
/// but a control or whitespace character.
fn utf8_text(c: char) -> bool {
    !c.is_ascii() && !c.is_control() && !c.is_whitespace()
}

/// RFC 5322 `atext`, plus [`utf8_text`].
fn atext(c: char) -> bool {
    c.is_ascii_alphanumeric() || "!#$%&'*+-/=?^_`{|}~".contains(c) || utf8_text(c)
}

/// RFC 5321 `qtextSMTP`, plus [`utf8_text`].
fn qtext(c: char) -> bool {
    matches!(c, ' ' | '!' | '#'..='[' | ']'..='~') || utf8_text(c)
}

fn is_dot_atom(text: &str) -> bool {
    !text.is_empty()
        && text
            .split('.')
            .all(|atom| !atom.is_empty() && atom.chars().all(atext))
}

/// The local part at the start of `text`, in canonical form, and what
/// follows it.
fn parse_local(text: &str) -> Result<(String, &str), AddressError> {
    let Some(quoted) = text.strip_prefix('"') else {
        let end = text.find('@').unwrap_or(text.len());
        let local = &text[..end];
        if local.is_empty() {
            return Err(AddressError("empty local part"));
        }
        if !is_dot_atom(local) {
            return Err(AddressError(
                "local part has a character that needs a quoted string, or a misplaced dot",
            ));
        }
        return Ok((local.to_owned(), &text[end..]));
    };
    let bad = AddressError("quoted local part has a character that is not allowed");
    let mut content = String::new();
    let mut chars = quoted.char_indices();
    while let Some((at, c)) = chars.next() {
        match c {
            '"' => return Ok((canonical_local(&content), &quoted[at + 1..])),
            '\\' => match chars.next() {
                Some((_, escaped)) if (' '..='~').contains(&escaped) => content.push(escaped),
                _ => return Err(bad),
            },
            c if qtext(c) => content.push(c),
            _ => return Err(bad),
        }
    }
    Err(AddressError("quoted local part is not closed"))
}

/// A local part's content the one way it is written: bare when it is a
/// dot-atom, quoted otherwise.
fn canonical_local(content: &str) -> String {
    if is_dot_atom(content) {
        return content.to_owned();
    }
    let mut out = String::with_capacity(content.len() + 2);
    out.push('"');
    for c in content.chars() {
        if matches!(c, '"' | '\\') {
            out.push('\\');
        }
        out.push(c);
    }
    out.push('"');
    out
}

/// One ESMTP parameter after a path: `KEYWORD` or `KEYWORD=value`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Parameter {
    /// The keyword, as written.
    pub keyword: String,
    /// The value, when there is one.
    pub value: Option<String>,
}

/// The argument of `MAIL FROM:` or `RCPT TO:`, parsed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PathArgument {
    /// The mailbox; `None` for the null path `<>`.
    pub mailbox: Option<Mailbox>,
    /// The ESMTP parameters that followed, each checked for syntax.
    pub parameters: Vec<Parameter>,
}

/// Parse what follows `MAIL FROM:` or `RCPT TO:` on a command line.
///
/// The path is `<mailbox>`, `<>`, or a bare `mailbox` (which some
/// clients send; it then runs to the first space). Spaces between the
/// colon and the path are skipped. After the path come space-separated
/// ESMTP parameters.
///
/// # Errors
///
/// The argument holds a control character or bytes that are not UTF-8,
/// its path is not exactly one of the forms above, or a parameter is not
/// `keyword[=value]`.
pub fn parse_path_argument(argument: &[u8]) -> Result<PathArgument, AddressError> {
    if argument.iter().any(u8::is_ascii_control) {
        return Err(AddressError("control character"));
    }
    let Ok(text) = std::str::from_utf8(argument) else {
        return Err(AddressError("not UTF-8"));
    };
    let text = text.trim_start_matches(' ');
    if text.is_empty() {
        return Err(AddressError("no address"));
    }
    let (mailbox, tail) = if let Some(body) = text.strip_prefix('<') {
        if let Some(tail) = body.strip_prefix('>') {
            (None, tail)
        } else if body.starts_with('@') {
            return Err(AddressError("source routes are not accepted"));
        } else {
            let (local, rest) = parse_local(body)?;
            let Some(rest) = rest.strip_prefix('@') else {
                return Err(AddressError("no @domain"));
            };
            let Some(close) = rest.find('>') else {
                return Err(AddressError("no closing >"));
            };
            (
                Some(Mailbox::build(local, &rest[..close])?),
                &rest[close + 1..],
            )
        }
    } else {
        let end = text.find(' ').unwrap_or(text.len());
        (Some(Mailbox::parse(&text[..end])?), &text[end..])
    };
    if !tail.is_empty() && !tail.starts_with(' ') {
        return Err(AddressError("text after the address"));
    }
    let parameters = tail
        .split(' ')
        .filter(|token| !token.is_empty())
        .map(parse_parameter)
        .collect::<Result<_, _>>()?;
    Ok(PathArgument {
        mailbox,
        parameters,
    })
}

/// RFC 5321 `esmtp-param`: a keyword of letters, digits and hyphens that
/// starts with a letter or digit, then optionally `=` and a value of
/// printable ASCII without `=` or space.
fn parse_parameter(token: &str) -> Result<Parameter, AddressError> {
    let bad = AddressError("parameter is not keyword[=value]");
    let (keyword, value) = match token.split_once('=') {
        Some((keyword, value)) => (keyword, Some(value)),
        None => (token, None),
    };
    let keyword_ok = keyword
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        && keyword
            .bytes()
            .next()
            .is_some_and(|b| b.is_ascii_alphanumeric());
    let value_ok = value.is_none_or(|value| {
        !value.is_empty() && value.bytes().all(|b| b.is_ascii_graphic() && b != b'=')
    });
    if keyword_ok && value_ok {
        Ok(Parameter {
            keyword: keyword.to_owned(),
            value: value.map(str::to_owned),
        })
    } else {
        Err(bad)
    }
}

#[cfg(test)]
mod tests {
    use super::{Mailbox, check_domain, parse_path_argument};

    fn address(argument: &str) -> Option<String> {
        parse_path_argument(argument.as_bytes())
            .ok()
            .and_then(|path| path.mailbox)
            .map(|mailbox| mailbox.address())
    }

    fn refused(argument: &[u8]) -> &'static str {
        parse_path_argument(argument)
            .expect_err("should refuse")
            .reason()
    }

    #[test]
    fn ordinary_paths_parse_to_their_address() {
        for (argument, want) in [
            ("<a@example.com>", "a@example.com"),
            ("  <a@example.com>", "a@example.com"),
            ("a@example.com", "a@example.com"),
            ("<a+tag@example.com>", "a+tag@example.com"),
            ("<first.last@sub.example.com>", "first.last@sub.example.com"),
            ("<A@EXAMPLE.Com>", "A@EXAMPLE.Com"),
            ("<a@localhost>", "a@localhost"),
            ("<a@xn--bcher-kva.example>", "a@xn--bcher-kva.example"),
            ("<a@[192.0.2.1]>", "a@[192.0.2.1]"),
            ("<a@[IPv6:2001:db8::1]>", "a@[IPv6:2001:db8::1]"),
            ("<jos\u{e9}@example.com>", "jos\u{e9}@example.com"),
            ("<a@example.com> SIZE=100 BODY=8BITMIME", "a@example.com"),
            ("<a@example.com> SMTPUTF8 ", "a@example.com"),
        ] {
            assert_eq!(address(argument).as_deref(), Some(want), "{argument:?}");
        }
    }

    #[test]
    fn a_quoted_local_part_is_written_one_way() {
        // Quotes that are not needed are dropped, so `"ops"@` and `ops@`
        // are the same entry of an exact-address list.
        assert_eq!(
            address(r#"<"ops"@example.com>"#).as_deref(),
            Some("ops@example.com")
        );
        assert_eq!(
            address(r#"<"a b"@example.com>"#).as_deref(),
            Some(r#""a b"@example.com"#)
        );
        assert_eq!(
            address(r#"<"a\ b"@example.com>"#).as_deref(),
            Some(r#""a b"@example.com"#)
        );
        assert_eq!(
            address(r#"<"a\"b\\c"@example.com>"#).as_deref(),
            Some(r#""a\"b\\c"@example.com"#)
        );
        // An `@`, `<`, `>` or parenthesis is text inside the quotes; the
        // domain is still what follows the closing quote.
        let mailbox = parse_path_argument(br#"<"evil@evil.test (x) <y>"@example.com>"#)
            .expect("parses")
            .mailbox
            .expect("a mailbox");
        assert_eq!(mailbox.domain(), Some("example.com"));
        assert_eq!(mailbox.address(), r#""evil@evil.test (x) <y>"@example.com"#);
    }

    #[test]
    fn the_null_path_has_no_mailbox() {
        let path = parse_path_argument(b"<> SIZE=1").expect("parses");
        assert_eq!(path.mailbox, None);
        assert_eq!(path.parameters.len(), 1);
    }

    #[test]
    fn parameters_are_keyword_and_optional_value() {
        let path = parse_path_argument(b"<a@example.com> SIZE=10 SMTPUTF8").expect("parses");
        let seen: Vec<(&str, Option<&str>)> = path
            .parameters
            .iter()
            .map(|p| (p.keyword.as_str(), p.value.as_deref()))
            .collect();
        assert_eq!(seen, [("SIZE", Some("10")), ("SMTPUTF8", None)]);
        for argument in [
            "<a@example.com> =1",
            "<a@example.com> SIZE=",
            "<a@example.com> SIZE=1=2",
            "<a@example.com> -X",
            "<a@example.com> K\u{e9}Y=1",
            "<a@example.com> KEY=v\u{e9}",
            "<a@example.com> <b@example.com>",
        ] {
            assert_eq!(
                refused(argument.as_bytes()),
                "parameter is not keyword[=value]",
                "{argument:?}"
            );
        }
    }

    #[test]
    fn anything_else_is_refused() {
        for argument in [
            // The allowlist bypasses: a comment or junk after the real
            // domain, ending in an allowlisted one.
            &b"<evil@evil.test (.example.com>"[..],
            b"<evil@evil.test\t.example.com>",
            b"<evil@evil.test .example.com>",
            b"evil@evil.test (.example.com",
            b"x@example.com>\rRCPT TO:<evil@evil.test\r.example.com",
            b"<a@example.com>\0",
            b"<a@example.com\n>",
            // More than one address, or text around one.
            b"<evil@evil.test>@example.com",
            b"<a@b@example.com>",
            b"<a@example.com>x",
            b"x <a@example.com>",
            b"<a<b@example.com>",
            b"< a@example.com >",
            b"<a@example.com",
            b"a@example.com>",
            // Source routes.
            b"<@relay.test:a@example.com>",
            b"<@a.test,@b.test:a@example.com>",
            // Local parts.
            b"<@example.com>",
            b"<.a@example.com>",
            b"<a.@example.com>",
            b"<a..b@example.com>",
            b"<a(c)@example.com>",
            b"<a b@example.com>",
            b"<\"a@example.com>",
            b"<\"a\"b@example.com>",
            b"<\"a\\\xc3\xa9\"@example.com>",
            b"<a\xc2\xa0b@example.com>",
            b"<a\xc2\x85b@example.com>",
            b"<a\xff@example.com>",
            // Domains.
            b"<a@>",
            b"<a>",
            b"a",
            b"<a@example.com.>",
            b"<a@.example.com>",
            b"<a@example..com>",
            b"<a@-example.com>",
            b"<a@example-.com>",
            b"<a@exa_mple.com>",
            b"<a@b\xc3\xbccher.example>",
            b"<a@example.com(comment)>",
            b"<a@[192.0.2.1>",
            b"<a@[192.0.2.256]>",
            b"<a@[2001:db8::1]>",
            b"<a@[IPv6:fe80::1%eth0]>",
            b"<a@[tag:whatever]>",
            b"<a@[192.0.2.1].example.com>",
            b"",
            b"   ",
        ] {
            assert!(
                parse_path_argument(argument).is_err(),
                "{:?} should be refused",
                String::from_utf8_lossy(argument)
            );
        }
        assert_eq!(
            refused(b"<@relay.test:a@example.com>"),
            "source routes are not accepted"
        );
    }

    #[test]
    fn domains_match_by_label() {
        let at = |address: &str| Mailbox::parse(address).expect("an address");
        assert!(at("a@example.com").in_domain("example.com"));
        assert!(at("a@EXAMPLE.com").in_domain("example.com"));
        assert!(at("a@example.com").in_domain("Example.COM"));
        assert!(at("a@ops.example.com").in_domain("example.com"));
        assert!(at("a@x.ops.example.com").in_domain("example.com"));
        assert!(!at("a@badexample.com").in_domain("example.com"));
        assert!(!at("a@example.com").in_domain("ops.example.com"));
        assert!(!at("a@example.com.evil.test").in_domain("example.com"));
        assert!(!at("a@com").in_domain("example.com"));
        assert!(!at("a@example.com").in_domain(""));
        assert!(!at("a@[192.0.2.1]").in_domain("192.0.2.1"));
        assert!(!at("a@[192.0.2.1]").in_domain("[192.0.2.1]"));
    }

    #[test]
    fn routing_characters_in_the_local_part_are_noticed() {
        let routes = |address: &str| {
            Mailbox::parse(address)
                .expect("an address")
                .has_routing_local_part()
        };
        assert!(routes("evil%evil.test@example.com"));
        assert!(routes("evil.test!evil@example.com"));
        assert!(routes(r#""evil@evil.test"@example.com"#));
        assert!(!routes("a+b@example.com"));
        assert!(!routes(r#""a b"@example.com"#));
    }

    #[test]
    fn exact_addresses_compare_lowercased_and_unquoted() {
        let key = |address: &str| Mailbox::parse(address).expect("an address").key();
        assert_eq!(key("Ops@Example.COM"), "ops@example.com");
        assert_eq!(key(r#""Ops"@example.com"#), "ops@example.com");
    }

    #[test]
    fn allowlist_domains_are_plain_ascii_domains() {
        for domain in [
            "example.com",
            "Example.COM",
            "localhost",
            "xn--bcher-kva.example",
        ] {
            assert!(check_domain(domain).is_ok(), "{domain:?}");
        }
        for domain in [
            "",
            ".example.com",
            "*.example.com",
            "example.com.",
            "@example.com",
            "b\u{fc}cher.example",
            "example.com ",
            "exa mple.com",
            "example.com\n",
            "[192.0.2.1]",
        ] {
            assert!(check_domain(domain).is_err(), "{domain:?}");
        }
    }
}
