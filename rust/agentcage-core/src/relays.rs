//! Structural validation for `protocol_relays` entries.
//!
//! The validator on both sides of the trust boundary.
//!
//! # Why this module is not in [`crate::config`]
//!
//! Both the host (`cage create`, through the config parser) and the
//! egress (at start and on every reload, `agentcage-egress`'s
//! `relays::validate`) validate relay entries, and they have to refuse
//! the same configs with the same words. Two validators that refuse the
//! same config with different wording — or report a *different one* of
//! two problems first — send an operator round in circles. So there is
//! one implementation, here, and it stays free of the rest of the
//! config parser so the egress can take it alone.
//!
//! # The oracle is the contract fixture
//!
//! `tests/fixtures/contracts/validate_relay_entry.json` holds the
//! `(entry, ok, error)` cases covering every refusal branch, among them
//! the `order-*` cases pinning which of two problems is reported first.
//! `tests/contract_relay_entry.rs` asserts this module against it; the
//! egress takes this module unchanged, so that covers both sides. The
//! fixture was recorded when the host and the egress were separate
//! implementations, so it pins the messages deployed configs have
//! always seen. The unknown-key and SMTP allowlist cases were added
//! later, with the checks.
//!
//! # Lenient coercions
//!
//! The coercions are the ones earlier releases applied, and the awkward
//! parts are the point:
//!
//! - A missing key reads as `""`, and presence is decided by
//!   *truthiness* over the raw YAML value, so `name: 0` is missing and
//!   `name: 123` is present. [`crate::yaml::is_truthy`].
//! - The port truncates a float and turns any conversion failure into
//!   `port = 0`, so `993.7` is a valid port and `0.5` is not.
//! - `tls` is truthiness too, which makes the *string* `"false"`
//!   truthy, so `tls: "false"` leaves TLS on. That is a bug, and it is
//!   kept rather than fixed: it fails safe, and changing what an
//!   existing config means needs its own decision.
//! - The falsy-to-`""` default runs *before* the type check, so
//!   `ca_file: 0` is an empty path and `ca_file: 1` is a type error.
//!
//! The comments on each refusal explain *why* a config is refused
//! rather than accepted with a precedence rule.
//!
//! # Dependency-light
//!
//! This module reaches for [`crate::yaml`] and [`crate::value_fmt`] and
//! nothing in [`crate::config`] but its error type. In particular
//! `coerce_port` spells out its integer parsing itself rather than
//! borrowing the config parser's.

use std::borrow::Cow;

pub mod address;

use crate::config::ConfigError;
use crate::value_fmt::{coerce_to_string, display_value, kind_name};
use crate::yaml::{Mapping, Value, is_truthy};

/// The protocols a relay can speak.
///
/// Sorted, because [`validate_relay_type`]'s message lists them,
/// comma-separated, and the set is user-visible there. Pinned by
/// `shared_constants.json`.
pub const KNOWN_RELAY_TYPES: [&str; 2] = ["imap", "smtp"];

/// The IMAP write policies.
///
/// "organise" permits filing and flagging but refuses anything that
/// destroys mail — see the egress's IMAP relay. Sorted for the same reason as
/// [`KNOWN_RELAY_TYPES`], and pinned by `shared_constants.json`.
pub const WRITE_MODES: [&str; 3] = ["full", "none", "organise"];

/// Every key a relay `policy` may hold, for either relay type.
///
/// Sorted, because the unknown-key message lists them. A key outside
/// this set is refused rather than ignored: the relays read an absent
/// allowlist as "anyone", so a misspelt `recipient_allowlist` used to
/// open the relay to every recipient without a word.
pub const POLICY_KEYS: [&str; 12] = [
    "bypass_inspectors_for_allowlisted",
    "conn_rate_limit",
    "folder_allowlist",
    "folder_denylist",
    "idle_timeout_seconds",
    "max_message_bytes",
    "max_recipients",
    "readonly",
    "recipient_allowlist",
    "send_rate_limit",
    "sender_allowlist",
    "write_mode",
];

/// The keys of the mapping form of `policy.recipient_allowlist`.
pub const RECIPIENT_ALLOWLIST_KEYS: [&str; 2] = ["addresses", "domains"];

/// The policy keys holding a rate, in the order they are checked.
const RATE_KEYS: [&str; 2] = ["conn_rate_limit", "send_rate_limit"];

/// The units a rate may name, in their lowercase spelling.
///
/// Matched ASCII-case-insensitively.
pub const RATE_UNITS: [&str; 6] = ["sec", "s", "min", "m", "hour", "h"];

/// What a `source_validator` hook is.
///
/// Source-scheme validation is an optional callable because only the
/// host knows which schemes it can resolve. The host passes it; the
/// egress passes `None`.
///
/// It is `FnMut` so a test can record the arguments it receives —
/// which the fixture pins, in order, as `source_validator_calls`.
pub type SourceValidator<'a> = &'a mut dyn FnMut(&str) -> Result<(), ConfigError>;

/// `validate_relay_type` — the `type:` key.
///
/// # Errors
///
/// [`ConfigError::Value`] when the name is not one of
/// [`KNOWN_RELAY_TYPES`].
pub fn validate_relay_type(name: &str) -> Result<(), ConfigError> {
    if KNOWN_RELAY_TYPES.contains(&name) {
        return Ok(());
    }
    Err(ConfigError::value(format!(
        "unknown protocol_relays type: '{name}'. Valid: {}",
        KNOWN_RELAY_TYPES.join(", ")
    )))
}

/// Validate one `protocol_relays` YAML entry.
///
/// `source_validator` is called for `auth.user_source` and
/// `auth.password_source` if provided; pass `None` from contexts (like
/// the proxy container) where the canonical validator is not
/// importable.
///
/// # Errors
///
/// [`ConfigError::Value`] on any structural problem, with the message
/// the contract fixture pins, byte for byte.
// The checks are in one function, in their pinned order, for the
// same reason `config::parse::load` is one function: the order is
// observable. An entry with two problems reports whichever check comes
// first, and nine `order-*` fixture cases exist only to pin that.
#[allow(clippy::too_many_lines)]
pub fn validate_relay_entry(
    entry: &Value,
    mut source_validator: Option<SourceValidator<'_>>,
) -> Result<(), ConfigError> {
    let Value::Mapping(entry) = entry else {
        return Err(ConfigError::value(format!(
            "protocol_relays entry must be a mapping (got {})",
            kind_name(entry)
        )));
    };

    // An absent key is the empty string, an explicit null is None, and
    // both are falsy. The literal in the
    // message is of whatever was actually there, so a missing `listen`
    // reads `listen=''` and an explicit `listen: null` reads
    // `listen=None` — the operator can tell which mistake they made.
    let empty = Value::String(String::new());
    let name = entry.get("name").unwrap_or(&empty);
    let rtype = entry.get("type").unwrap_or(&empty);
    let listen = entry.get("listen").unwrap_or(&empty);
    if !(is_truthy(name) && is_truthy(rtype) && is_truthy(listen)) {
        return Err(ConfigError::value(format!(
            "protocol_relays entry requires name/type/listen (got name={}, type={}, listen={})",
            display_value(name),
            display_value(rtype),
            display_value(listen)
        )));
    }

    // `validate_relay_type` is handed the raw value coerced to text, and
    // its message puts it inside literal quotes rather than going
    // through `display_value()`. So a `type: 123` reads `'123'`.
    validate_relay_type(&coerce_to_string(rtype))?;

    // Every path from here names the relay — `protocol_relays[mail]` —
    // because a config with three relays has to say which one. Coerced
    // text again, not `display_value()`: no quotes around the name.
    let at = format!("protocol_relays[{}]", coerce_to_string(name));

    // ── upstream ────────────────────────────────────────
    let upstream = falsy_to_empty_mapping(entry.get("upstream"), &format!("{at}.upstream"))?;
    // Coercing whatever is there to text would turn `host: [1]` into the
    // string "[1]", which is non-empty and therefore "present" — a
    // config that validates and then fails DNS resolution with a name
    // nobody wrote. A string or nothing; anything else is named.
    let host = match upstream.get("host") {
        // A falsy host is the empty string, type unexamined: `host: 0`
        // and `host: []` both mean "absent" and get the
        // requires-host-and-port message, not a type complaint.
        Some(value) if is_truthy(value) => match value {
            Value::String(text) => text.clone(),
            other => {
                return Err(ConfigError::value(format!(
                    "{at}.upstream.host must be a string (got {})",
                    kind_name(other)
                )));
            }
        },
        _ => String::new(),
    };
    // `port: "993"` and `port: 993.7` coerce on purpose — YAML makes
    // both easy to write and both mean a port. `port: true` does not:
    // earlier releases coerced it to **1**, naming a port the operator
    // never wrote.
    //
    // Unlike `host` above, this refuses a *falsy* bool too. There is no
    // reading of `port: false` — or of `port: no`, which YAML 1.1 makes
    // the same thing — so the type message is more use than the range
    // one, whereas a falsy host has always been the ordinary spelling
    // of "absent".
    if matches!(upstream.get("port"), Some(Value::Bool(_))) {
        return Err(ConfigError::value(format!(
            "{at}.upstream.port must be a number (got bool) — note that YAML reads bare yes/no/on/off as booleans; quote the port if you meant a number"
        )));
    }
    let port = coerce_port(upstream.get("port"));
    if host.is_empty() || !(1..=65535).contains(&port) {
        return Err(ConfigError::value(format!(
            "{at}.upstream requires host and port in [1, 65535]"
        )));
    }

    // `bool(upstream.get("tls", True))`, not `is True`: the string
    // `"false"` is truthy, so `tls: "false"` leaves TLS ON. Wrong, and
    // wrong in the safe direction, so it is reproduced. See
    // `crate::yaml::is_truthy`.
    let tls = upstream.get("tls").is_none_or(is_truthy);
    let ca_file = falsy_to_empty_string(
        upstream.get("ca_file"),
        &format!("{at}.upstream.ca_file must be a path string"),
    )?;
    let ca_pem = falsy_to_empty_string(
        upstream.get("ca_pem"),
        &format!("{at}.upstream.ca_pem must be a PEM string"),
    )?;
    if !ca_pem.is_empty() && !ca_pem.contains("-----BEGIN CERTIFICATE-----") {
        return Err(ConfigError::value(format!(
            "{at}.upstream.ca_pem does not look like PEM — expected a \
             '-----BEGIN CERTIFICATE-----' block. To point at a file on disk, use \
             upstream.ca_file."
        )));
    }
    // ca_file is the operator-facing form; the CLI reads it and hands the
    // proxy the resolved ca_pem. Both set at once is ambiguous about
    // which one wins, so say so instead of picking silently.
    if !ca_file.is_empty() && !ca_pem.is_empty() {
        return Err(ConfigError::value(format!(
            "{at}.upstream sets both ca_file and ca_pem; use one. ca_file is read at \
             deploy time and becomes ca_pem in the proxy's config."
        )));
    }
    let servername = falsy_to_empty_string(
        upstream.get("tls_servername"),
        &format!("{at}.upstream.tls_servername must be a string"),
    )?;
    // These only mean something on a TLS connection. Silently ignoring
    // them on a plaintext upstream would read as "the certificate is
    // verified" in a config review when nothing is verified at all.
    if !tls {
        for (key, value) in [
            ("ca_file", &ca_file),
            ("ca_pem", &ca_pem),
            ("tls_servername", &servername),
        ] {
            if !value.is_empty() {
                return Err(ConfigError::value(format!(
                    "{at}.upstream.{key} requires upstream.tls: true (got tls: false, \
                     which connects in plaintext and verifies nothing)"
                )));
            }
        }
    }

    // ── policy ──────────────────────────────────────────
    //
    // `upstream` refuses a non-mapping outright; `policy` guarded with
    // `isinstance` and no else branch, so a mistyped `policy:` — a
    // list, a bare string — skipped every check below it in silence,
    // `write_mode` included. The relay then reached `policy.get(...)`
    // on a list and died with an `AttributeError` naming nothing. This
    // is the block that gates writes to a mailbox; both sides of the
    // boundary now say so.
    //
    // Falsy stays "absent": `policy: null` and `policy: []` normalise
    // to `{}` through `or {}` before the type is ever examined, so
    // only a *truthy* non-mapping is an error.
    match entry.get("policy") {
        Some(value) if is_truthy(value) && !matches!(value, Value::Mapping(_)) => {
            return Err(ConfigError::value(format!(
                "{at}.policy must be a mapping (got {})",
                kind_name(value)
            )));
        }
        _ => {}
    }
    if let Some(policy) = mapping_or_skip(entry.get("policy")) {
        validate_policy_keys(policy, &at)?;
        let mode = policy.get("write_mode");
        if let Some(mode) = mode.filter(|value| !matches!(value, Value::Null)) {
            let lowered = match mode {
                Value::String(text) => {
                    let lowered = text.to_lowercase();
                    WRITE_MODES
                        .contains(&lowered.as_str())
                        .then_some(lowered)
                        .ok_or(())
                }
                _ => Err(()),
            };
            let Ok(lowered) = lowered else {
                return Err(ConfigError::value(format!(
                    "{at}.policy.write_mode must be one of {} (got {})",
                    WRITE_MODES.join(", "),
                    display_value(mode)
                )));
            };
            // readonly is the older spelling of the same thing. Both set and
            // disagreeing is ambiguous, and guessing which the operator meant
            // is exactly the wrong call for a policy that gates writes.
            if let Some(readonly) = policy.get("readonly") {
                let implied = if is_truthy(readonly) { "none" } else { "full" };
                if implied != lowered {
                    return Err(ConfigError::value(format!(
                        "{at}.policy sets readonly={} and write_mode={}, which contradict. \
                         Use write_mode alone.",
                        display_value(readonly),
                        display_value(mode)
                    )));
                }
            }
        }
        for key in ["folder_allowlist", "folder_denylist"] {
            match policy.get(key) {
                None | Some(Value::Null | Value::Sequence(_)) => {}
                Some(other) => {
                    return Err(ConfigError::value(format!(
                        "{at}.policy.{key} must be a list (got {})",
                        kind_name(other)
                    )));
                }
            }
        }
        // The relays read these as `str(policy.get(key) or default)`, so
        // a falsy value is "absent" and gets the default. Anything else
        // that misses the grammar used to pass here and then fail at
        // egress start with `relay_init_failed`, after `cage create` had
        // reported success.
        for key in RATE_KEYS {
            match policy.get(key) {
                Some(value) if is_truthy(value) => {
                    let valid = matches!(value, Value::String(text) if is_rate_limit(text));
                    if !valid {
                        return Err(ConfigError::value(format!(
                            "{at}.policy.{key} must be a rate like '30/min': a count, '/', \
                             then a unit of sec, s, min, m, hour or h (got {})",
                            display_value(value)
                        )));
                    }
                }
                _ => {}
            }
        }
        validate_policy_allowlists(policy, &at)?;
    }

    // ── auth ────────────────────────────────────────────
    let auth = falsy_to_empty_mapping(entry.get("auth"), &format!("{at}.auth"))?;
    if let Some(validate_source) = source_validator.as_mut() {
        for key in ["user_source", "password_source"] {
            match auth.get(key) {
                Some(value) if is_truthy(value) => validate_source(&coerce_to_string(value))?,
                _ => {}
            }
        }
    }

    Ok(())
}

/// Refuse a `policy` key no relay reads.
///
/// `at` is the entry's path, `protocol_relays[mail]`. The egress's SMTP
/// loader calls this too, on the policy it is about to run.
///
/// # Errors
///
/// [`ConfigError::Value`] naming the first key outside [`POLICY_KEYS`].
pub fn validate_policy_keys(policy: &Mapping, at: &str) -> Result<(), ConfigError> {
    unknown_key(policy, &POLICY_KEYS, &format!("{at}.policy"))
}

/// Check the SMTP allowlists of a `policy`: their shape, and that every
/// entry is an address or domain the relay could match.
///
/// `sender_allowlist` is a list of addresses. `recipient_allowlist` is a
/// mapping of `addresses` and `domains` lists, or a plain list of
/// addresses. A null or absent value is an empty list, and an empty list
/// still means "anyone": what this closes is the ways to get one by
/// mistake — a misspelt key, a string where a list belongs, an entry
/// such as `*.example.com` or `Ops <ops@example.com>` that matches
/// nothing.
///
/// # Errors
///
/// [`ConfigError::Value`] naming the first problem.
pub fn validate_policy_allowlists(policy: &Mapping, at: &str) -> Result<(), ConfigError> {
    let senders = format!("{at}.policy.sender_allowlist");
    let recipients = format!("{at}.policy.recipient_allowlist");
    check_list(policy.get("sender_allowlist"), &senders, check_address)?;
    match policy.get("recipient_allowlist") {
        None | Some(Value::Null) => {}
        Some(list @ Value::Sequence(_)) => check_list(Some(list), &recipients, check_address)?,
        Some(Value::Mapping(allowlist)) => {
            unknown_key(allowlist, &RECIPIENT_ALLOWLIST_KEYS, &recipients)?;
            check_list(
                allowlist.get("addresses"),
                &format!("{recipients}.addresses"),
                check_address,
            )?;
            check_list(
                allowlist.get("domains"),
                &format!("{recipients}.domains"),
                check_allowlist_domain,
            )?;
        }
        Some(other) => {
            return Err(ConfigError::value(format!(
                "{recipients} must be a mapping with addresses and domains, or a list of \
                 addresses (got {})",
                kind_name(other)
            )));
        }
    }
    Ok(())
}

/// The first key of `mapping` that is not one of `known`, as an error.
fn unknown_key(mapping: &Mapping, known: &[&str], path: &str) -> Result<(), ConfigError> {
    for key in mapping.keys() {
        if !matches!(key, Value::String(text) if known.contains(&text.as_str())) {
            return Err(ConfigError::value(format!(
                "{path} has an unknown key {}. Valid: {}",
                display_value(key),
                known.join(", ")
            )));
        }
    }
    Ok(())
}

/// A null or absent value, or a list of strings that each pass `check`.
fn check_list(
    value: Option<&Value>,
    path: &str,
    check: fn(&str) -> Result<(), String>,
) -> Result<(), ConfigError> {
    let items = match value {
        None | Some(Value::Null) => return Ok(()),
        Some(Value::Sequence(items)) => items,
        Some(other) => {
            return Err(ConfigError::value(format!(
                "{path} must be a list (got {})",
                kind_name(other)
            )));
        }
    };
    for item in items {
        let Value::String(text) = item else {
            return Err(ConfigError::value(format!(
                "{path} entries must be strings (got {})",
                kind_name(item)
            )));
        };
        check(text).map_err(|problem| {
            ConfigError::value(format!("{path}: {} {problem}", display_value(item)))
        })?;
    }
    Ok(())
}

fn check_address(text: &str) -> Result<(), String> {
    address::Mailbox::parse(text)
        .map(|_| ())
        .map_err(|error| format!("is not an address like user@example.com ({error})"))
}

fn check_allowlist_domain(text: &str) -> Result<(), String> {
    address::check_domain(text).map_err(|error| {
        format!("is not a domain like example.com, which also covers its subdomains ({error})")
    })
}

/// Whether `text` is a rate both relays can parse.
///
/// The regex `^\s*(\d+)\s*/\s*(sec|s|min|m|hour|h)\s*$`, ASCII-only and
/// case-insensitive. Spelled out rather than pulled in from a regex
/// crate, and ASCII on purpose: whitespace is the ASCII set *including*
/// the vertical tab that `char::is_ascii_whitespace` leaves out, and a
/// Unicode `\d` or case fold would accept text (`١٠`, `ſ`) a reader
/// would not call a count or a unit.
#[must_use]
pub fn is_rate_limit(text: &str) -> bool {
    let space = |c: char| matches!(c, ' ' | '\t' | '\n' | '\r' | '\x0b' | '\x0c');
    let Some((count, unit)) = text.trim_matches(space).split_once('/') else {
        return false;
    };
    let count = count.trim_end_matches(space);
    let unit = unit.trim_start_matches(space).to_ascii_lowercase();
    !count.is_empty() && count.bytes().all(|b| b.is_ascii_digit()) && RATE_UNITS.contains(&&*unit)
}

/// The secret schemes a relay credential can use.
///
/// Narrower than [`crate::config::secret::KNOWN_SOURCE_SCHEMES`], the
/// set `validate_relay_entry`'s `source_validator` hook checks at
/// parse time. The relay resolves `auth.*_source` by the NAME after the
/// colon, from the staged secret files and env vars the egress unit
/// provides, and only two schemes put a value
/// there under that NAME:
///
/// - `env:NAME` — the secret store's entry NAME on podman and
///   apple-container (`Secret=<cage>.NAME`, the staged secret file), and
///   the host's `NAME` variable, copied into the guest, on vm;
/// - `systemd-creds:NAME` — decrypted from `NAME.cred` into the same
///   store entry by the egress unit's `ExecStartPre`.
///
/// `cmd:` cannot work: nothing runs a relay's command (the egress has no
/// shell, and `resolve_and_populate` materializes only injection rules
/// and agent keys), so its NAME is the command text and the quadlet
/// renders `Secret=<cage>.pass show mail`. `podman:` resolves on podman
/// only by coincidence and is never staged into a vm guest. This is the
/// same narrowing `agents.*.api_key` makes, for the same reason.
pub const RELAY_CREDENTIAL_SCHEMES: [&str; 2] = ["env", "systemd-creds"];

/// Check one relay credential source against [`RELAY_CREDENTIAL_SCHEMES`].
///
/// Host-only, and not part of the `validate_relay_entry` contract: the
/// egress passes no `source_validator` and never sees which scheme the
/// host used. It runs from `validate_config` rather than from the
/// parser, as `agents.*.api_key`'s scheme check does, so a stored
/// `cage.yaml` written before the check still loads and only the next
/// `cage create` / `cage update` refuses it.
///
/// `path` is the full key, e.g. `protocol_relays[mail].auth.user_source`.
/// An empty source passes: missing credentials are the relay's own
/// startup failure, not a scheme problem.
///
/// # Errors
///
/// [`ConfigError::Value`] for a source with no NAME, a `cmd:` source, or
/// any other scheme outside [`RELAY_CREDENTIAL_SCHEMES`].
pub fn validate_relay_credential_source(source: &str, path: &str) -> Result<(), ConfigError> {
    if source.is_empty() {
        return Ok(());
    }
    let (scheme, name) = source.split_once(':').unwrap_or(("", ""));
    if scheme.is_empty() || name.is_empty() {
        return Err(ConfigError::value(format!(
            "{path} must use the 'source:NAME' scheme (e.g. 'env:NAME' or \
             'systemd-creds:NAME') — got {}",
            crate::value_fmt::quote_text(source)
        )));
    }
    if scheme == "cmd" {
        return Err(ConfigError::value(format!(
            "{path} does not support cmd: sources (the relay looks its credential up by \
             NAME inside the egress, which runs no commands); use env:NAME or \
             systemd-creds:NAME"
        )));
    }
    if !RELAY_CREDENTIAL_SCHEMES.contains(&scheme) {
        return Err(ConfigError::value(format!(
            "{path} does not support {scheme}: sources; use env:NAME or systemd-creds:NAME"
        )));
    }
    Ok(())
}

// ── helpers ─────────────────────────────────────────────

/// `x.get(key) or {}`, then `isinstance(..., dict)`.
///
/// The `or {}` runs first, so a falsy value — absent, null, `0`, `[]`,
/// `{}` — is an empty mapping and only a *truthy* non-mapping is
/// refused. `message` is the full sentence bar the mapping clause,
/// because the two callers word it identically and neither carries a
/// `(got X)` suffix.
fn falsy_to_empty_mapping<'a>(
    value: Option<&'a Value>,
    at: &str,
) -> Result<Cow<'a, Mapping>, ConfigError> {
    match value {
        Some(value) if is_truthy(value) => match value {
            Value::Mapping(mapping) => Ok(Cow::Borrowed(mapping)),
            _ => Err(ConfigError::value(format!("{at} must be a mapping"))),
        },
        _ => Ok(Cow::Owned(Mapping::new())),
    }
}

/// `str` where `x.get(key, "") or ""` came first.
///
/// The ordering is what makes `ca_file: 0` an empty path and
/// `ca_file: 1` a type error: `0 or ""` is `""`, which is a `str`, and
/// the `isinstance` check never sees the integer. Reproducing it means
/// testing truthiness *before* the type.
fn falsy_to_empty_string(value: Option<&Value>, sentence: &str) -> Result<String, ConfigError> {
    match value {
        Some(value) if is_truthy(value) => match value {
            Value::String(text) => Ok(text.clone()),
            other => Err(ConfigError::value(format!(
                "{sentence} (got {})",
                kind_name(other)
            ))),
        },
        _ => Ok(String::new()),
    }
}

/// `x.get("policy") or {}` followed by `if isinstance(policy, dict)`.
///
/// The caller refuses a truthy non-mapping before this runs, so what
/// reaches here is a mapping or a falsy value that means "absent".
fn mapping_or_skip(value: Option<&Value>) -> Option<&Mapping> {
    match value {
        Some(Value::Mapping(mapping)) => Some(mapping),
        _ => None,
    }
}

/// `upstream.port` as an integer, `0` when absent, falsy or
/// unconvertible.
///
/// A conversion failure is `0`, which then fails the range check — so
/// every conversion failure produces the same "requires host and port"
/// message rather than a type complaint. Anything this returns outside
/// `[1, 65535]` means the same thing.
///
/// A float truncates toward zero: `993.7` is 993 and `0.5` is
/// 0, so a fractional port is silently floored toward zero and only
/// the sub-one case is refused. Both are fixture cases
/// (`ok-port-float-truncates`, `err-port-float-sub-one`).
fn coerce_port(value: Option<&Value>) -> i64 {
    // A falsy port is 0 and is never converted.
    let Some(value) = value.filter(|value| is_truthy(value)) else {
        return 0;
    };
    match value {
        // Unreachable: the caller refuses `port: true` by type before
        // coercion, because `true` would coerce to 1 and a relay pointed
        // at port 1 is never what the operator wrote. Kept so this
        // function stays total on its own.
        Value::Bool(_) => 1,
        Value::Number(number) => number
            .as_i64()
            .or_else(|| {
                number
                    .as_u64()
                    .and_then(|unsigned| i64::try_from(unsigned).ok())
            })
            .unwrap_or_else(|| {
                let float = number.as_f64().unwrap_or(f64::NAN);
                if float.is_finite() {
                    #[allow(clippy::cast_possible_truncation)]
                    let truncated = float.trunc() as i64;
                    truncated
                } else {
                    // Infinity or NaN: earlier releases crashed on it
                    // rather than falling back to 0. A relay port
                    // written `.inf` is not a config anyone has; 0 keeps
                    // the refusal loud.
                    0
                }
            }),
        // Surrounding whitespace, an optional sign, decimal digits with
        // underscores *between* digits. Anything else becomes 0.
        Value::String(text) => parse_int_literal(text).unwrap_or(0),
        // A sequence or mapping -> 0.
        _ => 0,
    }
}

/// A base-10 integer literal: surrounding whitespace, an optional sign,
/// and single underscores between digits (Python's `int(str)` rules,
/// which configs have been held to).
///
/// Shares its rules with `config::parse`'s copy and is written out
/// again here rather than shared, so this module stays
/// self-contained.
fn parse_int_literal(text: &str) -> Option<i64> {
    let trimmed = text.trim();
    if trimmed.is_empty()
        || trimmed.contains("__")
        || trimmed.starts_with('_')
        || trimmed.ends_with('_')
        || trimmed.contains("-_")
        || trimmed.contains("+_")
    {
        return None;
    }
    trimmed.replace('_', "").parse::<i64>().ok()
}

#[cfg(test)]
mod tests {
    use super::{KNOWN_RELAY_TYPES, WRITE_MODES, validate_relay_entry, validate_relay_type};
    use crate::config::ConfigError;
    use crate::yaml::load;

    fn check(document: &str) -> Result<(), ConfigError> {
        validate_relay_entry(&load(document).expect("yaml"), None)
    }

    fn message(document: &str) -> String {
        check(document)
            .expect_err("should refuse")
            .message()
            .to_owned()
    }

    /// The sets render in the order their messages promise.
    #[test]
    fn the_user_visible_sets_are_sorted() {
        let mut sorted = KNOWN_RELAY_TYPES;
        sorted.sort_unstable();
        assert_eq!(KNOWN_RELAY_TYPES, sorted);
        let mut sorted = WRITE_MODES;
        sorted.sort_unstable();
        assert_eq!(WRITE_MODES, sorted);
    }

    #[test]
    fn a_known_type_passes_and_an_unknown_one_names_the_valid_set() {
        assert!(validate_relay_type("imap").is_ok());
        assert_eq!(
            validate_relay_type("pop3")
                .expect_err("should refuse")
                .message(),
            "unknown protocol_relays type: 'pop3'. Valid: imap, smtp"
        );
    }

    /// The YAML path, which the JSON fixture cannot reach.
    ///
    /// `tls: no` is `False` to PyYAML and to `crate::yaml::load`, and
    /// `tls: 'no'` is the string — which `bool()` says is True. The
    /// fixture is JSON and has no way to write either, so this is the
    /// only place the two spellings meet the validator.
    #[test]
    fn yaml_1_1_booleans_reach_the_tls_check() {
        let base = "name: mail\ntype: imap\nlisten: 127.0.0.1:11143\nupstream:\n  \
                    host: imap.example.com\n  port: 993\n  tls_servername: bridge.internal\n  ";
        assert_eq!(
            message(&format!("{base}tls: no\n")),
            "protocol_relays[mail].upstream.tls_servername requires upstream.tls: true \
             (got tls: false, which connects in plaintext and verifies nothing)"
        );
        // Quoted, so a string, so truthy, so TLS stays on.
        assert!(check(&format!("{base}tls: 'no'\n")).is_ok());
    }

    /// The coercions in front of the `raise` branches.
    ///
    /// The fixture reaches every `raise`, but coverage of the branches
    /// is not coverage of the coercions ahead of them, and three of
    /// those coercions used to accept input no operator meant. Each
    /// expectation below was measured against the earlier, separate
    /// egress-side implementation rather than reasoned about — the two
    /// sides of this trust boundary have to agree exactly, and the
    /// fixture was generated from the same run.
    ///
    /// | Input | Now |
    /// | :-- | :-- |
    /// | `port: true` | refused — `int(True)` was 1, a valid port |
    /// | `host: [1]` | refused — `str([1] or "")` was the text `[1]`, non-empty, so the host looked present |
    /// | `policy: [..]` / `policy: none` | refused — the `isinstance` guard had no else branch, so a mistyped policy skipped the whole block, `write_mode` included |
    /// | `host: 0` | still "absent", not a type error: truthiness before type |
    /// | `ca_file: 0` | still accepted — `0 or ""` is `""`, so the `isinstance` check never sees the integer |
    ///
    /// The last two are the ordering this validator has always used for
    /// `ca_file`/`ca_pem`, and the new host check follows it rather
    /// than inventing a second convention.
    #[test]
    fn the_coercions_in_front_of_the_raise_branches() {
        let relay = |extra: &str| {
            format!(
                "name: mail\ntype: imap\nlisten: 'a:1'\nupstream:\n  host: h\n  port: 993\n{extra}"
            )
        };
        assert_eq!(
            message("name: mail\ntype: imap\nlisten: 'a:1'\nupstream:\n  host: h\n  port: true\n"),
            "protocol_relays[mail].upstream.port must be a number (got bool) — note that \
             YAML reads bare yes/no/on/off as booleans; quote the port if you meant a number"
        );
        assert_eq!(
            message("name: mail\ntype: imap\nlisten: 'a:1'\nupstream:\n  host: [1]\n  port: 993\n"),
            "protocol_relays[mail].upstream.host must be a string (got list)"
        );
        // ... but a falsy host is "absent", type unexamined.
        assert_eq!(
            message("name: mail\ntype: imap\nlisten: 'a:1'\nupstream:\n  host: 0\n  port: 993\n"),
            "protocol_relays[mail].upstream requires host and port in [1, 65535]"
        );
        assert_eq!(
            message(&relay("policy:\n- 'write_mode: bogus'\n")),
            "protocol_relays[mail].policy must be a mapping (got list)"
        );
        assert_eq!(
            message(&relay("policy: none\n")),
            "protocol_relays[mail].policy must be a mapping (got str)"
        );
        // Falsy is "absent" here too, so an empty list is `{}`.
        assert!(check(&relay("policy: []\n")).is_ok());
        // `0 or ""` is a str, so the type check never fires.
        assert!(check(&relay("  ca_file: 0\n")).is_ok());
        assert!(check(&relay("  ca_file: {}\n")).is_ok());
    }

    /// A misspelt allowlist is refused, not read as "no allowlist".
    ///
    /// The relay treats an absent or empty allowlist as "anyone", so
    /// before these checks `recipient_allowlist: {domain: [...]}` and a
    /// misspelt `recipient_allowlist` both opened the relay to every
    /// recipient, in silence. The fixture pins the wording; this is the
    /// YAML an operator would write.
    #[test]
    fn a_misspelt_allowlist_is_refused() {
        let relay = |policy: &str| {
            format!(
                "name: mail\ntype: smtp\nlisten: 'a:1'\nupstream:\n  host: h\n  port: 465\n\
                 policy:\n{policy}"
            )
        };
        assert_eq!(
            message(&relay(
                "  recipient_allowlist:\n    domain: [example.com]\n"
            )),
            "protocol_relays[mail].policy.recipient_allowlist has an unknown key 'domain'. \
             Valid: addresses, domains"
        );
        assert_eq!(
            message(&relay(
                "  recipient_allowlists:\n    domains: [example.com]\n"
            )),
            "protocol_relays[mail].policy has an unknown key 'recipient_allowlists'. Valid: \
             bypass_inspectors_for_allowlisted, conn_rate_limit, folder_allowlist, \
             folder_denylist, idle_timeout_seconds, max_message_bytes, max_recipients, \
             readonly, recipient_allowlist, send_rate_limit, sender_allowlist, write_mode"
        );
        // YAML reads an unquoted `1` key as a number: no relay reads it.
        assert_eq!(
            message(&relay("  1: x\n")).split(". Valid").next(),
            Some("protocol_relays[mail].policy has an unknown key 1")
        );
        assert_eq!(
            message(&relay("  sender_allowlist: agent@example.com\n")),
            "protocol_relays[mail].policy.sender_allowlist must be a list (got str)"
        );
        assert_eq!(
            message(&relay(
                "  recipient_allowlist:\n    domains: ['*.example.com']\n"
            )),
            "protocol_relays[mail].policy.recipient_allowlist.domains: '*.example.com' is not \
             a domain like example.com, which also covers its subdomains (domain is not \
             dot-separated labels of letters, digits and hyphens)"
        );
        // Written out, an empty allowlist still means "anyone".
        assert!(
            check(&relay(
                "  sender_allowlist: []\n  recipient_allowlist: {}\n"
            ))
            .is_ok()
        );
        assert!(
            check(&relay(
                "  sender_allowlist: [Agent@Example.com]\n  recipient_allowlist:\n    \
                 addresses: [ops@example.com]\n    domains: [Example.COM]\n"
            ))
            .is_ok()
        );
    }

    /// A non-string `type:` reaches the message as coerced text, not
    /// `display_value()` — the quotes in `'{name}'` are literal.
    ///
    /// No fixture case covers this: the fixture's `type` values are all
    /// strings.
    #[test]
    fn a_numeric_type_renders_without_a_second_pair_of_quotes() {
        assert_eq!(
            message("name: mail\ntype: 123\nlisten: 'a:1'\n"),
            "unknown protocol_relays type: '123'. Valid: imap, smtp"
        );
    }

    /// The source hook sees both keys, in order, `str()`-coerced.
    #[test]
    fn the_source_validator_hook_receives_both_keys() {
        let document = load(
            "name: mail\ntype: imap\nlisten: 'a:1'\nupstream:\n  host: h\n  port: 1\n\
             auth:\n  user_source: env:U\n  password_source: env:P\n",
        )
        .expect("yaml");
        let mut seen: Vec<String> = Vec::new();
        let mut record = |source: &str| {
            seen.push(source.to_owned());
            Ok(())
        };
        validate_relay_entry(&document, Some(&mut record)).expect("valid");
        assert_eq!(seen, ["env:U", "env:P"]);
    }

    /// A hook that raises stops the validation with its own message.
    #[test]
    fn the_source_validator_hooks_error_propagates() {
        let document = load(
            "name: mail\ntype: imap\nlisten: 'a:1'\nupstream:\n  host: h\n  port: 1\n\
             auth:\n  user_source: vault:U\n",
        )
        .expect("yaml");
        let mut refuse =
            |source: &str| Err(ConfigError::value(format!("unknown scheme in {source}")));
        assert_eq!(
            validate_relay_entry(&document, Some(&mut refuse))
                .expect_err("should refuse")
                .message(),
            "unknown scheme in vault:U"
        );
    }
}
