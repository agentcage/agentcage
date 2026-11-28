//! The `cage.yaml` type tree — one Rust type per config section.
//!
//! Field names match the `cage.yaml` keys and the `resolved-config.json`
//! layout earlier releases established, and every [`Default`] impl is
//! that section's field defaults.
//!
//! # Where a default is not what [`Default`] says
//!
//! Three of these defaults are never the value a real config gets,
//! because the loader ([`super::load`]) computes something else before
//! the struct is built. They are listed on the fields, and collected
//! here because a reader who trusts `Default` alone will be wrong about all three:
//!
//! | Field | `Default` | what the loader actually does |
//! | :-- | :-- | :-- |
//! | [`Config::isolation`] | `"container"` | the host probe — Linux `container`, macOS `vm` or `apple-container` |
//! | [`Config::dns_servers`] | empty | the host's non-loopback resolvers, read from `resolv.conf` |
//! | [`SecretsConfig::scope`] | `"auto"` | stays `"auto"` here; `secret_resolver` resolves it at deploy time |
//!
//! [`ContainerConfig::timeout_start_sec`] used to be a fourth row: the
//! type default said 600 while the loader filled a missing key with
//! 120, so 600 was dead code. Both are now `120` (#415), and
//! `timeout_start_sec_defaults_to_120` plus its parser-side twin keep
//! them from drifting apart again.

use indexmap::IndexMap;

use crate::yaml::Mapping;

/// An insertion-ordered string map.
///
/// Insertion order is load-bearing: the raw config is saved unsorted,
/// `cage edit` shows the user their own key order, and the quadlet
/// renderer emits one `Environment=` line per entry in insertion
/// order. A `BTreeMap` would silently re-sort all three.
pub type OrderedMap<V> = IndexMap<String, V>;

/// `SecretsConfig` — at-rest storage for the cage's secrets.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SecretsConfig {
    /// At-rest storage backend: `auto` picks the best encrypting
    /// backend for the platform (Linux: systemd-creds). Explicit:
    /// `systemd-creds`, `system-keychain` (macOS), `plaintext`.
    pub backend: String,
    /// `auto` | `user` | `system` (systemd-creds only).
    pub scope: String,
    /// When no encrypting backend is available, agentcage refuses to
    /// store secrets as cleartext (fail-closed). Set this to true to
    /// explicitly opt into the unencrypted podman secret store under
    /// `backend: auto`.
    pub allow_plaintext: bool,
}

impl Default for SecretsConfig {
    fn default() -> Self {
        Self {
            backend: "auto".to_owned(),
            scope: "auto".to_owned(),
            allow_plaintext: false,
        }
    }
}

/// `SecretInjectionRule` — one placeholder-to-credential rule.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SecretInjectionRule {
    /// The environment variable name the cage sees.
    pub env: String,
    /// Empty means "not yet generated": rules may omit `placeholder:`
    /// in cage.yaml, and the CLI persists a generated token into the
    /// stored config at declare time (create/update/edit) — see
    /// `config.fill_raw_placeholders`. Consumers that render or inject
    /// placeholders skip rules whose placeholder is still empty.
    pub placeholder: String,
    /// Domains this rule's real value may be substituted into.
    pub inject_to: Vec<String>,
    /// Where the real value comes from: `env:` / `cmd:` / `podman:` /
    /// `systemd-creds:`.
    pub source: String,
    /// Optional transform applied to the resolved value.
    pub transform: String,
    /// The transform's own settings, kept raw for the proxy to read.
    pub transform_config: Mapping,
    /// Strict by default: only substitute placeholders found in a
    /// credential-bearing request header — one with a `-`/`_`-separated
    /// word that is `authorization` or ends in "auth", "key", or "token"
    /// (Authorization, x-api-key, `*-token`, …), and that is not a
    /// content header (`x-*-meta-*`, `sec-websocket-*`,
    /// `idempotency-key`, …). Set `inject_body: true` to also inject
    /// into the request URL, the other headers and the body (the legacy,
    /// looser behavior); content headers stay excluded.
    pub inject_body: bool,
    /// Extra request headers to treat as credential-bearing under the
    /// strict default — for auth headers whose name doesn't match the
    /// keyword heuristic (e.g. `x-honeycomb-team`), or a content header
    /// the operator does want injected. Matched case-insensitively.
    pub inject_headers: Vec<String>,
    /// Injection only happens on requests that leave over TLS. Set
    /// `allow_plain_http: true` to also inject into `http://` (and
    /// `ws://`) requests to this rule's hosts, where the real value
    /// crosses the network in cleartext.
    pub allow_plain_http: bool,
}

/// `BuildConfig` — build the workload image instead of pulling it.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct BuildConfig {
    /// Path to the Containerfile, relative to the config.
    pub containerfile: String,
    /// `--build-arg` values.
    pub args: OrderedMap<String>,
}

/// `ContainerConfig` — the workload container itself.
///
/// The six booleans are the six `cage.yaml` keys, with their names;
/// grouping them into an enum would make this type stop being a mirror
/// of the config and start being an interpretation of it.
#[allow(clippy::struct_excessive_bools)]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ContainerConfig {
    /// Image reference, or the tag `build` produces.
    pub image: String,
    /// Entrypoint argv.
    pub command: Vec<String>,
    /// `host:container[:options]` bind mounts.
    pub volumes: Vec<String>,
    /// Named podman volumes, `name: /mount/point`.
    pub named_volumes: OrderedMap<String>,
    /// tmpfs mounts, `/path[:options]`.
    pub tmpfs: Vec<String>,
    /// Inbound port publishes, `[BIND:]HOST:CONTAINER`.
    pub ports: Vec<String>,
    /// podman secrets mounted into the workload.
    pub podman_secrets: Vec<String>,
    /// Environment for the workload.
    pub env: OrderedMap<String>,
    /// Default `1000:1000`; an empty string means "use the image's own
    /// user".
    pub user: String,
    /// `--memory`.
    pub memory: String,
    /// `--cpus`.
    pub cpus: String,
    /// Read-only rootfs.
    pub read_only: bool,
    /// Capabilities to drop; `["ALL"]` by default.
    pub drop_capabilities: Vec<String>,
    /// Capabilities to add back.
    pub add_capabilities: Vec<String>,
    /// `--security-opt no-new-privileges`.
    pub no_new_privileges: bool,
    /// Run podman inside the cage.
    pub nested_containers: bool,
    /// `--security-opt label=disable`.
    pub security_label_disable: bool,
    /// e.g. `keep-id` to map the host UID into the container.
    pub userns: String,
    /// Build instead of pull.
    pub build: BuildConfig,
    /// systemd `Restart=`.
    pub restart: String,
    /// systemd `RestartSec=`.
    pub restart_sec: i64,
    /// systemd `TimeoutStartSec=`. Both this default and the
    /// loader's missing-key fallback are 120 — see the module docs.
    pub timeout_start_sec: i64,
    /// systemd `TimeoutStopSec=`.
    pub timeout_stop_sec: i64,
}

impl Default for ContainerConfig {
    fn default() -> Self {
        Self {
            image: String::new(),
            command: Vec::new(),
            volumes: Vec::new(),
            named_volumes: OrderedMap::new(),
            tmpfs: Vec::new(),
            ports: Vec::new(),
            podman_secrets: Vec::new(),
            env: OrderedMap::new(),
            user: "1000:1000".to_owned(),
            memory: String::new(),
            cpus: String::new(),
            read_only: true,
            drop_capabilities: vec!["ALL".to_owned()],
            add_capabilities: Vec::new(),
            no_new_privileges: true,
            nested_containers: false,
            security_label_disable: true,
            userns: String::new(),
            build: BuildConfig::default(),
            restart: "on-failure".to_owned(),
            restart_sec: 10,
            timeout_start_sec: 120,
            timeout_stop_sec: 30,
        }
    }
}

/// The five `logging.level` values, in increasing severity.
pub const VALID_LOG_LEVELS: [&str; 5] = ["debug", "info", "warning", "error", "critical"];

/// `LoggingConfig` — what the egress and the cage log.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LoggingConfig {
    /// Log every DNS query dnsmasq answers.
    pub dns_queries: bool,
    /// Log every connection the proxy accepts.
    pub proxy_connections: bool,
    /// Log allowed requests, not only denied ones.
    pub allowed_requests: bool,
    /// Global default minimum level.
    pub level: String,
    /// Per-service override (empty = inherit from `level`).
    pub dns: String,
    /// Per-service override for the proxy.
    pub proxy: String,
    /// Per-service override for the cage.
    pub cage: String,
}

impl Default for LoggingConfig {
    fn default() -> Self {
        Self {
            dns_queries: false,
            proxy_connections: false,
            allowed_requests: false,
            level: "info".to_owned(),
            dns: String::new(),
            proxy: String::new(),
            cage: String::new(),
        }
    }
}

impl LoggingConfig {
    /// The effective minimum level for one service.
    ///
    /// An unknown service name silently inherits the global level, as
    /// it always has. The
    /// three real names are spelled out here instead; an unknown one
    /// still inherits, which is the same answer without the reflection.
    #[must_use]
    pub fn level_for(&self, service: &str) -> &str {
        let override_level = match service {
            "dns" => self.dns.as_str(),
            "proxy" => self.proxy.as_str(),
            "cage" => self.cage.as_str(),
            _ => "",
        };
        if override_level.is_empty() {
            &self.level
        } else {
            override_level
        }
    }
}

/// `DomainConfig` — the cage's egress domain policy.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DomainConfig {
    /// `allowlist` | `blocklist` | `""` — derived from allow/block.
    pub mode: String,
    /// Domains the cage may reach (allowlist mode).
    pub allow: Vec<String>,
    /// Domains the cage may not reach (blocklist mode).
    pub block: Vec<String>,
    /// Domains forwarded without inspection.
    pub passthrough: Vec<String>,
    /// Per-domain expiry (allowlist mode): domain → ISO-8601
    /// `expires_at`. Absent key (or empty value) = permanent. Backward
    /// compatible: an operator who never uses `--expires-in` has an
    /// empty map and zero behavior change. Enforced two ways: the L7
    /// `DomainInspector` blocks an expired domain in-process (immediate,
    /// robust regardless of any host command), and in-egress the
    /// addon's own TTL sweeper drops an expired grant and re-publishes
    /// the zone list so dnsmasq stops forwarding it. Static-baseline
    /// entries with `expires` (`domain add --expires-in`) are pruned
    /// lazily by the `cage grants sync` / `domain list` reconcile. See
    /// docs/explain/policy-api.md §expiry.
    pub expires: OrderedMap<String>,
}

impl DomainConfig {
    /// The active domain list (allow or block), for backward compat.
    #[must_use]
    pub fn list(&self) -> &[String] {
        match self.mode.as_str() {
            "allowlist" => &self.allow,
            "blocklist" => &self.block,
            _ => &[],
        }
    }
}

/// `MAX_CAPTURE_BODY_BYTES` — 10 MB.
pub const MAX_CAPTURE_BODY_BYTES: i64 = 10_485_760;

/// `MAX_CAPTURE_FILE_BYTES` — 128 MB.
///
/// Per-file cap before `capture.jsonl` rolls over to `capture.jsonl.1`,
/// so the on-disk ceiling is twice this. Unbounded growth was the
/// actual failure mode: a body-heavy cage wrote 222 MB in 20 minutes,
/// which fills the volume and leaves the watcher's byte-offset tail
/// unable to ever catch up. 0 disables rotation.
pub const MAX_CAPTURE_FILE_BYTES: i64 = 134_217_728;

/// The `capture.min_action` values, least severe first: record every
/// flow, only flagged and blocked ones, or only blocked ones.
pub const VALID_CAPTURE_MIN_ACTIONS: [&str; 3] = ["all", "flag", "block"];

/// Spellings of `capture.min_action` the configuration reference used to
/// show, each with the value it means. The egress only ever understood
/// `all | flag | block` and recorded every flow for anything else, so a
/// config written from the old reference silently captured everything.
/// They are accepted, with a warning, and the egress maps them, so such a
/// config gets the meaning its author intended.
pub const CAPTURE_MIN_ACTION_ALIASES: [(&str, &str); 3] = [
    ("allowed", "all"),
    ("flagged", "flag"),
    ("blocked", "block"),
];

/// `CaptureConfig` — full request/response capture for `cage har`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CaptureConfig {
    /// Write `capture.jsonl` at all.
    pub enable_har: bool,
    /// Per-body truncation point.
    pub max_body_size: i64,
    /// Per-file rotation point; 0 disables rotation.
    pub max_file_size: i64,
    /// `all` | `flag` | `block` — the least severe action captured.
    pub min_action: String,
    /// Capture only these domains, when non-empty.
    pub domains: Vec<String>,
    /// Never capture these domains.
    pub exclude_domains: Vec<String>,
    /// Keys under `capture:` that are none of the above, in config order.
    ///
    /// Ignored, as they always were, but no longer silently: a typo such
    /// as `enabled: true` for `enable_har: true` left capture off with
    /// nothing to say why. The renderer turns each into a warning. Not
    /// part of the resolved config.
    pub unknown_keys: Vec<String>,
}

/// The keys `capture:` takes.
pub const CAPTURE_KEYS: [&str; 6] = [
    "enable_har",
    "max_body_size",
    "max_file_size",
    "min_action",
    "domains",
    "exclude_domains",
];

impl Default for CaptureConfig {
    fn default() -> Self {
        Self {
            enable_har: false,
            max_body_size: MAX_CAPTURE_BODY_BYTES,
            max_file_size: MAX_CAPTURE_FILE_BYTES,
            min_action: "all".to_owned(),
            domains: Vec::new(),
            exclude_domains: Vec::new(),
            unknown_keys: Vec::new(),
        }
    }
}

/// Default permitted destination ports for `ports.tcp.allow`.
///
/// Catches HTTP and HTTPS on standard ports. Extend (e.g. add 8448 for
/// a Matrix homeserver) to permit non-standard services. Ports outside
/// the effective port policy are dropped by the proxy's filter:FORWARD
/// policy.
pub const DEFAULT_TCP_ALLOW_PORTS: [i64; 2] = [80, 443];

/// Ports reserved by the egress proxy's own listeners.
///
/// Redirecting them would either loop (8443 is the transparent
/// listener's own port) or break the L7 `HTTP_PROXY` path (8080 is the
/// regular HTTP-proxy listener). Applied only to inspected TCP ports
/// (= `tcp.allow` - `tcp.passthrough`); passthrough entries never get a
/// REDIRECT rule and don't conflict.
pub const EGRESS_RESERVED_PORTS: [i64; 2] = [8080, 8443];

/// `TcpPortsConfig` — TCP egress port policy.
///
/// - `allow` — TCP destination ports the cage may reach. Anything not
///   in allow (and not in passthrough, which is implicitly allowed) is
///   dropped by the proxy's filter:FORWARD policy.
/// - `passthrough` — subset of allowed TCP ports that bypass the egress
///   proxy's inspection. These flow L3-forwarded to upstream without entering
///   `audit.jsonl`, the inspector chain, or the secret injector.
///
/// Inspected TCP ports = allow - passthrough.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TcpPortsConfig {
    /// Allowed destination ports.
    pub allow: Vec<i64>,
    /// Allowed ports that skip inspection.
    pub passthrough: Vec<i64>,
}

impl Default for TcpPortsConfig {
    fn default() -> Self {
        Self {
            allow: DEFAULT_TCP_ALLOW_PORTS.to_vec(),
            passthrough: Vec::new(),
        }
    }
}

/// `UdpPortsConfig` — UDP egress port policy.
///
/// - `allow` — UDP destination ports the cage may reach. UDP is never
///   inspected (the egress proxy speaks TCP only); all entries are forwarded
///   uninspected. Ports not in allow are dropped by filter:FORWARD.
///
/// Defaults to empty. HTTP/3 (UDP/443), NTP (UDP/123), and any other
/// UDP-using protocol requires an explicit entry.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct UdpPortsConfig {
    /// Allowed destination ports.
    pub allow: Vec<i64>,
}

/// `IcmpPortsConfig` — outbound ICMP (echo-request / `ping`) policy.
///
/// - `allow` — when true, the egress installs a `filter:FORWARD -p icmp
///   --icmp-type echo-request ACCEPT` rule so the cage can `ping` out
///   for diagnostics; replies ride the `ESTABLISHED,RELATED` rule. When
///   false (the default) no such rule is installed and the default-deny
///   FORWARD policy drops outbound echo-request — for every in-cage
///   privilege level, including `--as-root` (which holds `CAP_NET_RAW`
///   but cannot reach the egress's FORWARD chain).
///
/// Defaults to false: ICMP is OFF unless explicitly opted in. This does
/// NOT affect path-MTU discovery — the ICMP `fragmentation-needed`
/// errors arrive as `RELATED` to an existing TCP flow and ride the
/// `ESTABLISHED,RELATED` rule regardless of this knob.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct IcmpPortsConfig {
    /// Permit outbound echo-request.
    pub allow: bool,
}

/// `PortsConfig` — cage egress port policy, split by protocol.
///
/// Layered on a default-deny filter:FORWARD policy (always installed,
/// no opt-out flag): every cage drops L4 traffic not explicitly allowed
/// here. Outbound ICMP echo-request is opt-in via `ports.icmp.allow`
/// (default false). A separate `ip6tables -P FORWARD DROP` failsafe
/// blocks all IPv6 forwarding.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PortsConfig {
    /// TCP policy.
    pub tcp: TcpPortsConfig,
    /// UDP policy.
    pub udp: UdpPortsConfig,
    /// ICMP policy.
    pub icmp: IcmpPortsConfig,
}

/// `VmConfig` — the Lima guest, for `isolation: vm`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VmConfig {
    /// Guest vCPUs.
    pub vcpus: i64,
    /// Guest memory, in MiB.
    pub mem_mb: i64,
}

impl Default for VmConfig {
    fn default() -> Self {
        Self {
            vcpus: 4,
            mem_mb: 4096,
        }
    }
}

/// `RelayUpstream` — where a protocol relay connects out to.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RelayUpstream {
    /// Upstream host.
    pub host: String,
    /// Upstream port.
    pub port: i64,
    /// Use TLS to the upstream.
    pub tls: bool,
    /// Path to a PEM certificate on the host, added to the proxy's
    /// system CA store for this upstream. For upstreams no public CA
    /// signs: a private-CA mail server, or a local decrypting daemon
    /// like Proton Mail Bridge that mints its own self-signed
    /// certificate. Read at deploy time and delivered to the proxy as
    /// `ca_pem`.
    pub ca_file: String,
    /// The resolved inline form `ca_file` becomes, and what the relay
    /// actually loads. Accepted directly in config too.
    pub ca_pem: String,
    /// Name presented in SNI and checked against the certificate, when
    /// it differs from `host` — required whenever `host` is an IP
    /// literal.
    pub tls_servername: String,
}

impl Default for RelayUpstream {
    fn default() -> Self {
        // The defaults are an empty host and port 0; the loader always
        // fills both from the relay entry.
        Self {
            host: String::new(),
            port: 0,
            tls: true,
            ca_file: String::new(),
            ca_pem: String::new(),
            tls_servername: String::new(),
        }
    }
}

/// `RelayAuth` — the relay's credentials, resolved egress-side.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RelayAuth {
    /// Free text such as `imap-login`. Neither relay reads it — IMAP
    /// always sends `LOGIN`, SMTP always `AUTH PLAIN` — so it is carried
    /// through and has no effect.
    pub r#type: String,
    /// `env:NAME` or `systemd-creds:NAME` — see
    /// [`crate::relays::RELAY_CREDENTIAL_SCHEMES`].
    pub user_source: String,
    /// Source scheme for the password.
    pub password_source: String,
}

/// `RelayRecipientAllowlist` — the SMTP recipient gate.
///
/// Empty = allow any recipient (insecure; explicit acknowledgement
/// only). When non-empty, a RCPT TO is accepted iff its address matches
/// an entry in `addresses` or its domain matches an entry in `domains`
/// (suffix-aware so `foo.example.com` matches an `example.com` domain
/// entry).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RelayRecipientAllowlist {
    /// Exact addresses.
    pub addresses: Vec<String>,
    /// Domains, suffix-matched.
    pub domains: Vec<String>,
}

/// `RelayPolicy` — what a relay lets through.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RelayPolicy {
    /// Connection rate limit, common to every relay type.
    pub conn_rate_limit: String,
    /// Maximum time the relay waits between commands before
    /// disconnecting an idle session. 0 disables. The default differs
    /// per relay type — see [`RelayPolicy::default_idle_timeout_seconds`]
    /// — so the parser fills it from the relay's `type`, and an unset
    /// key reads as the value the egress enforces rather than as 0.
    pub idle_timeout_seconds: i64,
    /// IMAP: refuse everything that writes.
    pub readonly: bool,
    /// IMAP: `none` | `organise` | `full`. Empty means "derive from
    /// `readonly`", which the proxy does, so old configs are untouched.
    pub write_mode: String,
    /// IMAP: folders the cage may open.
    pub folder_allowlist: Vec<String>,
    /// IMAP: denied outright; denial wins over the allowlist.
    pub folder_denylist: Vec<String>,
    /// SMTP: permitted envelope senders.
    pub sender_allowlist: Vec<String>,
    /// SMTP: the recipient gate.
    pub recipient_allowlist: RelayRecipientAllowlist,
    /// SMTP: maximum message size.
    pub max_message_bytes: i64,
    /// SMTP: maximum recipients per message.
    pub max_recipients: i64,
    /// SMTP: message rate limit.
    pub send_rate_limit: String,
    /// Inspectors to skip when the `recipient_allowlist` is non-empty
    /// and every recipient matched it. The threat model assumes the
    /// allowlist names trusted destinations, so legitimate user content
    /// that trips `secrets`, `entropy`, or `content-type` (forwarded
    /// calendar invites, recovery codes, base64 attachments, PGP-signed
    /// plaintext, long URLs) is allowed through. `body-size` still
    /// applies as a structural cap. Set to `[]` to keep strict behavior
    /// even for trusted recipients. `content-type` is a more aggressive
    /// bypass than `secrets`/`entropy` because it catches legitimate
    /// base64-in-text/plain content email clients routinely produce;
    /// for HTTP that's an exfil signal, for email it's noise.
    pub bypass_inspectors_for_allowlisted: Vec<String>,
}

/// The IMAP relay's `idle_timeout_seconds` default: 30 minutes, so the
/// RFC 2177 IDLE heartbeat (every ~29 minutes) never trips it.
pub const IMAP_IDLE_TIMEOUT_SECONDS: i64 = 1800;

/// The SMTP relay's `idle_timeout_seconds` default: 5 minutes, the
/// RFC 5321 §4.5.3.2 floor for command replies.
pub const SMTP_IDLE_TIMEOUT_SECONDS: i64 = 300;

impl RelayPolicy {
    /// The idle timeout a relay of `relay_type` enforces when
    /// `policy.idle_timeout_seconds` is unset.
    ///
    /// `cage.yaml`'s `protocol_relays` block reaches the egress verbatim
    /// in `proxy-config.yaml`, so the relay's own default is what runs;
    /// this is the host's statement of it. 0 for a type with no relay,
    /// which validation refuses before anything reads it.
    #[must_use]
    pub fn default_idle_timeout_seconds(relay_type: &str) -> i64 {
        match relay_type {
            "imap" => IMAP_IDLE_TIMEOUT_SECONDS,
            "smtp" => SMTP_IDLE_TIMEOUT_SECONDS,
            _ => 0,
        }
    }
}

impl Default for RelayPolicy {
    fn default() -> Self {
        Self {
            conn_rate_limit: "30/min".to_owned(),
            // Type-dependent; the parser fills it from the relay type.
            idle_timeout_seconds: 0,
            readonly: false,
            write_mode: String::new(),
            folder_allowlist: Vec::new(),
            folder_denylist: Vec::new(),
            sender_allowlist: Vec::new(),
            recipient_allowlist: RelayRecipientAllowlist::default(),
            max_message_bytes: 5_242_880,
            max_recipients: 10,
            send_rate_limit: "20/hour".to_owned(),
            bypass_inspectors_for_allowlisted: vec![
                "secrets".to_owned(),
                "entropy".to_owned(),
                "content-type".to_owned(),
            ],
        }
    }
}

/// `ProtocolRelay` — one non-HTTP relay (IMAP, SMTP).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ProtocolRelay {
    /// Operator-chosen name, used in error messages and unit names.
    pub name: String,
    /// `imap` | `smtp`.
    pub r#type: String,
    /// `host:port` the relay listens on, inside the cage network.
    pub listen: String,
    /// Where it connects out to.
    pub upstream: RelayUpstream,
    /// Its credentials.
    pub auth: RelayAuth,
    /// What it lets through.
    pub policy: RelayPolicy,
}

/// Fixed grant TTL — 0 means permanent (the grant lives until
/// `domain rm`).
pub const AUTO_TTL_SECONDS: i64 = 0;

/// Cap on concurrent live runtime grants.
pub const AUTO_MAX_GRANTS: i64 = 32;

/// Suffixes the decider may never grant.
///
/// Suffix-matched; the control host is always added. `metadata.goog` is
/// GCP's public metadata alias — the only cloud metadata NAME that does
/// not end in `.internal` (AWS and Azure address theirs by IP, which
/// the domain syntax check already rejects).
pub const AUTO_NEVER_GRANT: [&str; 4] = ["internal", "local", "localhost", "metadata.goog"];

/// Refuse to run the decider in blocklist mode (a grant is meaningless
/// there).
pub const AUTO_REQUIRE_ALLOWLIST_MODE: bool = true;

/// `LlmAgentConfig` — the flat client fields every in-egress LLM agent
/// carries.
///
/// Keys are egress-only source references (`env:`/`systemd-creds:`),
/// never injected into cage traffic. HTTPS-only overrides protect them
/// on the wire. The completion budget includes reasoning tokens: sizing
/// it for the verdict alone starves reasoning models before they can
/// emit a forced tool call.
///
/// A field on each of the two roster entries, which [`super::json`]
/// flattens back out so `resolved-config.json` keeps the flat shape
/// earlier releases wrote.
#[derive(Clone, Debug, PartialEq)]
pub struct LlmAgentConfig {
    /// `anthropic` | `openai` | `openrouter`.
    pub provider: String,
    /// Model identifier, passed through to the provider.
    pub model: String,
    /// `source:NAME` reference to the egress-only API key.
    pub api_key: String,
    /// Per-call timeout.
    pub timeout_seconds: f64,
    /// Completion budget, reasoning tokens included.
    pub max_tokens: i64,
    /// Override the provider's base URL; must be https.
    pub base_url: String,
    /// Operator text sent verbatim ahead of the agent's own system
    /// prompt, as a separate first system block (anthropic) or message
    /// (chat-completions). Empty = off, and the request is unchanged.
    /// Same 4096-char cap as `context`.
    pub system_prefix: String,
}

impl Default for LlmAgentConfig {
    fn default() -> Self {
        Self {
            provider: String::new(),
            model: String::new(),
            api_key: String::new(),
            timeout_seconds: 15.0,
            max_tokens: 8192,
            base_url: String::new(),
            system_prefix: String::new(),
        }
    }
}

/// `DeciderAgentConfig` — `agents.decider`, the policy decider.
///
/// The caged agent can request a new egress domain; the decider (a
/// senior cybersecurity expert) adjudicates it. On grant, the domain
/// takes effect immediately in-egress (L7 inspector + dnsmasq zone)
/// and stays a runtime grant in the overlay. Nothing promotes it into
/// the static baseline except the operator's own
/// `cage grants <name> promote`. It guards the FRONT DOOR: before a grant.
/// Was `domains.auto` through 0.39.
#[derive(Clone, Debug, PartialEq)]
pub struct DeciderAgentConfig {
    /// The shared LLM client fields.
    pub llm: LlmAgentConfig,
    /// Master switch.
    pub enable: bool,
    /// Reserved synthetic control host.
    pub host: String,
    /// Operator-provided free-text describing this cage's purpose and
    /// scope. Flows verbatim into the decider's system prompt (as
    /// trusted operator context) so decisions can account for what the
    /// cage is FOR; advisory only — it never overrides `never_grant`,
    /// syntax, or rate limits. Capped at 4096 chars because it rides in
    /// every decider call's system prompt and through
    /// `proxy-config.yaml`. Empty/whitespace-only = feature off.
    pub context: String,
    /// Per-cage request rate limit, independent of the egress HTTP rate
    /// limit, to bound LLM cost / abuse of the request endpoint.
    pub rate_limit_rps: f64,
    /// Burst allowance for the same limiter.
    pub rate_limit_burst: i64,
}

impl Default for DeciderAgentConfig {
    fn default() -> Self {
        Self {
            llm: LlmAgentConfig::default(),
            enable: false,
            host: "agentcage.local".to_owned(),
            context: String::new(),
            rate_limit_rps: 1.0,
            rate_limit_burst: 5,
        }
    }
}

impl DeciderAgentConfig {
    /// The built-in never-grant set ∪ the control host.
    ///
    /// Operator `never_grant` is deferred; the fixed defaults are the
    /// hard floor the decider can't override.
    #[must_use]
    pub fn effective_never_grant(&self) -> std::collections::BTreeSet<String> {
        let mut out: std::collections::BTreeSet<String> = AUTO_NEVER_GRANT
            .iter()
            .map(|host| host.to_lowercase().trim_end_matches('.').to_owned())
            .collect();
        out.insert(self.host.to_lowercase().trim_end_matches('.').to_owned());
        out
    }
}

/// `WatcherAgentConfig` — `agents.watcher`, the traffic watcher.
///
/// An opt-in in-egress LLM agent that re-analyzes the cage's recent
/// traffic (audit stream + HAR capture) after the fact and flags
/// suspicious patterns; where its analysis damns a runtime grant it
/// revokes it (narrowing only — the egress never edits the operator's
/// baseline). Sibling of `agents.decider` under the same trust model:
/// the decider guards the front door (before a grant), the watcher
/// guards the house (after the traffic). Was top-level `watcher:`
/// through 0.39. See docs/explain/traffic-watcher.md.
#[derive(Clone, Debug, PartialEq)]
pub struct WatcherAgentConfig {
    /// The shared LLM client fields. Note the timeout default differs
    /// from the decider's: 30s, not 15s.
    pub llm: LlmAgentConfig,
    /// Master switch; an absent block = zero surface.
    pub enable: bool,
    /// Scan cadence. One LLM call per interval at most (and only when
    /// the window had traffic — a quiet cage costs nothing). 60s floor
    /// so a mis-typed value cannot turn the watcher into a hot loop.
    ///
    /// 15 minutes is chosen for the BILL, not for detection latency:
    /// with the digest budget below it keeps a frontier-priced model
    /// under ~$50/month and a fast one near $2, where a 5-minute
    /// cadence put the same frontier model near $200. This is an
    /// after-the-fact auditor by design, so trading latency for a
    /// predictable bill is the right default; lower it deliberately if
    /// you want faster detection.
    pub interval_seconds: f64,
    /// After-the-fact lookback on the FIRST scan after an egress
    /// (re)start: how far back into `capture.jsonl` the initial window
    /// reaches. The in-memory audit ring only covers since-start, so
    /// this bounds the durable capture history re-read. 24h cap.
    pub window_seconds: f64,
    /// Flows per analysis window (prompt-size cap). The digest is built
    /// from aggregates plus at most this many capture samples.
    pub max_flows: i64,
    /// Apply runtime-grant revocations autonomously. False = the
    /// watcher only records findings + recommendations; revocations
    /// then degrade to findings the operator applies with `agentcage
    /// cage grants <name> revoke` / `domain rm`.
    pub auto_revoke: bool,
    /// Collapse repeated flow shapes in the digest into one sample with
    /// a count. On by default: measured at 18.4% of the prompt payload
    /// on real traffic, and repetition becomes an explicit count rather
    /// than something the model must infer. The escape hatch exists
    /// because this changes what a security feature sees.
    pub dedup_samples: bool,
    /// Hard ceiling on the digest handed to the model, in estimated
    /// tokens. 8000 with the 15-minute cadence is ~885k tokens/day.
    /// This is the only knob that bounds spend independently of how
    /// much traffic the cage makes: `max_flows` bounds SAMPLES, and a
    /// sample's size varies with body excerpts, so flows alone cannot
    /// bound cost. Without it the validator accepted configurations
    /// costing tens of thousands of dollars a month. 0 disables the
    /// ceiling.
    pub max_digest_tokens: i64,
    /// Operator free-text describing the cage's purpose — the same
    /// trusted context channel as `agents.decider.context`, framed
    /// identically in the watcher's system prompt. 4096-char cap
    /// (validation, not parsing).
    pub context: String,
}

impl Default for WatcherAgentConfig {
    fn default() -> Self {
        Self {
            llm: LlmAgentConfig {
                timeout_seconds: 30.0,
                ..LlmAgentConfig::default()
            },
            enable: false,
            interval_seconds: 900.0,
            window_seconds: 3600.0,
            max_flows: 200,
            auto_revoke: true,
            dedup_samples: true,
            max_digest_tokens: 8000,
            context: String::new(),
        }
    }
}

/// `AgentsConfig` — the roster of in-egress LLM agents.
///
/// Both blocks are opt-in; the defaults are fully off. Every block here
/// is an LLM call the operator pays for, and each holds an egress-only
/// API key (never cage-visible, even as a placeholder). An absent block
/// adds zero surface.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct AgentsConfig {
    /// The policy decider.
    pub decider: DeciderAgentConfig,
    /// The traffic watcher.
    pub watcher: WatcherAgentConfig,
}

/// The three `lifecycle` values.
pub const VALID_LIFECYCLES: [&str; 3] = ["service", "interactive", "ephemeral"];

/// The `agentcage:secret:` placeholder prefix.
///
/// Format: `agentcage:secret:<ENV>:<32 hex chars>` (128 bits of
/// entropy). Guessable placeholders like `{{GH_TOKEN}}` are an
/// accidental-substitution hazard: any file the agent sends outbound
/// that happens to contain that literal text (template files, docs)
/// would get the real secret injected. The random suffix makes a
/// collision with legitimate content vanishingly unlikely, and the
/// prefix makes a placeholder self-identifying. The proxy matches
/// placeholders as literal strings, so the token can be any stable
/// string — no delimiters required.
pub const PLACEHOLDER_PREFIX: &str = "agentcage:secret:";

/// Transform names `secret_injection` accepts.
pub const KNOWN_TRANSFORMS: [&str; 1] = ["google-jwt-bearer"];

/// Built-in inspector names recognized by the egress.
///
/// Source of truth on the egress side: the dispatch in
/// `agentcage-egress`'s `inspect::chain`. Mirrored here so the apple-container
/// validator can flag typos at parse time instead of letting them
/// silently no-op at runtime. Keep in sync when adding a new built-in
/// inspector.
pub const BUILTIN_INSPECTOR_NAMES: [&str; 5] =
    ["domain", "secrets", "body-size", "entropy", "content-type"];

/// The three `secrets.scope` values.
pub const VALID_SECRET_SCOPES: [&str; 3] = ["auto", "user", "system"];

/// `Config` — a parsed `cage.yaml`.
#[derive(Clone, Debug, PartialEq)]
pub struct Config {
    /// Cage name; also the systemd unit and network prefix.
    pub name: String,
    /// `container` | `vm` | `apple-container`. **Computed** when the
    /// key is absent — see the module docs.
    pub isolation: String,
    /// `service` | `interactive` | `ephemeral`.
    pub lifecycle: String,
    /// The workload container.
    pub container: ContainerConfig,
    /// At-rest secret storage.
    pub secrets: SecretsConfig,
    /// Placeholder-to-credential rules.
    pub secret_injection: Vec<SecretInjectionRule>,
    /// Inspector chain — the same shape the egress reads from
    /// cage.yaml's top-level `inspectors:` list. Each entry is
    /// `{name: string, config: mapping, path: string?}`. Kept as raw
    /// mappings (not a typed struct) because the egress reads each
    /// entry's `config` itself and the config flow has to be
    /// byte-identical across backends. See `agentcage-egress`'s
    /// `inspect::chain` for the dispatch.
    pub inspectors: Vec<Mapping>,
    /// Non-HTTP relays (IMAP, SMTP).
    pub protocol_relays: Vec<ProtocolRelay>,
    /// Upstream resolvers dnsmasq forwards to. **Computed** from the
    /// host when the key is absent — see the module docs.
    pub dns_servers: Vec<String>,
    /// Egress domain policy.
    pub domains: DomainConfig,
    /// In-egress LLM agents (opt-in): the policy decider (adjudicates
    /// the caged agent's runtime domain requests) and the traffic
    /// watcher (after-the-fact auditor). Parsed here, plumbed into the
    /// egress's `proxy-config.yaml` via `state._PROXY_KEYS` ("agents"),
    /// enforced by the egress proxy's policy API and traffic watcher. Absent blocks → default (disabled) configs → zero
    /// surface.
    pub agents: AgentsConfig,
    /// Logging knobs.
    pub logging: LoggingConfig,
    /// Capture knobs.
    pub capture: CaptureConfig,
    /// The egress process's memory limits (`egress:`).
    pub egress: super::egress::EgressConfig,
    /// Egress port policy.
    pub ports: PortsConfig,
    /// Lima guest sizing, for `isolation: vm`.
    pub vm: VmConfig,
    /// Free-text shown by `cage help`.
    pub help: String,
    /// Named argv shortcuts for `cage exec`.
    pub exec_aliases: OrderedMap<Vec<String>>,
    /// Scaffold name, stored in metadata for `cage ls`.
    pub scaffold: String,
    /// apple-container only: when true, agentcage installs a per-cage
    /// launchd plist into `~/Library/LaunchAgents` so the cage
    /// re-starts automatically at user login. Opt-in because most users
    /// prefer to control which cages come back after a reboot. Other
    /// isolation backends ignore this. See
    /// docs/explain/isolation-backends.md.
    pub apple_container_autostart: bool,
}

impl Default for Config {
    /// The `Config()` a bare `@dataclass` call produces.
    ///
    /// `load_config` returns exactly this for an empty file and for one
    /// whose document is not a mapping, so it is a reachable value and
    /// not just a constructor convenience — which is why `isolation`
    /// is `"container"` here even though a real load computes it.
    fn default() -> Self {
        Self {
            name: String::new(),
            isolation: "container".to_owned(),
            lifecycle: "service".to_owned(),
            container: ContainerConfig::default(),
            secrets: SecretsConfig::default(),
            secret_injection: Vec::new(),
            inspectors: Vec::new(),
            protocol_relays: Vec::new(),
            dns_servers: Vec::new(),
            domains: DomainConfig::default(),
            agents: AgentsConfig::default(),
            logging: LoggingConfig::default(),
            capture: CaptureConfig::default(),
            egress: super::egress::EgressConfig::default(),
            ports: PortsConfig::default(),
            vm: VmConfig::default(),
            help: String::new(),
            exec_aliases: OrderedMap::new(),
            scaffold: String::new(),
            apple_container_autostart: false,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{Config, ContainerConfig, DeciderAgentConfig, DomainConfig, LoggingConfig};

    /// `Default` is the dataclass default, which for `isolation` is the
    /// *annotation*, not what a real load produces.
    #[test]
    fn config_default_mirrors_the_dataclass() {
        let config = Config::default();
        assert_eq!(config.isolation, "container");
        assert_eq!(config.lifecycle, "service");
        assert_eq!(config.container.user, "1000:1000");
        assert!(config.container.read_only);
        assert_eq!(config.container.drop_capabilities, ["ALL"]);
        assert_eq!(config.vm.vcpus, 4);
        assert_eq!(config.ports.tcp.allow, [80, 443]);
    }

    /// One number, both paths. `parse.rs` has the twin that asserts the
    /// loader's missing-key fallback is the same value (#415).
    #[test]
    fn timeout_start_sec_defaults_to_120() {
        assert_eq!(ContainerConfig::default().timeout_start_sec, 120);
    }

    #[test]
    fn domain_list_follows_mode() {
        let mut domains = DomainConfig {
            allow: vec!["a.example.com".to_owned()],
            block: vec!["b.example.com".to_owned()],
            ..DomainConfig::default()
        };
        assert!(domains.list().is_empty());
        domains.mode = "allowlist".to_owned();
        assert_eq!(domains.list(), ["a.example.com"]);
        domains.mode = "blocklist".to_owned();
        assert_eq!(domains.list(), ["b.example.com"]);
    }

    #[test]
    fn level_for_inherits_when_the_override_is_empty() {
        let logging = LoggingConfig {
            level: "warning".to_owned(),
            dns: "debug".to_owned(),
            ..LoggingConfig::default()
        };
        assert_eq!(logging.level_for("dns"), "debug");
        assert_eq!(logging.level_for("proxy"), "warning");
        assert_eq!(logging.level_for("nonsense"), "warning");
    }

    #[test]
    fn never_grant_always_holds_the_control_host() {
        let decider = DeciderAgentConfig::default();
        let never = decider.effective_never_grant();
        assert!(never.contains("agentcage.local"));
        assert!(never.contains("metadata.goog"));
        assert_eq!(never.len(), 5);
    }
}
