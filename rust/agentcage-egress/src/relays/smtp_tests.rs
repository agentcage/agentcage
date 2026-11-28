//! The SMTP relay against `tests/fixtures/egress/smtp.json`, recorded from
//! an earlier release's relay, plus the goodbye on stop added since.
//!
//! `AGENTCAGE_BLESS=1 cargo test -p agentcage-egress smtp_corpus`
//! rewrites the corpus with what this relay does.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::io::AsyncWriteExt;
use tokio::net::{TcpListener, TcpStream};

use super::*;
use crate::audit::MemorySink;
use crate::inspect::Severity;
use crate::json::{self, Json};
use crate::relays::testkit::{
    arr, bless, blessing, boolean, dec, enc, load, merged, text, without_ts, yaml,
};

const CORPUS: &str = "smtp.json";
const USER: &str = "agent@example.com";
const PASS: &str = "real-app-password";

fn set(case: &mut Json, key: &str, value: Json) {
    case.set(key, value);
}

#[test]
fn smtp_corpus_headers_and_addresses() {
    let mut corpus = load(CORPUS);
    let mut failures = Vec::new();
    let bless_now = blessing();
    if let Json::Object(pairs) = &mut corpus {
        for (key, cases) in pairs.iter_mut() {
            let Json::Array(cases) = cases else { continue };
            for case in cases {
                match key.as_str() {
                    "headers" => {
                        let (ct, headers) = message_headers(&dec(case.get("body").unwrap()));
                        let got_ct = Json::Str(ct);
                        let got_h = Json::Array(
                            headers
                                .into_iter()
                                .map(|(k, v)| Json::Array(vec![Json::Str(k), Json::Str(v)]))
                                .collect(),
                        );
                        if bless_now {
                            set(case, "content_type", got_ct);
                            set(case, "headers", got_h);
                        } else if case.get("content_type") != Some(&got_ct)
                            || case.get("headers") != Some(&got_h)
                        {
                            failures.push(format!(
                                "{}: {} {}",
                                json::to_string(case),
                                json::to_string(&got_ct),
                                json::to_string(&got_h)
                            ));
                        }
                    }
                    "addresses" => {
                        let got = extract_address(text(case.get("arg").unwrap()))
                            .map_or(Json::Null, Json::Str);
                        if bless_now {
                            set(case, "address", got);
                        } else if case.get("address") != Some(&got) {
                            failures.push(format!(
                                "{}: {}",
                                json::to_string(case),
                                json::to_string(&got)
                            ));
                        }
                    }
                    _ => {}
                }
            }
        }
    }
    if bless_now {
        bless(CORPUS, &corpus);
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

// ── Test inspectors ─────────────────────────────────────

/// The generator's `MarkerInspector`: a marker check, or a recorder of
/// the contexts it is shown.
#[derive(Debug)]
struct Marker {
    spec: Json,
    name: String,
    contexts: Arc<Mutex<Vec<Json>>>,
}

impl Inspector for Marker {
    fn name(&self) -> &str {
        &self.name
    }

    fn inspect_request(&self, ctx: &Context) -> Option<Verdict> {
        if text(self.spec.get("kind").unwrap()) == "recorder" {
            let headers = ctx
                .headers
                .iter()
                .map(|(k, v)| Json::Array(vec![Json::Str(k.clone()), Json::Str(v.clone())]))
                .collect();
            self.contexts.lock().unwrap().push(json::object([
                ("inspector", Json::Str(self.name.clone())),
                ("url", Json::Str(ctx.url.clone())),
                ("host", Json::Str(ctx.host.clone())),
                ("method", Json::Str(ctx.method.clone())),
                ("headers", Json::Array(headers)),
                ("content_type", Json::Str(ctx.content_type.clone())),
                (
                    "body_text",
                    ctx.body_text.clone().map_or(Json::Null, Json::Str),
                ),
                (
                    "body_size",
                    Json::Int(i64::try_from(ctx.body_size).unwrap()),
                ),
                (
                    "body_entropy",
                    ctx.body_entropy.map_or(Json::Null, Json::Float),
                ),
                (
                    "prior",
                    Json::Array(
                        ctx.prior_results
                            .iter()
                            .map(|r| Json::Str(r.inspector.clone()))
                            .collect(),
                    ),
                ),
            ]));
            return None;
        }
        let marker = text(self.spec.get("marker").unwrap());
        if !ctx.body_text.as_deref().is_some_and(|t| t.contains(marker)) {
            return None;
        }
        let action = text(self.spec.get("action").unwrap());
        Some(Verdict::new(
            self.name.clone(),
            if action == "block" {
                Action::Block
            } else {
                Action::Flag
            },
            format!("{action}: {marker}"),
            Severity::parse(
                self.spec
                    .get("severity")
                    .and_then(Json::as_str)
                    .unwrap_or("warning"),
            )
            .unwrap(),
        ))
    }
}

// ── Mock upstream ───────────────────────────────────────

#[derive(Debug, Default)]
struct Recorder {
    commands: Vec<Json>,
    auth_seen: Option<(String, String)>,
    transactions: Vec<Json>,
}

type Rd = Reader<tokio::net::tcp::OwnedReadHalf>;

async fn line(r: &mut Rd) -> Vec<u8> {
    match r.read_line(usize::MAX / 2).await {
        Ok(Line::Data(l)) => l,
        _ => Vec::new(),
    }
}

fn first_address(l: &[u8]) -> String {
    let Some(open) = l.iter().position(|&b| b == b'<') else {
        return String::new();
    };
    let rest = &l[open + 1..];
    match rest.iter().position(|&b| b == b'>') {
        Some(close) if close > 0 => String::from_utf8_lossy(&rest[..close]).into_owned(),
        _ => String::new(),
    }
}

/// The mock submission host of `tests/test_protocol_relays_smtp.py`.
#[allow(clippy::too_many_lines)]
async fn serve_upstream(stream: TcpStream, up: Json, rec: Arc<Mutex<Recorder>>) {
    let (read, mut w) = stream.into_split();
    let mut r = Reader::new(read);
    if boolean(up.get("silent")) {
        while !r.read_some(4096).await.unwrap_or_default().is_empty() {}
        return;
    }
    let reject: Vec<String> = up
        .get("reject_rcpts")
        .map_or_default(|v| arr(v).iter().map(|s| text(s).to_owned()).collect());
    let _ = w.write_all(b"220 fake.upstream ESMTP\r\n").await;
    let (mut sender, mut recipients) = (String::new(), Vec::new());
    loop {
        let l = line(&mut r).await;
        if l.is_empty() {
            return;
        }
        rec.lock().unwrap().commands.push(enc(&l));
        let upper = l.to_ascii_uppercase();
        let reply: Vec<u8> = if upper.starts_with(b"EHLO") || upper.starts_with(b"HELO") {
            b"250-fake.upstream\r\n250-AUTH PLAIN LOGIN\r\n250-SIZE 10485760\r\n250 8BITMIME\r\n"
                .to_vec()
        } else if upper.starts_with(b"AUTH PLAIN") {
            let token = String::from_utf8_lossy(&l[b"AUTH PLAIN ".len().min(l.len())..])
                .trim()
                .to_owned();
            let decoded = base64::engine::general_purpose::STANDARD
                .decode(token)
                .unwrap_or_default();
            let parts: Vec<&[u8]> = decoded.split(|&b| b == 0).collect();
            if parts.len() < 3 {
                b"535 5.7.8 bad auth\r\n".to_vec()
            } else {
                let user = String::from_utf8_lossy(parts[1]).into_owned();
                let pwd = String::from_utf8_lossy(parts[2]).into_owned();
                rec.lock().unwrap().auth_seen = Some((user.clone(), pwd.clone()));
                if boolean(up.get("echo_auth")) {
                    [
                        b"535-5.7.8 rejected: ",
                        without_line_ending(&l),
                        b"\r\n535 5.7.8 password ",
                        pwd.as_bytes(),
                        b" is wrong\r\n",
                    ]
                    .concat()
                } else if boolean(up.get("fail_auth")) || user != USER || pwd != PASS {
                    b"535 5.7.8 bad credentials\r\n".to_vec()
                } else {
                    b"235 2.7.0 authenticated\r\n".to_vec()
                }
            }
        } else if upper.starts_with(b"MAIL FROM") {
            sender = first_address(&l);
            recipients.clear();
            b"250 2.1.0 ok\r\n".to_vec()
        } else if upper.starts_with(b"RCPT TO") {
            let rcpt = first_address(&l);
            if reject.contains(&rcpt) {
                b"550 5.7.1 upstream-reject\r\n".to_vec()
            } else {
                recipients.push(rcpt);
                b"250 2.1.5 ok\r\n".to_vec()
            }
        } else if upper.starts_with(b"DATA") {
            if boolean(up.get("reject_data")) {
                b"554 5.7.0 no data today\r\n".to_vec()
            } else {
                let _ = w.write_all(b"354 end with .\r\n").await;
                let mut body = Vec::new();
                loop {
                    let ln = line(&mut r).await;
                    if ln.is_empty() || ln == b".\r\n" || ln == b".\n" {
                        break;
                    }
                    body.extend_from_slice(if ln.starts_with(b"..") { &ln[1..] } else { &ln });
                }
                rec.lock().unwrap().transactions.push(json::object([
                    ("sender", Json::Str(sender.clone())),
                    (
                        "recipients",
                        Json::Array(recipients.iter().map(|r| Json::Str(r.clone())).collect()),
                    ),
                    ("data", enc(&body)),
                ]));
                b"250 2.0.0 queued as ABC123\r\n".to_vec()
            }
        } else if upper.starts_with(b"RSET") {
            sender.clear();
            recipients.clear();
            b"250 2.0.0 ok\r\n".to_vec()
        } else if upper.starts_with(b"QUIT") {
            let _ = w.write_all(b"221 2.0.0 bye\r\n").await;
            return;
        } else if upper.starts_with(b"NOOP") {
            b"250 2.0.0 ok\r\n".to_vec()
        } else {
            b"502 5.5.1 unknown\r\n".to_vec()
        };
        let _ = w.write_all(&reply).await;
    }
}

fn entry(policy: &Json, port: u16) -> Value {
    let base = json::parse(&format!(
        r#"{{"name": "test-smtp", "type": "smtp", "listen": "127.0.0.1:0",
            "upstream": {{"host": "127.0.0.1", "port": {port}, "tls": false}},
            "auth": {{"type": "smtp-plain", "user_source": "env:TEST_SMTP_USER",
                      "password_source": "env:TEST_SMTP_PASS"}},
            "policy": {{"sender_allowlist": [], "recipient_allowlist": {{"addresses": [], "domains": []}},
                        "max_message_bytes": 5242880, "max_recipients": 10,
                        "send_rate_limit": "100/min", "conn_rate_limit": "100/min"}}}}"#
    ))
    .unwrap();
    let pol = merged(base.get("policy").unwrap().clone(), policy);
    let mut e = base;
    e.set("policy", pol);
    yaml(&e)
}

async fn read_response(r: &mut Rd) -> Json {
    let mut lines = Vec::new();
    loop {
        let l =
            match tokio::time::timeout(Duration::from_secs(5), r.read_line(usize::MAX / 2)).await {
                Ok(Ok(Line::Data(l))) => l,
                _ => Vec::new(),
            };
        if l.is_empty() {
            lines.push(Json::string("<eof>"));
            return Json::Array(lines);
        }
        let more = l.get(3) == Some(&b'-');
        lines.push(enc(&l));
        if !more {
            return Json::Array(lines);
        }
    }
}

fn seconds(v: Option<&Json>) -> Duration {
    match v {
        Some(Json::Float(f)) => Duration::from_secs_f64(*f),
        Some(Json::Int(n)) => Duration::from_secs(u64::try_from(*n).unwrap()),
        _ => Duration::ZERO,
    }
}

#[allow(clippy::too_many_lines)] // one recorded session, step by step
async fn run_session(case: &Json) -> Json {
    let up = case.get("upstream").cloned().unwrap();
    let rec = Arc::new(Mutex::new(Recorder::default()));
    let (up_port, server) = if boolean(up.get("unreachable")) {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        (l.local_addr().unwrap().port(), None)
    } else {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let (up, rec) = (up.clone(), rec.clone());
        (
            port,
            Some(tokio::spawn(async move {
                loop {
                    let (s, _) = listener.accept().await.unwrap();
                    tokio::spawn(serve_upstream(s, up.clone(), rec.clone()));
                }
            })),
        )
    };
    let contexts = Arc::new(Mutex::new(Vec::new()));
    let inspectors: Vec<Arc<dyn Inspector>> = arr(case.get("inspectors").unwrap())
        .iter()
        .map(|spec| {
            Arc::new(Marker {
                name: text(spec.get("name").unwrap()).to_owned(),
                spec: spec.clone(),
                contexts: contexts.clone(),
            }) as Arc<dyn Inspector>
        })
        .collect();
    let sink = Arc::new(MemorySink::default());
    let settings = RelaySettings {
        log_allowed: boolean(case.get("log_allowed")),
        inspectors: inspectors.into(),
    };
    let cfg = SmtpConfig::parse(&entry(case.get("policy").unwrap(), up_port)).unwrap();
    let relay = SmtpRelay::with_credentials(cfg, USER.into(), PASS.into(), sink.clone(), &settings)
        .unwrap();
    relay.start().await.unwrap();
    let port = relay.local_addr().await.unwrap().port();
    let (r, mut w) = TcpStream::connect(("127.0.0.1", port))
        .await
        .unwrap()
        .into_split();
    let mut r = Reader::new(r);
    let greeting = read_response(&mut r).await;
    let mut steps = Vec::new();
    for step in arr(case.get("steps").unwrap()) {
        tokio::time::sleep(seconds(step.get("sleep"))).await;
        if let Some(data) = step.get("send") {
            let _ = w.write_all(&dec(data)).await;
        }
        if boolean(step.get("new_client")) {
            let (r2, _w2) = TcpStream::connect(("127.0.0.1", port))
                .await
                .unwrap()
                .into_split();
            let mut r2 = Reader::new(r2);
            steps.push(Json::Array(vec![read_response(&mut r2).await]));
            continue;
        }
        let n = step.get("responses").map_or(1, crate::relays::testkit::int);
        let mut got = Vec::new();
        for _ in 0..n {
            got.push(read_response(&mut r).await);
        }
        steps.push(Json::Array(got));
    }
    drop((r, w));
    tokio::time::sleep(Duration::from_millis(100)).await;
    relay.stop().await;
    if let Some(task) = server {
        task.abort();
    }
    let mut audit: Vec<Json> = sink.entries().iter().map(without_ts).collect();
    if boolean(case.get("mask_error")) {
        for e in &mut audit {
            if e.get("error").is_some() {
                e.set("error", Json::string("<masked>"));
            }
        }
    }
    let rec = rec.lock().unwrap();
    let contexts = contexts.lock().unwrap().clone();
    json::object([
        ("greeting", greeting),
        ("steps", Json::Array(steps)),
        (
            "upstream",
            json::object([
                ("commands", Json::Array(rec.commands.clone())),
                (
                    "auth_seen",
                    rec.auth_seen.clone().map_or(Json::Null, |(u, p)| {
                        Json::Array(vec![Json::Str(u), Json::Str(p)])
                    }),
                ),
                ("transactions", Json::Array(rec.transactions.clone())),
            ]),
        ),
        ("audit", Json::Array(audit)),
        ("contexts", Json::Array(contexts)),
    ])
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn smtp_corpus_sessions() {
    let mut corpus = load(CORPUS);
    let mut failures = Vec::new();
    let Json::Object(pairs) = &mut corpus else {
        panic!()
    };
    let sessions = &mut pairs.iter_mut().find(|(k, _)| k == "sessions").unwrap().1;
    let Json::Array(sessions) = sessions else {
        panic!()
    };
    for case in sessions.iter_mut() {
        let got = run_session(case).await;
        if case.get("expect") != Some(&got) {
            if blessing() {
                case.set("expect", got);
            } else {
                failures.push(format!(
                    "{}\n  want {}\n  got  {}",
                    text(case.get("name").unwrap()),
                    json::to_string(case.get("expect").unwrap()),
                    json::to_string(&got)
                ));
            }
        }
    }
    if blessing() {
        bless(CORPUS, &corpus);
    }
    assert!(
        failures.is_empty(),
        "{} mismatches:\n{}",
        failures.len(),
        failures.join("\n")
    );
}

/// Stopping the relay ends an idle session with `421` (earlier releases
/// cut the connection).
#[tokio::test]
async fn stop_sends_421_to_open_sessions() {
    let cfg = SmtpConfig::parse(&entry(&Json::Object(Vec::new()), 1)).unwrap();
    let sink = Arc::new(MemorySink::default());
    let relay = SmtpRelay::with_credentials(
        cfg,
        USER.into(),
        PASS.into(),
        sink,
        &RelaySettings::default(),
    )
    .unwrap();
    relay.start().await.unwrap();
    let port = relay.local_addr().await.unwrap().port();
    let (r, _w) = TcpStream::connect(("127.0.0.1", port))
        .await
        .unwrap()
        .into_split();
    let mut r = Reader::new(r);
    let _ = read_response(&mut r).await;
    relay.stop().await;
    assert_eq!(
        json::to_string(&read_response(&mut r).await),
        r#"["421 4.3.2 relay shutting down\r\n"]"#
    );
}

#[test]
fn credentials_must_resolve() {
    let cfg = SmtpConfig::parse(&entry(&Json::Object(Vec::new()), 1)).unwrap();
    let err = SmtpRelay::with_credentials(
        cfg,
        String::new(),
        PASS.into(),
        Arc::new(MemorySink::default()),
        &RelaySettings::default(),
    )
    .unwrap_err();
    assert_eq!(
        err,
        "smtp relay test-smtp: credentials not resolved (user_source='env:TEST_SMTP_USER', password_source='env:TEST_SMTP_PASS')"
    );
    let e =
        yaml(&json::parse(r#"{"name": "x", "auth": {"user_source": "cmd:pass show"}}"#).unwrap());
    assert_eq!(
        SmtpRelay::new(
            &e,
            Arc::new(MemorySink::default()),
            &RelaySettings::default()
        )
        .unwrap_err(),
        "unsupported relay credential source: 'cmd:pass show'"
    );
}

/// A cage that hangs up in the middle of `DATA` sent no message: nothing
/// is delivered, the send slot is given back, and the abort is audited.
/// (The replaced implementation delivered the truncated body.)
#[tokio::test]
async fn a_message_cut_off_mid_data_is_not_delivered() {
    let rec = Arc::new(Mutex::new(Recorder::default()));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let up_port = listener.local_addr().unwrap().port();
    let r2 = rec.clone();
    let task = tokio::spawn(async move {
        loop {
            let (s, _) = listener.accept().await.unwrap();
            tokio::spawn(serve_upstream(s, Json::Object(Vec::new()), r2.clone()));
        }
    });
    let cfg = SmtpConfig::parse(&entry(
        &json::parse(r#"{"send_rate_limit": "1/hour"}"#).unwrap(),
        up_port,
    ))
    .unwrap();
    let sink = Arc::new(MemorySink::default());
    let relay = SmtpRelay::with_credentials(
        cfg,
        USER.into(),
        PASS.into(),
        sink.clone(),
        &RelaySettings::default(),
    )
    .unwrap();
    relay.start().await.unwrap();
    let port = relay.local_addr().await.unwrap().port();

    let (r, mut w) = TcpStream::connect(("127.0.0.1", port))
        .await
        .unwrap()
        .into_split();
    let mut r = Reader::new(r);
    let _ = read_response(&mut r).await;
    for cmd in [
        &b"EHLO x\r\n"[..],
        b"MAIL FROM:<agent@example.com>\r\n",
        b"RCPT TO:<friend@example.com>\r\n",
        b"DATA\r\n",
    ] {
        w.write_all(cmd).await.unwrap();
        let _ = read_response(&mut r).await;
    }
    w.write_all(b"Subject: half\r\n\r\nthe first half\r\n.")
        .await
        .unwrap();
    drop((r, w));
    tokio::time::sleep(Duration::from_millis(200)).await;

    // The slot came back: a full message on a new session still goes out.
    let (r, mut w) = TcpStream::connect(("127.0.0.1", port))
        .await
        .unwrap()
        .into_split();
    let mut r = Reader::new(r);
    let _ = read_response(&mut r).await;
    for cmd in [
        &b"EHLO x\r\n"[..],
        b"MAIL FROM:<agent@example.com>\r\n",
        b"RCPT TO:<friend@example.com>\r\n",
        b"DATA\r\n",
    ] {
        w.write_all(cmd).await.unwrap();
        let _ = read_response(&mut r).await;
    }
    w.write_all(b"Subject: whole\r\n\r\nall of it\r\n.\r\n")
        .await
        .unwrap();
    let done = read_response(&mut r).await;
    relay.stop().await;
    task.abort();

    assert_eq!(
        json::to_string(&done),
        r#"["250 2.0.0 ok (upstream 250 2.0.0 queued as ABC123)\r\n"]"#
    );
    let transactions = rec.lock().unwrap().transactions.clone();
    assert_eq!(transactions.len(), 1, "{transactions:?}");
    assert_eq!(
        transactions[0].get("data"),
        Some(&Json::string("Subject: whole\r\n\r\nall of it\r\n"))
    );
    let audit: Vec<String> = sink.entries().iter().map(json::to_string).collect();
    assert_eq!(
        audit,
        [
            r#"{"kind": "smtp_data_aborted", "relay": "test-smtp", "decision": "blocked", "reason": "cage disconnected before end of data", "sender": "agent@example.com", "recipients": ["friend@example.com"], "size": 34}"#
        ]
    );
}

// ── Envelope address syntax ─────────────────────────────

/// A session for [`run_session`]: `policy` over the test defaults, and
/// one step (one reply) per line in `sends`.
fn scripted(policy: &str, sends: &[&[u8]]) -> Json {
    json::object([
        (
            "steps",
            Json::Array(
                sends
                    .iter()
                    .map(|send| json::object([("send", enc(send))]))
                    .collect(),
            ),
        ),
        ("policy", json::parse(policy).unwrap()),
        ("upstream", Json::Object(Vec::new())),
        ("inspectors", Json::Array(Vec::new())),
    ])
}

/// The first line of the reply to each step.
fn replies(got: &Json) -> Vec<String> {
    arr(got.get("steps").unwrap())
        .iter()
        .map(|step| text(&arr(&arr(step)[0])[0]).to_owned())
        .collect()
}

/// What the mock upstream was sent, as lossy text.
fn upstream_commands(got: &Json) -> Vec<String> {
    arr(got.get("upstream").unwrap().get("commands").unwrap())
        .iter()
        .map(|command| String::from_utf8_lossy(&dec(command)).into_owned())
        .collect()
}

/// The envelope the mock upstream was sent.
fn upstream_envelope(got: &Json) -> Vec<String> {
    upstream_commands(got)
        .into_iter()
        .filter(|command| command.starts_with("MAIL") || command.starts_with("RCPT"))
        .collect()
}

const DOMAIN_ALLOWLIST: &str = r#"{"recipient_allowlist": {"domains": ["example.com"]}}"#;
const BODY: &[u8] = b"Subject: hi\r\n\r\nHello.\r\n.\r\n";
const NOTHING: [&str; 0] = [];

/// Every recipient that used to pass a `domains: [example.com]` allowlist
/// while naming another domain to the upstream, or smuggling a second
/// command to it. Each is refused, and the transaction has no recipient.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_recipient_that_is_not_one_address_never_passes_the_domain_allowlist() {
    let bypasses: [&[u8]; 9] = [
        // An unterminated RFC 822 comment: a tolerant server drops it and
        // delivers to evil@evil.test.
        b"RCPT TO:<evil@evil.test (.example.com>\r\n",
        b"RCPT TO:<evil@evil.test\t.example.com>\r\n",
        b"RCPT TO:<evil@evil.test .example.com>\r\n",
        // Bare CRs: a server that ends lines there reads two more commands.
        b"RCPT TO:x@example.com>\rRCPT TO:<evil@evil.test\r.example.com\r\n",
        b"RCPT TO:<x@example.com>\rRCPT TO:<evil@evil.test>\r\n",
        b"RCPT TO:<evil@evil.test\0.example.com>\r\n",
        b"RCPT TO:<evil@evil.test>@example.com\r\n",
        b"RCPT TO:<@example.com:evil@evil.test>\r\n",
        b"RCPT TO:<evil@evil.test@example.com>\r\n",
    ];
    for bypass in bypasses {
        let shown = String::from_utf8_lossy(bypass).into_owned();
        let got = run_session(&scripted(
            DOMAIN_ALLOWLIST,
            &[
                b"EHLO cage.local\r\n",
                b"MAIL FROM:<agent@example.com>\r\n",
                bypass,
                b"DATA\r\n",
            ],
        ))
        .await;
        let replies = replies(&got);
        assert!(replies[2].starts_with('5'), "{shown:?}: {replies:?}");
        assert_eq!(
            replies[3], "503 need MAIL FROM and at least one RCPT TO\r\n",
            "{shown:?}"
        );
        assert_eq!(upstream_commands(&got), NOTHING, "{shown:?}");
        let audit = json::to_string(got.get("audit").unwrap());
        assert!(
            audit.contains(r#""decision": "blocked""#),
            "{shown:?}: {audit}"
        );
    }
}

/// A refused recipient leaves nothing behind: the message that follows
/// goes to the recipients that parsed, written out by the relay.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn only_parsed_addresses_are_forwarded_and_in_canonical_form() {
    let got = run_session(&scripted(
        DOMAIN_ALLOWLIST,
        &[
            b"EHLO cage.local\r\n",
            b"MAIL FROM:<agent@example.com> SIZE=100 BODY=8BITMIME\r\n",
            b"RCPT TO:<evil@evil.test (.example.com>\r\n",
            b"RCPT TO:<x@example.com>\rRCPT TO:<evil@evil.test>\r\n",
            b"RCPT TO:<Friend@Sub.EXAMPLE.com> NOTIFY=NEVER\r\n",
            b"DATA\r\n",
            BODY,
        ],
    ))
    .await;
    let replies = replies(&got);
    assert_eq!(
        replies[2],
        "501 5.1.3 malformed recipient address: domain is not dot-separated labels of letters, \
         digits and hyphens\r\n"
    );
    assert_eq!(replies[3], "500 5.5.2 bare CR in command line\r\n");
    assert_eq!(replies[4], "250 2.1.5 recipient ok\r\n");
    assert!(replies[6].starts_with("250 2.0.0 ok"), "{replies:?}");
    assert_eq!(
        upstream_envelope(&got),
        [
            "MAIL FROM:<agent@example.com>\r\n",
            "RCPT TO:<Friend@Sub.EXAMPLE.com>\r\n"
        ]
    );
    let audit: Vec<String> = arr(got.get("audit").unwrap())
        .iter()
        .map(json::to_string)
        .collect();
    assert_eq!(
        audit,
        [
            r#"{"kind": "smtp_command", "relay": "test-smtp", "command": "RCPT", "decision": "blocked", "argument": "<evil@evil.test (.example.com>", "reason": "malformed address: domain is not dot-separated labels of letters, digits and hyphens"}"#,
            r#"{"kind": "smtp_command", "relay": "test-smtp", "decision": "blocked", "argument": "RCPT TO:<x@example.com>\rRCPT TO:<evil@evil.test>", "reason": "bare CR in command line"}"#,
        ]
    );
}

/// The same junk in `MAIL FROM`, which no allowlist looked at when
/// `sender_allowlist` was empty.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_sender_that_is_not_one_address_is_refused() {
    let senders: [&[u8]; 6] = [
        b"MAIL FROM:<agent@example.com (x>\r\n",
        b"MAIL FROM:<agent@example.com>\rRCPT TO:<evil@evil.test>\r\n",
        b"MAIL FROM:<agent@example.com\r>\r\n",
        b"MAIL FROM:<agent@example.com> SIZE=1\0\r\n",
        b"MAIL FROM:<agent@example.com> <evil@evil.test>\r\n",
        b"MAIL FROM:<agent@\xff.example.com>\r\n",
    ];
    for sender in senders {
        let shown = String::from_utf8_lossy(sender).into_owned();
        let got = run_session(&scripted(
            "{}",
            &[
                b"EHLO cage.local\r\n",
                sender,
                b"RCPT TO:<friend@example.com>\r\n",
            ],
        ))
        .await;
        let replies = replies(&got);
        assert!(replies[1].starts_with('5'), "{shown:?}: {replies:?}");
        assert_eq!(replies[2], "503 MAIL FROM first\r\n", "{shown:?}");
        assert_eq!(upstream_commands(&got), NOTHING, "{shown:?}");
    }
}

/// The forms real clients send still work, and each reaches the upstream
/// as one canonical path.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn legitimate_address_forms_are_accepted() {
    let got = run_session(&scripted(
        r#"{"recipient_allowlist": {"addresses": ["\"odd name\"@other.test",
                                                  "list%partner.test@example.com"],
                                    "domains": ["Example.COM"]}}"#,
        &[
            b"EHLO cage.local\r\n",
            // The null sender is refused, as it was before.
            b"MAIL FROM:<>\r\n",
            b"mail from: <agent+tag@example.com> SIZE=100 SMTPUTF8\r\n",
            b"RCPT TO:<\"ops\"@example.com>\r\n",
            b"RCPT TO:<\"Odd Name\"@OTHER.test>\r\n",
            b"RCPT TO:<a+b@EXAMPLE.COM>\r\n",
            b"RCPT TO:bare@ops.example.com\r\n",
            b"RCPT TO:<jos\xc3\xa9@example.com>\r\n",
            // A routing character in the local part is covered by an
            // exact address, never by a domain.
            b"RCPT TO:<List%Partner.test@example.com>\r\n",
            b"RCPT TO:<\"evil@evil.test\"@example.com>\r\n",
            b"RCPT TO:<evil%evil.test@example.com>\r\n",
            b"RCPT TO:<evil.test!evil@ops.example.com>\r\n",
            // Decisions: no trailing dot, and an address literal is in no
            // domain.
            b"RCPT TO:<x@example.com.>\r\n",
            b"RCPT TO:<x@[192.0.2.1]>\r\n",
            b"RCPT TO:<x@badexample.com>\r\n",
            b"DATA\r\n",
            BODY,
        ],
    ))
    .await;
    assert_eq!(
        replies(&got)[1..],
        [
            "550 missing or malformed sender\r\n",
            "250 2.1.0 sender ok\r\n",
            "250 2.1.5 recipient ok\r\n",
            "250 2.1.5 recipient ok\r\n",
            "250 2.1.5 recipient ok\r\n",
            "250 2.1.5 recipient ok\r\n",
            "250 2.1.5 recipient ok\r\n",
            "250 2.1.5 recipient ok\r\n",
            "550 5.7.1 recipient \"evil@evil.test\"@example.com not permitted\r\n",
            "550 5.7.1 recipient evil%evil.test@example.com not permitted\r\n",
            "550 5.7.1 recipient evil.test!evil@ops.example.com not permitted\r\n",
            "501 5.1.3 malformed recipient address: domain ends with a dot\r\n",
            "550 5.7.1 recipient x@[192.0.2.1] not permitted\r\n",
            "550 5.7.1 recipient x@badexample.com not permitted\r\n",
            "354 end data with <CR><LF>.<CR><LF>\r\n",
            "250 2.0.0 ok (upstream 250 2.0.0 queued as ABC123)\r\n",
        ]
    );
    assert_eq!(
        upstream_envelope(&got),
        [
            "MAIL FROM:<agent+tag@example.com>\r\n",
            "RCPT TO:<ops@example.com>\r\n",
            "RCPT TO:<\"Odd Name\"@OTHER.test>\r\n",
            "RCPT TO:<a+b@EXAMPLE.COM>\r\n",
            "RCPT TO:<bare@ops.example.com>\r\n",
            "RCPT TO:<jos\u{e9}@example.com>\r\n",
            "RCPT TO:<List%Partner.test@example.com>\r\n",
        ]
    );
    let audit = json::to_string(got.get("audit").unwrap());
    assert_eq!(
        audit
            .matches("recipient local part has %, ! or @, which a domain entry does not cover")
            .count(),
        3,
        "{audit}"
    );
}

/// A misspelt allowlist key used to load as an empty allowlist, which
/// means "anyone". The loader refuses it, and anything else that is not
/// a list of addresses or domains.
#[test]
fn the_loader_refuses_an_allowlist_it_cannot_read() {
    let refused = |policy: &str| {
        SmtpConfig::parse(&entry(&json::parse(policy).unwrap(), 1)).expect_err("should refuse")
    };
    assert_eq!(
        refused(r#"{"recipient_allowlist": {"domain": ["example.com"]}}"#),
        "protocol_relays[test-smtp].policy.recipient_allowlist has an unknown key 'domain'. \
         Valid: addresses, domains"
    );
    assert!(
        refused(r#"{"recipient_allowlists": {"domains": ["example.com"]}}"#).starts_with(
            "protocol_relays[test-smtp].policy has an unknown key 'recipient_allowlists'. Valid: "
        )
    );
    assert_eq!(
        refused(r#"{"sender_allowlist": "agent@example.com"}"#),
        "protocol_relays[test-smtp].policy.sender_allowlist must be a list (got str)"
    );
    assert_eq!(
        refused(r#"{"recipient_allowlist": {"domains": ["*.example.com"]}}"#),
        "protocol_relays[test-smtp].policy.recipient_allowlist.domains: '*.example.com' is not \
         a domain like example.com, which also covers its subdomains (domain is not \
         dot-separated labels of letters, digits and hyphens)"
    );
    assert_eq!(
        refused(r#"{"recipient_allowlist": ["Ops <ops@example.com>"]}"#),
        "protocol_relays[test-smtp].policy.recipient_allowlist: 'Ops <ops@example.com>' is not \
         an address like user@example.com (local part has a character that needs a quoted \
         string, or a misplaced dot)"
    );

    let cfg = SmtpConfig::parse(&entry(
        &json::parse(
            r#"{"sender_allowlist": ["Agent@Example.com"],
                "recipient_allowlist": {"addresses": ["\"Ops\"@Example.com"],
                                        "domains": ["Example.COM"]}}"#,
        )
        .unwrap(),
        1,
    ))
    .unwrap();
    assert_eq!(cfg.sender_allowlist, ["agent@example.com"]);
    assert_eq!(cfg.recipient_addresses, ["ops@example.com"]);
    assert_eq!(cfg.recipient_domains, ["example.com"]);
    let shorthand = SmtpConfig::parse(&entry(
        &json::parse(r#"{"recipient_allowlist": ["Ops@Example.com"]}"#).unwrap(),
        1,
    ))
    .unwrap();
    assert_eq!(shorthand.recipient_addresses, ["ops@example.com"]);
    assert!(shorthand.recipient_domains.is_empty());
}

/// The mail's own `Content-Type` is the sender's claim: declaring the
/// message binary must not take its text out of the secrets scan.
#[test]
fn a_binary_content_type_does_not_hide_a_secret_in_a_mail() {
    use crate::inspect::secrets::{RelaySecrets, SecretsInspector};

    let secrets = RelaySecrets::new(Arc::new(
        SecretsInspector::from_config(&Value::Null).unwrap(),
    ));
    // Assembled here so the source carries no credential-shaped literal.
    let key = format!("AKIA{}", "Q".repeat(16));
    for content_type in [
        "application/octet-stream",
        "image/png; name=x.png",
        "text/plain",
    ] {
        let mail = format!(
            "From: a@example.com\r\nSubject: hi\r\nContent-Type: {content_type}\r\n\r\nkey {key}\r\n"
        );
        let ctx = message_context(mail.as_bytes(), "smtp.example.com");
        let verdict = secrets
            .inspect_request(&ctx)
            .unwrap_or_else(|| panic!("{content_type}: not detected"));
        assert_eq!(verdict.action, Action::Block, "{content_type}");
        assert_eq!(verdict.reason, "secret detected: aws_access_key");
    }
    let clean = b"Content-Type: application/octet-stream\r\n\r\n\x00\x01\xff\xfe binary\r\n";
    assert!(
        secrets
            .inspect_request(&message_context(clean, "smtp.example.com"))
            .is_none()
    );
}
