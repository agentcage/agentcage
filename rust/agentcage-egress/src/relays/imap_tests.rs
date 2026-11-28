//! The IMAP relay against `tests/fixtures/egress/imap.json`, recorded from an
//! earlier release's relay, plus the behaviour added since (long lines
//! refused with `BAD`, sessions told goodbye on stop) and the upstream TLS
//! cases.
//!
//! `AGENTCAGE_BLESS=1 cargo test -p agentcage-egress imap_corpus`
//! rewrites the corpus with what this relay does.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::io::AsyncWriteExt;
use tokio::net::{TcpListener, TcpStream};

use super::*;
use crate::audit::MemorySink;
use crate::json::{self, Json};
use crate::relays::testkit::{
    arr, bless, blessing, boolean, dec, enc, enc_out, int, load, merged, text, without_ts, yaml,
};

const CORPUS: &str = "imap.json";
const USER: &str = "real-user@example.com";
const PASS: &str = "real-app-password";

fn entry(policy: &Json, port: u16) -> Value {
    let base = json::parse(&format!(
        r#"{{"name": "test-imap", "type": "imap", "listen": "127.0.0.1:0",
            "upstream": {{"host": "127.0.0.1", "port": {port}, "tls": false}},
            "auth": {{"type": "imap-login", "user_source": "env:TEST_IMAP_USER",
                      "password_source": "env:TEST_IMAP_PASS"}},
            "policy": {{"readonly": false, "folder_allowlist": [], "conn_rate_limit": "30/min"}}}}"#
    ))
    .unwrap();
    let pol = merged(base.get("policy").unwrap().clone(), policy);
    let mut e = base;
    e.set("policy", pol);
    yaml(&e)
}

fn relay(policy: &Json, port: u16, log_allowed: bool) -> (ImapRelay, Arc<MemorySink>) {
    let sink = Arc::new(MemorySink::default());
    let cfg = ImapConfig::parse(&entry(policy, port)).unwrap();
    let settings = RelaySettings {
        log_allowed,
        ..RelaySettings::default()
    };
    let relay = ImapRelay::with_credentials(cfg, USER.into(), PASS.into(), sink.clone(), &settings)
        .unwrap();
    (relay, sink)
}

fn audit_json(sink: &MemorySink) -> Json {
    Json::Array(sink.entries().iter().map(without_ts).collect())
}

fn obj_mut<'a>(case: &'a mut Json, key: &str) -> &'a mut Json {
    match case {
        Json::Object(pairs) => &mut pairs.iter_mut().find(|(k, _)| k == key).unwrap().1,
        _ => panic!(),
    }
}

/// Compare `got` with the case's `key`, or record it when blessing.
fn check(case: &mut Json, key: &str, got: Json, failures: &mut Vec<String>) {
    let want = case.get(key).cloned().unwrap_or(Json::Null);
    if got != want {
        if blessing() {
            *obj_mut(case, key) = got;
        } else {
            failures.push(format!(
                "{}\n  want {}\n  got  {}",
                json::to_string(case.get("name").or(case.get("line")).unwrap_or(&Json::Null)),
                json::to_string(&want),
                json::to_string(&got)
            ));
        }
    }
}

fn finish(name: &str, corpus: &Json, failures: &[String], blessed: bool) {
    if blessed && blessing() {
        bless(name, corpus);
        return;
    }
    assert!(
        failures.is_empty(),
        "{} mismatches:\n{}",
        failures.len(),
        failures.join("\n")
    );
}

fn section<'a>(corpus: &'a mut Json, key: &str) -> &'a mut Vec<Json> {
    match obj_mut(corpus, key) {
        Json::Array(items) => items,
        _ => panic!(),
    }
}

#[test]
fn imap_corpus_literals_and_mutf7() {
    let mut corpus = load(CORPUS);
    let mut failures = Vec::new();
    for case in section(&mut corpus, "literals") {
        let line = dec(case.get("line").unwrap());
        let got = match client_literal(&line) {
            Err(MalformedLiteral) => Json::string("malformed"),
            Ok(None) => Json::Null,
            Ok(Some(l)) => json::object([
                ("size", Json::Int(i64::try_from(l.size).unwrap())),
                ("sync", Json::Bool(l.sync)),
                ("start", Json::Int(i64::try_from(l.start).unwrap())),
            ]),
        };
        check(case, "literal", got, &mut failures);
    }
    for case in section(&mut corpus, "mutf7") {
        let got = mutf7_decode(text(case.get("name").unwrap())).map_or(Json::Null, Json::Str);
        check(case, "decoded", got, &mut failures);
    }
    finish(CORPUS, &corpus, &failures, true);
}

#[test]
fn imap_corpus_policy() {
    let mut corpus = load(CORPUS);
    let mut failures = Vec::new();
    for case in section(&mut corpus, "policy") {
        let (relay, sink) = relay(
            case.get("policy").unwrap(),
            1,
            boolean(case.get("log_allowed")),
        );
        let line = dec(case.get("line").unwrap());
        let mailbox = match case.get("mailbox") {
            Some(Json::Null) | None => None,
            Some(m) => Some(dec(m)),
        };
        let decision =
            relay.policy_check(&line, mailbox.as_deref(), boolean(case.get("utf8_names")));
        let got = decision.map_or(Json::Null, |d| {
            json::object([
                ("tag", enc(&d.tag)),
                ("reason", Json::Str(d.reason)),
                ("status", Json::string(d.status)),
            ])
        });
        let mut label = case.clone();
        label.set("name", enc(&line));
        check(case, "decision", got, &mut failures);
        check(case, "audit", audit_json(&sink), &mut failures);
    }
    finish(CORPUS, &corpus, &failures, true);
}

fn filter_for(case: &Json) -> ResponseFilter {
    let mode = text(case.get("mode").unwrap()).to_owned();
    let lists = boolean(case.get("folder_lists"));
    let limit = usize::try_from(int(case.get("held_limit").unwrap())).unwrap();
    ResponseFilter::new(
        Box::new(move |t: &str| capability_hidden(t, &mode, lists)),
        None,
        limit,
    )
}

fn run_filter(case: &Json) -> (Vec<Json>, Json) {
    let mut f = filter_for(case);
    let mut outs = Vec::new();
    for op in arr(case.get("ops").unwrap()) {
        let op = arr(op);
        let out = match text(&op[0]) {
            "feed" => match f.feed(&dec(&op[1])) {
                Ok(out) => out,
                Err(Unfilterable(e)) => return (outs, Json::Str(e)),
            },
            "insert" => f.insert(&dec(&op[1])),
            _ => f.finish(),
        };
        outs.push(enc_out(&out));
    }
    (outs, Json::Null)
}

#[test]
fn imap_corpus_filter() {
    let mut corpus = load(CORPUS);
    let mut failures = Vec::new();
    for case in section(&mut corpus, "filter") {
        let (outs, error) = run_filter(case);
        check(case, "outputs", Json::Array(outs), &mut failures);
        check(case, "error", error, &mut failures);
        if boolean(case.get("exhaustive")) {
            // One stream, fed whole: every chunking must give the same.
            let stream = dec(&arr(&arr(case.get("ops").unwrap())[0])[1]);
            let mut f = filter_for(case);
            let whole = [f.feed(&stream).unwrap(), f.finish()].concat();
            for cut in 1..stream.len() {
                let mut f = filter_for(case);
                let got = [
                    f.feed(&stream[..cut]).unwrap(),
                    f.feed(&stream[cut..]).unwrap(),
                    f.finish(),
                ]
                .concat();
                assert_eq!(got, whole, "cut {cut}");
            }
            let mut f = filter_for(case);
            let mut got: Vec<u8> = stream.iter().flat_map(|b| f.feed(&[*b]).unwrap()).collect();
            got.extend(f.finish());
            assert_eq!(got, whole, "byte at a time");
        }
    }
    finish(CORPUS, &corpus, &failures, true);
}

#[test]
fn a_wrong_filter_expectation_fails() {
    let corpus = load(CORPUS);
    let case = &arr(corpus.get("filter").unwrap())[0];
    let (outs, _) = run_filter(case);
    let mut wrong = outs.clone();
    wrong[0] = Json::string("x");
    assert_ne!(Json::Array(outs), Json::Array(wrong));
}

// ── Sessions ────────────────────────────────────────────

#[derive(Debug, Default)]
struct Recorder {
    commands: Vec<Vec<u8>>,
    raw: Vec<u8>,
}

type Up = Reader<tokio::net::tcp::OwnedReadHalf>;

async fn line(r: &mut Up) -> Vec<u8> {
    match r.read_line(usize::MAX / 2).await.unwrap() {
        Line::Data(l) => l,
        Line::TooLong { .. } => unreachable!(),
    }
}

/// The literal a mock-upstream command line ends with: `(size, sync)`.
fn upstream_literal(l: &[u8]) -> Option<(usize, bool)> {
    let body = l.strip_suffix(b"}\r\n")?;
    let open = body.iter().rposition(|&b| b == b'{')?;
    let inner = &body[open + 1..];
    let (digits, sync) = inner
        .strip_suffix(b"+")
        .map_or((inner, true), |d| (d, false));
    if digits.is_empty() || !digits.iter().all(u8::is_ascii_digit) {
        return None;
    }
    Some((std::str::from_utf8(digits).ok()?.parse().ok()?, sync))
}

/// The mock upstream of `tests/test_protocol_relays.py`, one connection.
#[allow(clippy::too_many_lines)]
async fn serve_upstream(stream: TcpStream, up: Json, rec: Arc<Mutex<Recorder>>) {
    let (read, mut w) = stream.into_split();
    let mut r = Reader::new(read);
    if boolean(up.get("silent")) {
        while !r.read_some(4096).await.unwrap_or_default().is_empty() {}
        return;
    }
    let greeting = up.get("greeting").map_or(
        b"* OK [CAPABILITY IMAP4rev1] fake upstream ready\r\n".to_vec(),
        dec,
    );
    let _ = w.write_all(&greeting).await;
    let l = line(&mut r).await;
    if l.is_empty() {
        return;
    }
    rec.lock().unwrap().commands.push(l.clone());
    let parts: Vec<&[u8]> = l.splitn(3, |&b| b == b' ').collect();
    if parts.len() < 3 {
        let _ = w
            .write_all(&[parts[0], b" BAD malformed login\r\n"].concat())
            .await;
        return;
    }
    let tag = parts[0].to_vec();
    let rest = trim_crlf_end(parts[2]);
    let sp: Vec<&[u8]> = rest.splitn(2, |&b| b == b' ').collect();
    let strip = |s: &[u8]| -> Vec<u8> {
        let s = s.strip_prefix(b"\"").unwrap_or(s);
        s.strip_suffix(b"\"").unwrap_or(s).to_vec()
    };
    let user = strip(sp[0]);
    let pwd = sp.get(1).map_or_default(|p| strip(p));
    if boolean(up.get("fail_login")) || user != USER.as_bytes() || pwd != PASS.as_bytes() {
        let reply = if boolean(up.get("echo_login")) {
            [
                &tag[..],
                b" NO [AUTHENTICATIONFAILED] rejected: ",
                trim_crlf_end(&l),
                b"\r\n",
            ]
            .concat()
        } else {
            [&tag[..], b" NO bad credentials\r\n"].concat()
        };
        let _ = w.write_all(&reply).await;
        return;
    }
    let ok = up
        .get("login_ok")
        .map_or(b"<TAG> OK LOGIN completed\r\n".to_vec(), dec);
    let _ = w.write_all(&replace_tag(&ok, &tag)).await;
    let literals = boolean(up.get("literals"));
    // A slow server: this long before every reply to the cage's commands.
    let delay = Duration::from_millis(
        up.get("reply_delay_ms")
            .map_or(0, |ms| u64::try_from(int(ms)).unwrap()),
    );
    let refuse: Vec<Vec<u8>> = up
        .get("refuse_literal")
        .map_or_default(|v| arr(v).iter().map(|s| text(s).as_bytes().to_vec()).collect());
    loop {
        let mut refused = false;
        let mut cmd = Vec::new();
        if literals {
            loop {
                let l = line(&mut r).await;
                rec.lock().unwrap().raw.extend_from_slice(&l);
                cmd.extend_from_slice(&l);
                let Some((size, sync)) = (!l.is_empty()).then(|| upstream_literal(&l)).flatten()
                else {
                    break;
                };
                if sync {
                    let name = split_ws(&cmd, Some(2))[1].to_ascii_uppercase();
                    if refuse.contains(&name) {
                        let t = split_ws(&cmd, Some(1))[0].to_vec();
                        let _ = w
                            .write_all(&[&t[..], b" NO [TRYCREATE] no such mailbox\r\n"].concat())
                            .await;
                        refused = true;
                        break;
                    }
                    tokio::time::sleep(delay).await;
                    let _ = w.write_all(b"+ go ahead\r\n").await;
                }
                let Ok(Some(payload)) = r.read_exact(size).await else {
                    return;
                };
                rec.lock().unwrap().raw.extend_from_slice(&payload);
                cmd.extend_from_slice(&payload);
            }
        } else {
            cmd = line(&mut r).await;
        }
        if cmd.is_empty() {
            return;
        }
        rec.lock().unwrap().commands.push(cmd.clone());
        if refused {
            continue;
        }
        tokio::time::sleep(delay).await;
        let parts: Vec<&[u8]> = cmd.splitn(3, |&b| b == b' ').collect();
        let tag = trim_crlf_end(parts[0]).to_vec();
        let name = parts
            .get(1)
            .map_or_default(|c| trim_crlf_end(c).to_ascii_uppercase());
        if name.is_empty() {
            // As a real server answers a line that is only a tag.
            let _ = w
                .write_all(&[&tag[..], b" BAD missing command\r\n"].concat())
                .await;
            continue;
        }
        if literals && name == b"IDLE" {
            let _ = w.write_all(b"+ idling\r\n").await;
            let done = line(&mut r).await;
            rec.lock().unwrap().raw.extend_from_slice(&done);
            let reply = if trim_crlf_end(&done).eq_ignore_ascii_case(b"DONE") {
                [&tag[..], b" OK IDLE terminated\r\n"].concat()
            } else {
                [&tag[..], b" BAD expected DONE\r\n"].concat()
            };
            let _ = w.write_all(&reply).await;
            continue;
        }
        if name == b"LOGOUT" {
            let _ = w
                .write_all(&[b"* BYE\r\n", &tag[..], b" OK LOGOUT completed\r\n"].concat())
                .await;
            return;
        }
        if let Some(chunks) = up
            .get("scripted")
            .and_then(|s| s.get(&String::from_utf8_lossy(&name)))
        {
            for chunk in arr(chunks) {
                let _ = w.write_all(&replace_tag(&dec(chunk), &tag)).await;
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
            continue;
        }
        let _ = w
            .write_all(&[&tag[..], b" OK ", &name[..], b" completed\r\n"].concat())
            .await;
    }
}

fn replace_tag(data: &[u8], tag: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut i = 0;
    while i < data.len() {
        if data[i..].starts_with(b"<TAG>") {
            out.extend_from_slice(tag);
            i += 5;
        } else {
            out.push(data[i]);
            i += 1;
        }
    }
    out
}

struct Client {
    reader: Reader<tokio::net::tcp::OwnedReadHalf>,
    writer: tokio::net::tcp::OwnedWriteHalf,
}

#[derive(Debug)]
struct Eof(Vec<Vec<u8>>);

impl Client {
    async fn line(&mut self) -> Vec<u8> {
        match tokio::time::timeout(
            Duration::from_secs(5),
            self.reader.read_line(usize::MAX / 2),
        )
        .await
        {
            Ok(Ok(Line::Data(l))) => l,
            _ => Vec::new(),
        }
    }

    /// A compliant client: sends a command, reads to its tagged reply.
    async fn command(&mut self, pieces: &[Vec<u8>]) -> Result<Vec<Vec<u8>>, Eof> {
        let tag = split_ws(&pieces[0], Some(1))[0].to_vec();
        let mut tagged = tag.clone();
        tagged.push(b' ');
        let mut got = Vec::new();
        let mut i = 0;
        while i < pieces.len() {
            let _ = self.writer.write_all(&pieces[i]).await;
            if i + 1 == pieces.len() {
                break;
            }
            if !trim_crlf_end(&pieces[i]).ends_with(b"+}") {
                loop {
                    let l = self.line().await;
                    if l.is_empty() {
                        return Err(Eof(got));
                    }
                    got.push(l.clone());
                    if l.starts_with(b"+") {
                        break;
                    }
                    if l.starts_with(&tagged) {
                        return Ok(got);
                    }
                }
            }
            let _ = self.writer.write_all(&pieces[i + 1]).await;
            i += 2;
        }
        loop {
            let l = self.line().await;
            if l.is_empty() {
                return Err(Eof(got));
            }
            got.push(l.clone());
            if l.starts_with(&tagged) {
                return Ok(got);
            }
        }
    }
}

fn lines_json(lines: &[Vec<u8>]) -> Json {
    Json::Array(lines.iter().map(|l| enc(l)).collect())
}

async fn run_step(step: &Json, c: &mut Client, port: u16) -> Json {
    let pieces = || -> Vec<Vec<u8>> { arr(step.get("pieces").unwrap()).iter().map(dec).collect() };
    match text(step.get("op").unwrap()) {
        "command" => lines_json(
            &c.command(&pieces())
                .await
                .expect("EOF before the tagged reply"),
        ),
        "until_closed" => lines_json(&match c.command(&pieces()).await {
            Ok(got) | Err(Eof(got)) => got,
        }),
        "line" => {
            let _ = c.writer.write_all(&dec(step.get("send").unwrap())).await;
            Json::Array(vec![enc(&c.line().await)])
        }
        "send" => {
            let _ = c.writer.write_all(&dec(step.get("send").unwrap())).await;
            Json::Null
        }
        "until_tag" => {
            let tag = format!("{} ", text(step.get("tag").unwrap()));
            let mut got = Vec::new();
            loop {
                let l = c.line().await;
                assert!(!l.is_empty(), "EOF before {tag}");
                got.push(l.clone());
                if l.starts_with(tag.as_bytes()) {
                    return lines_json(&got);
                }
            }
        }
        "read_all" => {
            let mut all = Vec::new();
            loop {
                let chunk = tokio::time::timeout(Duration::from_secs(5), c.reader.read_some(65536))
                    .await
                    .unwrap()
                    .unwrap_or_default();
                if chunk.is_empty() {
                    return enc(&all);
                }
                all.extend(chunk);
            }
        }
        "read_exact" => {
            let n = usize::try_from(int(step.get("n").unwrap())).unwrap();
            let data = tokio::time::timeout(Duration::from_secs(10), c.reader.read_exact(n))
                .await
                .unwrap()
                .unwrap()
                .unwrap();
            enc_out(&data)
        }
        "sleep" => {
            tokio::time::sleep(Duration::from_secs_f64(match step.get("seconds") {
                Some(Json::Float(f)) => *f,
                Some(Json::Int(n)) => f64::from(i32::try_from(*n).unwrap()),
                _ => 0.0,
            }))
            .await;
            Json::Null
        }
        "new_client" => {
            let s = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
            let (r, w) = s.into_split();
            let mut c2 = Client {
                reader: Reader::new(r),
                writer: w,
            };
            Json::Array(vec![enc(&c2.line().await)])
        }
        other => panic!("unknown step {other}"),
    }
}

async fn run_session(case: &Json) -> Json {
    let up = case
        .get("upstream")
        .cloned()
        .unwrap_or(Json::Object(Vec::new()));
    let rec = Arc::new(Mutex::new(Recorder::default()));
    let (up_port, server) = if boolean(up.get("unreachable")) {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        (l.local_addr().unwrap().port(), None)
    } else {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let (up, rec) = (up.clone(), rec.clone());
        let task = tokio::spawn(async move {
            loop {
                let (s, _) = listener.accept().await.unwrap();
                tokio::spawn(serve_upstream(s, up.clone(), rec.clone()));
            }
        });
        (port, Some(task))
    };
    let (relay, sink) = relay(
        case.get("policy").unwrap(),
        up_port,
        boolean(case.get("log_allowed")),
    );
    relay.start().await.unwrap();
    let port = relay.local_addr().await.unwrap().port();
    let s = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    let (r, w) = s.into_split();
    let mut c = Client {
        reader: Reader::new(r),
        writer: w,
    };
    let greeting = enc(&c.line().await);
    let mut steps = Vec::new();
    for step in arr(case.get("steps").unwrap()) {
        steps.push(run_step(step, &mut c, port).await);
    }
    drop(c);
    tokio::time::sleep(Duration::from_millis(100)).await;
    relay.stop().await;
    if let Some(task) = server {
        task.abort();
    }
    let mut audit = audit_json(&sink);
    if boolean(case.get("mask_error"))
        && let Json::Array(items) = &mut audit
    {
        for e in items {
            for key in ["error", "upstream"] {
                if e.get(key).is_some() {
                    e.set(key, Json::string("<masked>"));
                }
            }
        }
    }
    let rec = rec.lock().unwrap();
    json::object([
        ("greeting", greeting),
        ("steps", Json::Array(steps)),
        ("upstream", lines_json(&rec.commands)),
        ("upstream_raw", enc(&rec.raw)),
        ("audit", audit),
    ])
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn imap_corpus_sessions() {
    let mut corpus = load(CORPUS);
    let mut failures = Vec::new();
    for case in section(&mut corpus, "sessions") {
        let got = run_session(case).await;
        check(case, "expect", got, &mut failures);
    }
    finish(CORPUS, &corpus, &failures, true);
}

// ── Beyond the corpus ───────────────────────────────────

async fn plain_session(
    policy: &str,
) -> (
    ImapRelay,
    Arc<MemorySink>,
    Client,
    tokio::task::JoinHandle<()>,
    Arc<Mutex<Recorder>>,
) {
    session(policy, r#"{"literals": true}"#).await
}

/// A session through a relay with `policy`, to a mock upstream set up by
/// the JSON in `upstream`.
async fn session(
    policy: &str,
    upstream: &str,
) -> (
    ImapRelay,
    Arc<MemorySink>,
    Client,
    tokio::task::JoinHandle<()>,
    Arc<Mutex<Recorder>>,
) {
    let up = json::parse(upstream).unwrap();
    let rec = Arc::new(Mutex::new(Recorder::default()));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let up_port = listener.local_addr().unwrap().port();
    let r2 = rec.clone();
    let task = tokio::spawn(async move {
        loop {
            let (s, _) = listener.accept().await.unwrap();
            tokio::spawn(serve_upstream(s, up.clone(), r2.clone()));
        }
    });
    let (relay, sink) = relay(&json::parse(policy).unwrap(), up_port, false);
    relay.start().await.unwrap();
    let port = relay.local_addr().await.unwrap().port();
    let (r, w) = TcpStream::connect(("127.0.0.1", port))
        .await
        .unwrap()
        .into_split();
    let mut c = Client {
        reader: Reader::new(r),
        writer: w,
    };
    assert!(c.line().await.starts_with(b"* PREAUTH"));
    (relay, sink, c, task, rec)
}

/// A command line over 1 MiB is answered `BAD` and dropped, and the
/// session goes on (earlier releases ended the session at 64 KiB).
#[tokio::test]
async fn an_overlong_command_line_is_refused_not_fatal() {
    let (relay, sink, mut c, task, rec) = plain_session(r#"{"write_mode": "full"}"#).await;
    let mut long = b"a1 SEARCH TEXT ".to_vec();
    long.resize(CLIENT_LINE_LIMIT + 10, b'x');
    long.extend_from_slice(b" {5+}\r\n");
    long.extend_from_slice(b"b EXPUNGE\r\n");
    let _ = c.writer.write_all(&long).await;
    assert_eq!(c.line().await, b"a1 BAD line too long\r\n");
    let got = c.command(&[b"a2 NOOP\r\n".to_vec()]).await.unwrap();
    assert_eq!(got, [b"a2 OK NOOP completed\r\n".to_vec()]);
    // Neither the long line nor the payload it announced reached upstream.
    assert_eq!(rec.lock().unwrap().commands[1..], [b"a2 NOOP\r\n".to_vec()]);
    let blocked = audit_json(&sink);
    assert_eq!(
        json::to_string(&blocked),
        r#"[{"kind": "imap_command", "relay": "test-imap", "command": "", "decision": "blocked", "reason": "line too long"}]"#
    );
    relay.stop().await;
    task.abort();
}

/// A line refused for its length names no command: its second word can be
/// a kibibyte of the cage's text, and the record cannot repeat it.
#[tokio::test]
async fn an_overlong_line_does_not_name_its_payload_as_a_command() {
    const LEAK: &str = "AKIAIOSFODNN7EXAMPLE";
    let (relay, sink, mut c, task, rec) = plain_session(r#"{"write_mode": "full"}"#).await;
    let mut long = format!("a1 {LEAK}").into_bytes();
    long.resize(CLIENT_LINE_LIMIT + 10, b'x');
    long.extend_from_slice(b"\r\n");
    let _ = c.writer.write_all(&long).await;
    assert_eq!(c.line().await, b"a1 BAD line too long\r\n");
    let got = c.command(&[b"a2 NOOP\r\n".to_vec()]).await.unwrap();
    assert_eq!(got, [b"a2 OK NOOP completed\r\n".to_vec()]);
    assert_eq!(rec.lock().unwrap().commands[1..], [b"a2 NOOP\r\n".to_vec()]);
    let records = json::to_string(&audit_json(&sink));
    assert!(!records.contains(LEAK), "{records}");
    assert_eq!(
        records,
        r#"[{"kind": "imap_command", "relay": "test-imap", "command": "", "decision": "blocked", "reason": "line too long"}]"#
    );
    relay.stop().await;
    task.abort();
}

/// A line whose tag is invalid is refused untagged, and the audit record
/// carries no command: its second word is the cage's text, and a bare
/// base64 SASL line reads this way, so it may be a credential.
#[tokio::test]
async fn an_invalid_tag_keeps_the_cages_text_out_of_the_audit() {
    const SECOND_WORD: &str = "U0VDUkVULVBBWUxPQUQ";
    let (relay, sink, mut c, task, rec) = plain_session("{}").await;
    let _ = c
        .writer
        .write_all(format!("* {SECOND_WORD}\r\n").as_bytes())
        .await;
    // Refused all the same: the request never reaches the upstream.
    assert_eq!(c.line().await, b"* BAD invalid command tag\r\n");
    let got = c.command(&[b"a2 NOOP\r\n".to_vec()]).await.unwrap();
    assert_eq!(got, [b"a2 OK NOOP completed\r\n".to_vec()]);
    assert_eq!(rec.lock().unwrap().commands[1..], [b"a2 NOOP\r\n".to_vec()]);
    let records = json::to_string(&audit_json(&sink));
    assert!(!records.contains(SECOND_WORD), "{records}");
    assert!(
        !records.to_lowercase().contains(&SECOND_WORD.to_lowercase()),
        "{records}"
    );
    assert!(records.contains(r#""reason": "invalid tag""#), "{records}");
    assert!(records.contains(r#""command": """#), "{records}");
    relay.stop().await;
    task.abort();
}

/// A faulted line names no command either: its second word can be payload,
/// whether the tag parses (the NUL input) or not (the bare base64 input).
#[tokio::test]
async fn a_faulted_line_keeps_the_cages_text_out_of_the_audit() {
    const SASL: &str = "U0VDUKVULVBBWUxPQUQ";
    const AWS: &str = "AKIAIOSFODNN7EXAMPLE";
    let (relay, sink, mut c, task, rec) = plain_session("{}").await;
    let _ = c
        .writer
        .write_all(format!("* {SASL}\r\r\n").as_bytes())
        .await;
    assert_eq!(c.line().await, b"* BAD bare CR in command line\r\n");
    let _ = c
        .writer
        .write_all(format!("a1 {AWS}\x00\r\n").as_bytes())
        .await;
    assert_eq!(c.line().await, b"a1 BAD NUL in command line\r\n");
    // Refused all the same: neither line reaches the upstream, and the
    // session goes on.
    let got = c.command(&[b"a2 NOOP\r\n".to_vec()]).await.unwrap();
    assert_eq!(got, [b"a2 OK NOOP completed\r\n".to_vec()]);
    assert_eq!(rec.lock().unwrap().commands[1..], [b"a2 NOOP\r\n".to_vec()]);
    let records = json::to_string(&audit_json(&sink));
    assert!(!records.contains(SASL), "{records}");
    assert!(!records.contains(AWS), "{records}");
    assert_eq!(
        records,
        r#"[{"kind": "imap_command", "relay": "test-imap", "command": "", "decision": "blocked", "reason": "bare CR in command line"}, {"kind": "imap_command", "relay": "test-imap", "command": "", "decision": "blocked", "reason": "NUL in command line"}]"#
    );
    relay.stop().await;
    task.abort();
}

// ── Keeping the literal tracker in step ─────────────────

/// A mock upstream slow enough that the cage's next lines arrive before
/// its replies do.
const SLOW_UPSTREAM: &str = r#"{"literals": true, "reply_delay_ms": 150}"#;
const LOCKED_DOWN: &str = r#"{"write_mode": "none", "folder_denylist": ["Secret"]}"#;
const SMUGGLED: &[u8] = b"x1 SELECT Secret\r\nx2 STORE 1:* +FLAGS (\\Deleted)\r\nx3 EXPUNGE\r\n";

/// What the mock upstream read in command position, the login aside.
fn upstream_commands(rec: &Mutex<Recorder>) -> Vec<String> {
    rec.lock().unwrap().commands[1..]
        .iter()
        .map(|c| String::from_utf8_lossy(c).into_owned())
        .collect()
}

fn assert_nothing_smuggled(rec: &Mutex<Recorder>) {
    for command in upstream_commands(rec) {
        for word in ["x1 ", "Secret", "Deleted", "EXPUNGE"] {
            assert!(!command.contains(word), "the upstream ran {command:?}");
        }
    }
}

/// A one-word line used to be forwarded but not counted, so the upstream's
/// `a BAD` for it was credited to the `a IDLE` sent right after. With the
/// count at zero the relay forwarded a `{n+}` command, took the IDLE's
/// `+ idling` for that literal's go-ahead and streamed the payload
/// unchecked; the upstream, in IDLE, read it as commands.
#[tokio::test]
async fn an_idle_continuation_is_never_a_literal_go_ahead() {
    let (relay, sink, mut c, task, rec) = session(LOCKED_DOWN, SLOW_UPSTREAM).await;
    let _ = c.writer.write_all(b"a\r\n").await;
    tokio::time::sleep(Duration::from_millis(20)).await;
    let _ = c.writer.write_all(b"a IDLE\r\n").await;
    tokio::time::sleep(Duration::from_millis(20)).await;
    let payload = [b"b NOOP\r\n", SMUGGLED].concat();
    let search = format!("b SEARCH SUBJECT {{{}+}}\r\n", payload.len());
    let _ = c
        .writer
        .write_all(&[search.as_bytes(), &payload[..], b"\r\n"].concat())
        .await;
    // Past the upstream's delayed `+ idling`.
    tokio::time::sleep(Duration::from_millis(400)).await;
    let _ = c.writer.write_all(b"DONE\r\n").await;
    let got = c.command(&[b"c NOOP\r\n".to_vec()]).await.unwrap();
    let mut got: Vec<String> = got
        .iter()
        .map(|l| String::from_utf8_lossy(l).into_owned())
        .collect();
    got.sort();
    assert_eq!(
        got,
        [
            "+ idling\r\n",
            "a BAD missing command\r\n",
            "a OK IDLE terminated\r\n",
            "b BAD IDLE in progress, expected DONE\r\n",
            "c OK NOOP completed\r\n",
        ]
    );
    assert_eq!(upstream_commands(&rec), ["a IDLE\r\n", "c NOOP\r\n"]);
    assert_nothing_smuggled(&rec);
    assert_eq!(rec.lock().unwrap().raw, b"a IDLE\r\nDONE\r\nc NOOP\r\n");
    assert_eq!(
        json::to_string(&audit_json(&sink)),
        r#"[{"kind": "imap_command", "relay": "test-imap", "command": "", "decision": "blocked", "reason": "missing command"}, {"kind": "imap_command", "relay": "test-imap", "command": "SEARCH", "decision": "blocked", "reason": "IDLE in progress, expected DONE"}]"#
    );
    relay.stop().await;
    task.abort();
}

/// The same without IDLE: the upstream's `a BAD` for the one-word line
/// used to end the relay's wait on `a SEARCH … {k}`, so the `+` the
/// upstream then sent for that literal was taken for the next command's.
/// The upstream read that command's line as the k bytes, and its payload
/// as commands.
#[tokio::test]
async fn a_literal_go_ahead_is_never_credited_to_a_later_command() {
    let (relay, sink, mut c, task, rec) = session(LOCKED_DOWN, SLOW_UPSTREAM).await;
    let payload = [b"\r\n", SMUGGLED].concat();
    let second = format!("b SEARCH SUBJECT {{{}+}}\r\n", payload.len());
    // As the relay announces it upstream: `{n}`, one byte shorter.
    let first = format!("a SEARCH SUBJECT {{{}}}\r\n", second.len() - 1);
    let _ = c.writer.write_all(b"a\r\n").await;
    tokio::time::sleep(Duration::from_millis(20)).await;
    let _ = c.writer.write_all(first.as_bytes()).await;
    tokio::time::sleep(Duration::from_millis(20)).await;
    let _ = c
        .writer
        .write_all(&[second.as_bytes(), &payload[..]].concat())
        .await;
    let got = c.command(&[b"c NOOP\r\n".to_vec()]).await.unwrap();
    assert_eq!(got.last().unwrap(), b"c OK NOOP completed\r\n");
    assert!(
        got.contains(&b"a BAD missing command\r\n".to_vec()),
        "{got:?}"
    );

    // The upstream was owed a literal and got one; what the cage sent
    // after it was checked as commands, and refused.
    let commands = upstream_commands(&rec);
    assert_eq!(commands.len(), 2, "{commands:?}");
    assert!(commands[0].starts_with(&first), "{commands:?}");
    assert_eq!(commands[1], "c NOOP\r\n");
    assert_nothing_smuggled(&rec);
    assert_eq!(
        json::to_string(&audit_json(&sink)),
        r#"[{"kind": "imap_command", "relay": "test-imap", "command": "", "decision": "blocked", "reason": "missing command"}, {"kind": "imap_command", "relay": "test-imap", "command": "", "decision": "blocked", "reason": "empty line"}, {"kind": "imap_command", "relay": "test-imap", "command": "SELECT", "mailbox": "Secret", "decision": "blocked", "reason": "denied by folder_denylist"}, {"kind": "imap_command", "relay": "test-imap", "command": "STORE", "decision": "blocked", "reason": "readonly policy"}, {"kind": "imap_command", "relay": "test-imap", "command": "EXPUNGE", "decision": "blocked", "reason": "readonly policy"}]"#
    );
    relay.stop().await;
    task.abort();
}

/// Two unanswered commands may not share a tag: the tagged response is
/// all the relay has to tell which of them is over.
#[tokio::test]
async fn a_tag_still_in_use_is_refused() {
    let (relay, sink, mut c, task, rec) = session("{}", SLOW_UPSTREAM).await;
    let _ = c.writer.write_all(b"a NOOP\r\na EXPUNGE\r\n").await;
    assert_eq!(c.line().await, b"a BAD tag already in use\r\n");
    assert_eq!(c.line().await, b"a OK NOOP completed\r\n");
    // Free again once answered.
    let got = c.command(&[b"a CHECK\r\n".to_vec()]).await.unwrap();
    assert_eq!(got, [b"a OK CHECK completed\r\n".to_vec()]);
    assert_eq!(upstream_commands(&rec), ["a NOOP\r\n", "a CHECK\r\n"]);
    assert_eq!(
        json::to_string(&audit_json(&sink)),
        r#"[{"kind": "imap_command", "relay": "test-imap", "command": "EXPUNGE", "decision": "blocked", "reason": "tag already in use"}]"#
    );
    relay.stop().await;
    task.abort();
}

/// Lines the upstream would answer without the relay having a command to
/// count are refused, not forwarded; `DONE` goes through only to end an
/// IDLE.
#[tokio::test]
async fn lines_that_are_not_commands_are_not_forwarded() {
    let (relay, sink, mut c, task, rec) = plain_session("{}").await;
    for (send, reply) in [
        (&b"a\r\n"[..], &b"a BAD missing command\r\n"[..]),
        (b"\r\n", b"* BAD empty line\r\n"),
        (b"DONE\r\n", b"DONE BAD missing command\r\n"),
        (b"done NOOP\r\n", b"done BAD tag DONE not permitted\r\n"),
        // A lenient upstream would answer `+ idling`, not `+` for the literal.
        (
            b"a1 IDLE {3+}\r\nabc\r\n",
            b"a1 BAD IDLE takes no arguments\r\n",
        ),
        (b"a2 IDLE\r\n", b"+ idling\r\n"),
        (b"DONE\r\n", b"a2 OK IDLE terminated\r\n"),
        (b"a3 NOOP\r\n", b"a3 OK NOOP completed\r\n"),
    ] {
        let _ = c.writer.write_all(send).await;
        assert_eq!(c.line().await, reply);
    }
    assert_eq!(upstream_commands(&rec), ["a2 IDLE\r\n", "a3 NOOP\r\n"]);
    let reasons: Vec<String> = arr(&audit_json(&sink))
        .iter()
        .map(|r| text(r.get("reason").unwrap()).to_owned())
        .collect();
    assert_eq!(
        reasons,
        [
            "missing command",
            "empty line",
            "missing command",
            "tag DONE not permitted",
            "IDLE takes no arguments",
        ]
    );
    relay.stop().await;
    task.abort();
}

/// A tagged response for a tag nothing outstanding carries neither ends a
/// command nor answers a literal.
#[test]
fn an_unowed_tagged_response_changes_nothing() {
    let tracker = Tracker::default();
    tracker.sent(b"b", false);
    let mut verdict = tracker.expect_continuation(b"a", false);
    assert!(tracker.observe(b"a BAD missing command\r\n"));
    assert_eq!(tracker.outstanding(), 1);
    assert!(verdict.try_recv().is_err(), "the literal's wait was ended");
    // The `+` is still the literal's.
    assert!(!tracker.observe(b"+ go ahead\r\n"));
    assert_eq!(verdict.try_recv(), Ok(true));

    // An IDLE is in progress until its DONE went out or it was answered.
    tracker.sent(b"i", true);
    assert!(tracker.idling());
    assert!(tracker.observe(b"x OK not the idle\r\n"));
    assert!(tracker.idling());
    assert!(tracker.observe(b"i BAD no idle here\r\n"));
    assert!(!tracker.idling());
}

/// Stopping a relay (reload removed it, or the egress shuts down) tells
/// an idle session goodbye rather than cutting the connection.
#[tokio::test]
async fn stop_says_bye_to_open_sessions() {
    let (relay, _sink, mut c, task, _rec) = plain_session("{}").await;
    relay.stop().await;
    assert_eq!(c.line().await, b"* BYE relay shutting down\r\n");
    assert!(c.line().await.is_empty());
    task.abort();
}

// ── Folder-list side doors ──────────────────────────────

/// One line through `policy_check`: the reply (`STATUS reason`, or `None`
/// when the line is forwarded) and the audit records.
fn decide_with(policy: &str, line: &[u8], mailbox: Option<&[u8]>) -> (Option<String>, String) {
    let (relay, sink) = relay(&json::parse(policy).unwrap(), 1, false);
    let decision = relay
        .policy_check(line, mailbox, false)
        .map(|d| format!("{} {}", d.status, d.reason));
    (decision, json::to_string(&audit_json(&sink)))
}

fn decide(policy: &str, line: &str) -> Option<String> {
    decide_with(policy, line.as_bytes(), None).0
}

fn blocked_record(command: &str, mailbox: Option<&str>, reason: &str) -> String {
    let mailbox = mailbox.map_or(String::new(), |m| format!(r#""mailbox": "{m}", "#));
    format!(
        r#"{{"kind": "imap_command", "relay": "test-imap", "command": "{command}", {mailbox}"decision": "blocked", "reason": "{reason}"}}"#
    )
}

const DENY_CHILD: &str = r#"{"folder_denylist": ["Work/Secret"]}"#;

/// Renaming (or deleting) the parent of a denied folder is refused: the
/// folder would otherwise be readable as `W2/Secret`.
#[test]
fn the_parent_of_a_denied_folder_cannot_be_renamed_or_deleted() {
    let refusal = Some("NO RENAME Work parent of a folder_denylist entry".to_owned());
    let (got, audit) = decide_with(DENY_CHILD, b"a RENAME Work W2\r\n", None);
    assert_eq!(got, refusal);
    assert_eq!(
        audit,
        format!(
            "[{}]",
            blocked_record("RENAME", Some("Work"), "parent of a folder_denylist entry")
        )
    );
    // Quoted, in another case, and as a literal the relay read ahead.
    assert_eq!(decide(DENY_CHILD, "a RENAME \"Work\" W2\r\n"), refusal);
    assert_eq!(
        decide(DENY_CHILD, "a rename work W2\r\n"),
        Some("NO RENAME work parent of a folder_denylist entry".to_owned())
    );
    assert_eq!(
        decide_with(DENY_CHILD, b"a RENAME {4}\r\n", Some(b"Work")).0,
        refusal
    );
    assert_eq!(
        decide(DENY_CHILD, "a DELETE Work\r\n"),
        Some("NO DELETE Work parent of a folder_denylist entry".to_owned())
    );
    assert_eq!(
        decide_with(DENY_CHILD, b"a DELETE {4+}\r\n", Some(b"Work")).0,
        Some("NO DELETE Work parent of a folder_denylist entry".to_owned())
    );
    // A trailing delimiter names the same parent.
    assert_eq!(
        decide(DENY_CHILD, "a RENAME Work/ W2\r\n"),
        Some("NO RENAME Work/ parent of a folder_denylist entry".to_owned())
    );
    // Either delimiter counts, whichever the entry was written with.
    let dotted = r#"{"folder_denylist": ["Work.Secret.Deep"]}"#;
    for parent in ["Work", "Work.Secret"] {
        assert_eq!(
            decide(dotted, &format!("a RENAME {parent} W2\r\n")),
            Some(format!(
                "NO RENAME {parent} parent of a folder_denylist entry"
            ))
        );
    }
    // A name that merely starts the same is no parent.
    for other in ["Workshop", "Wor", "Other", "Work2/Secret"] {
        assert_eq!(
            decide(DENY_CHILD, &format!("a RENAME {other} W2\r\n")),
            None
        );
        assert_eq!(decide(DENY_CHILD, &format!("a DELETE {other}\r\n")), None);
    }
    // Only the commands that act on a subtree: opening the parent reads
    // nothing from the child.
    assert_eq!(decide(DENY_CHILD, "a SELECT Work\r\n"), None);
    assert_eq!(decide(DENY_CHILD, "a STATUS Work (MESSAGES)\r\n"), None);
}

/// The parent rule sees through every spelling of a non-ASCII name:
/// modified UTF-7, UTF-8 in quotes, decomposed, and as a literal.
#[test]
fn the_parent_rule_matches_every_spelling_of_a_name() {
    /// The line, the name read ahead from a literal, the name as shown.
    type Case<'a> = (&'a [u8], Option<&'a [u8]>, &'a str);
    let policy = r#"{"folder_denylist": ["Été/Secret"]}"#;
    let cases: [Case<'_>; 5] = [
        (b"a RENAME &AMk-t&AOk- W2\r\n", None, "&AMk-t&AOk-"),
        (b"a RENAME \"&AMk-t&AOk-\" W2\r\n", None, "&AMk-t&AOk-"),
        ("a RENAME \"Été\" W2\r\n".as_bytes(), None, "Été"),
        (
            "a RENAME \"E\u{301}te\u{301}\" W2\r\n".as_bytes(),
            None,
            "E\u{301}te\u{301}",
        ),
        (b"a RENAME {11}\r\n", Some(b"&AMk-t&AOk-"), "&AMk-t&AOk-"),
    ];
    for (line, mailbox, shown) in cases {
        assert_eq!(
            decide_with(policy, line, mailbox).0,
            Some(format!(
                "NO RENAME {shown} parent of a folder_denylist entry"
            )),
            "{}",
            String::from_utf8_lossy(line)
        );
    }
    // And when the entry is the modified UTF-7 one.
    let policy = r#"{"folder_denylist": ["&AMk-t&AOk-/Secret"]}"#;
    assert_eq!(
        decide(policy, "a DELETE \"Été\"\r\n"),
        Some("NO DELETE Été parent of a folder_denylist entry".to_owned())
    );
    // The destination, in modified UTF-7 too.
    let policy = r#"{"folder_denylist": ["Été"]}"#;
    assert_eq!(
        decide(policy, "a RENAME INBOX &AMk-t&AOk-/x\r\n"),
        Some("NO RENAME &AMk-t&AOk-/x inside a folder_denylist entry".to_owned())
    );
}

/// The new name of a `RENAME` has to pass the lists as well, and may not
/// sit over or under a denied folder, nor over an allowed one.
#[test]
fn a_rename_destination_is_judged() {
    let cases = [
        (
            DENY_CHILD,
            "A Work/Secret",
            "Work/Secret denied by folder_denylist",
        ),
        (
            DENY_CHILD,
            "A \"Work/Secret\"",
            "Work/Secret denied by folder_denylist",
        ),
        (
            DENY_CHILD,
            "A Work",
            "Work parent of a folder_denylist entry",
        ),
        (
            DENY_CHILD,
            "A Work/Secret/x",
            "Work/Secret/x inside a folder_denylist entry",
        ),
        (
            r#"{"folder_allowlist": ["A", "B", "B/c"]}"#,
            "A B",
            "B parent of a folder_allowlist entry",
        ),
        (
            r#"{"folder_allowlist": ["A", "B"]}"#,
            "A C",
            "C not in folder_allowlist",
        ),
        (
            r#"{"folder_allowlist": ["A", "B"]}"#,
            "C B",
            "C not in folder_allowlist",
        ),
    ];
    for (policy, args, want) in cases {
        assert_eq!(
            decide(policy, &format!("a RENAME {args}\r\n")),
            Some(format!("NO RENAME {want}")),
            "{policy} {args}"
        );
    }
    let (got, audit) = decide_with(DENY_CHILD, b"a RENAME A Work\r\n", None);
    assert!(got.is_some());
    assert_eq!(
        audit,
        format!(
            "[{}]",
            blocked_record("RENAME", Some("Work"), "parent of a folder_denylist entry")
        )
    );
    // A new name the relay cannot read is refused, not guessed at.
    for args in ["A", "A B C", "A \"B", "A {1}"] {
        assert_eq!(
            decide(DENY_CHILD, &format!("a RENAME {args}\r\n")),
            Some("NO RENAME mailbox not parseable".to_owned()),
            "{args}"
        );
    }
    // A literal new name the relay read ahead is judged like any other.
    assert_eq!(
        decide_with(DENY_CHILD, b"a RENAME A {4}\r\n", Some(b"Work")).0,
        Some("NO RENAME Work parent of a folder_denylist entry".to_owned())
    );
    assert_eq!(
        decide_with(DENY_CHILD, b"a RENAME A {2}\r\n", Some(b"W2")).0,
        None
    );
}

/// What the lists allowed before, they still allow.
#[test]
fn permitted_tree_commands_still_pass() {
    for line in [
        "a RENAME Archive Archive2\r\n",
        "a RENAME \"Old Mail\" \"Older Mail\"\r\n",
        "a DELETE Archive\r\n",
        "a CREATE Work/Other\r\n",
        "a RENAME Work/Other Work/Another\r\n",
        "a DELETE Work/Other\r\n",
    ] {
        assert_eq!(decide(DENY_CHILD, line), None, "{line}");
    }
    let allow = r#"{"folder_allowlist": ["INBOX", "A", "B"]}"#;
    for line in ["a RENAME A B\r\n", "a DELETE A\r\n", "a RENAME a \"b\"\r\n"] {
        assert_eq!(decide(allow, line), None, "{line}");
    }
    // Denying a folder still does not deny what is under it.
    let trash = r#"{"folder_denylist": ["Trash"]}"#;
    for line in [
        "a SELECT Trash/Old\r\n",
        "a DELETE Trash/Old\r\n",
        "a RENAME Trash/Old Archive\r\n",
        "a COPY 1 Trash\r\n",
    ] {
        assert_eq!(decide(trash, line), None, "{line}");
    }
    // With no list set, nothing here applies.
    for line in [
        "a RENAME Work W2\r\n",
        "a RENAME A {4}\r\n",
        "a APPEND INBOX CATENATE (URL \"/Secret/;UID=1\")\r\n",
        "a GENURLAUTH \"imap://u@h/Secret/;uid=1;urlauth=user+u\" INTERNAL\r\n",
        "a URLFETCH \"imap://u@h/Secret/;uid=1;urlauth=user+u:internal:91\"\r\n",
        "a RESETKEY\r\n",
    ] {
        assert_eq!(decide("{}", line), None, "{line}");
    }
}

/// `GENURLAUTH`, `URLFETCH` and `RESETKEY` are refused while a folder
/// list is set, in every `write_mode`: a URL names any mailbox.
#[test]
fn urlauth_is_refused_with_folder_lists() {
    for mode in ["none", "organise", "full"] {
        for list in ["folder_denylist", "folder_allowlist"] {
            let policy = format!(r#"{{"write_mode": "{mode}", "{list}": ["Secret"]}}"#);
            for (line, cmd) in [
                (
                    "a GENURLAUTH \"imap://u@h/Secret/;uid=1;urlauth=user+u\" INTERNAL\r\n",
                    "GENURLAUTH",
                ),
                (
                    "a urlfetch \"imap://u@h/Secret/;uid=1;urlauth=user+u:internal:91\"\r\n",
                    "URLFETCH",
                ),
                ("a RESETKEY\r\n", "RESETKEY"),
                ("a RESETKEY INBOX INTERNAL\r\n", "RESETKEY"),
            ] {
                let (got, audit) = decide_with(&policy, line.as_bytes(), None);
                assert_eq!(
                    got,
                    Some(format!(
                        "NO {cmd} not permitted (URLAUTH with folder lists set)"
                    )),
                    "{policy} {line}"
                );
                assert_eq!(
                    audit,
                    format!(
                        "[{}]",
                        blocked_record(cmd, None, "URLAUTH with folder lists set")
                    )
                );
            }
        }
    }
}

/// The capabilities behind those commands are not advertised either.
#[test]
fn catenate_and_urlauth_are_hidden_with_folder_lists() {
    for token in [
        "CATENATE",
        "URLAUTH",
        "URLAUTH=BINARY",
        "urlauth",
        "Catenate",
    ] {
        assert!(capability_hidden(token, "full", true), "{token}");
        assert!(!capability_hidden(token, "full", false), "{token}");
        assert!(!capability_hidden(token, "none", false), "{token}");
    }
    let mut filter = ResponseFilter::new(
        Box::new(|t: &str| capability_hidden(t, "full", true)),
        None,
        RELAY_HELD_LINE_LIMIT,
    );
    let out = filter
        .feed(b"* CAPABILITY IMAP4rev1 CATENATE URLAUTH URLAUTH=BINARY IDLE\r\n")
        .unwrap();
    assert_eq!(out, b"* CAPABILITY IMAP4rev1 IDLE\r\n");
}

/// An `APPEND` (or `REPLACE`) whose `CATENATE` list has a `URL` part is
/// refused on its first line, however the part is written.
#[test]
fn a_catenate_url_is_refused_on_the_first_line() {
    let policy = r#"{"folder_denylist": ["Secret"]}"#;
    let refusal = |cmd: &str| {
        Some(format!(
            "NO {cmd} not permitted (CATENATE URL with folder lists set)"
        ))
    };
    for args in [
        "INBOX CATENATE (URL \"/Secret/;UID=1\")",
        "INBOX catenate (url \"/Secret/;UID=1\")",
        "INBOX CATENATE(URL \"/Secret/;UID=1\")",
        "INBOX (\\Seen) \"17-Jul-1996 02:44:25 -0700\" CATENATE (URL \"/Secret/;UID=1\")",
        "\"INBOX\" CATENATE (\"URL\" \"/Secret/;UID=1\")",
        "INBOX CATENATE (URL /Secret/;UID=1)",
        "INBOX CATENATE (URL {14}",
        "INBOX CATENATE (URL {14+}",
        "INBOX CATENATE (URL \"/INBOX/;UID=1/;SECTION=HEADER\" TEXT {5}",
        "INBOX CATENATE (  URL \"/Secret/;UID=1\")",
    ] {
        let line = format!("a APPEND {args}\r\n");
        let (got, audit) = decide_with(policy, line.as_bytes(), None);
        assert_eq!(got, refusal("APPEND"), "{args}");
        assert_eq!(
            audit,
            format!(
                "[{}]",
                blocked_record("APPEND", None, "CATENATE URL with folder lists set")
            )
        );
    }
    assert_eq!(
        decide(
            policy,
            "a REPLACE 4 INBOX CATENATE (URL \"/Secret/;UID=1\")\r\n"
        ),
        refusal("REPLACE")
    );
    assert_eq!(
        decide(
            policy,
            "a UID REPLACE 4 INBOX CATENATE (URL \"/Secret/;UID=1\")\r\n"
        ),
        refusal("UID REPLACE")
    );
    // A string the relay cannot find the end of hides the words after it.
    assert_eq!(
        decide(policy, "a APPEND INBOX \"x CATENATE (URL {5}\r\n"),
        Some("NO APPEND not permitted (unterminated string with folder lists set)".to_owned())
    );
    // Message data, TEXT parts and other commands are not part lists.
    for line in [
        "a APPEND INBOX {5}\r\n",
        "a APPEND INBOX (\\Seen) {5+}\r\n",
        "a APPEND INBOX (URL) {5}\r\n",
        "a APPEND URL {5}\r\n",
        "a APPEND \"CATENATE (URL\" {5}\r\n",
        "a APPEND INBOX CATENATE (TEXT {5}\r\n",
        "a APPEND {5}\r\n",
        "a UID FETCH 1 (BODY[HEADER.FIELDS (URL)])\r\n",
        "a SEARCH TEXT \"CATENATE (URL\"\r\n",
    ] {
        assert_eq!(decide(policy, line), None, "{line}");
    }
}

/// The scan follows a part list across the lines of one command.
#[test]
fn the_catenate_scan_reads_a_command_line_by_line() {
    let run = |lines: &[&str]| -> Result<(), &'static str> {
        let mut scan = CatenateScan::default();
        lines.iter().try_for_each(|l| scan.feed(l.as_bytes()))
    };
    let url = Err("CATENATE URL with folder lists set");
    assert_eq!(run(&["INBOX CATENATE (TEXT {5}\r\n", ")\r\n"]), Ok(()));
    assert_eq!(
        run(&["INBOX CATENATE (TEXT {5}\r\n", " TEXT ~{7+}\r\n", ")\r\n"]),
        Ok(())
    );
    assert_eq!(
        run(&[
            "INBOX CATENATE (TEXT {5}\r\n",
            " URL \"/Secret/;UID=1\")\r\n"
        ]),
        url
    );
    assert_eq!(run(&["{5}\r\n", " CATENATE (URL {14}\r\n"]), url);
    assert_eq!(
        run(&["{5}\r\n", " CATENATE (TEXT {5}\r\n", " url x)\r\n"]),
        url
    );
    // MULTIAPPEND: a second message after a plain one, or after a list.
    assert_eq!(
        run(&["INBOX {5}\r\n", " CATENATE (URL \"/Secret/;UID=1\")\r\n"]),
        url
    );
    assert_eq!(
        run(&[
            "INBOX CATENATE (TEXT {5}\r\n",
            ") (\\Seen) CATENATE (URL \"/Secret/;UID=1\")\r\n"
        ]),
        url
    );
    // Once the list is closed, a flag list is a flag list again.
    assert_eq!(
        run(&["INBOX CATENATE (TEXT {5}\r\n", ") (URL) {5}\r\n", "\r\n"]),
        Ok(())
    );
    // The keyword has to be followed by the list at once.
    assert_eq!(run(&["CATENATE {5}\r\n", " (URL) {5}\r\n"]), Ok(()));
}

/// The upstream bytes after the login.
fn upstream_raw(rec: &Arc<Mutex<Recorder>>) -> String {
    String::from_utf8_lossy(&rec.lock().unwrap().raw).into_owned()
}

fn piece(text: &str) -> Vec<u8> {
    text.as_bytes().to_vec()
}

const DENY_BOTH: &str = r#"{"write_mode": "full", "folder_denylist": ["Secret", "Work/Secret"]}"#;

/// The three bypasses, end to end: each is answered by the relay, nothing
/// of it reaches the upstream, and the session goes on.
#[tokio::test]
async fn folder_side_doors_never_reach_the_upstream() {
    let (relay, sink, mut c, task, rec) = plain_session(DENY_BOTH).await;
    let cases: [(&[&str], &str); 7] = [
        (
            &["a1 RENAME Work W2\r\n"],
            "a1 NO RENAME Work parent of a folder_denylist entry\r\n",
        ),
        (
            &["a2 RENAME A Work\r\n"],
            "a2 NO RENAME Work parent of a folder_denylist entry\r\n",
        ),
        (
            &["a3 DELETE Work\r\n"],
            "a3 NO DELETE Work parent of a folder_denylist entry\r\n",
        ),
        (
            &["a4 APPEND INBOX CATENATE (URL \"/Secret/;UID=1\")\r\n"],
            "a4 NO APPEND not permitted (CATENATE URL with folder lists set)\r\n",
        ),
        (
            // No `+`: the cage never sends the URL.
            &[
                "a5 APPEND INBOX CATENATE (URL {14}\r\n",
                "/Secret/;UID=1",
                ")\r\n",
            ],
            "a5 NO APPEND not permitted (CATENATE URL with folder lists set)\r\n",
        ),
        (
            &["a6 GENURLAUTH \"imap://u@h/Secret/;uid=1;urlauth=user+u\" INTERNAL\r\n"],
            "a6 NO GENURLAUTH not permitted (URLAUTH with folder lists set)\r\n",
        ),
        (
            &["a7 URLFETCH \"imap://u@h/Secret/;uid=1;urlauth=user+u:internal:91\"\r\n"],
            "a7 NO URLFETCH not permitted (URLAUTH with folder lists set)\r\n",
        ),
    ];
    for (pieces, want) in cases {
        let pieces: Vec<Vec<u8>> = pieces.iter().map(|p| piece(p)).collect();
        let got = c.command(&pieces).await.unwrap();
        assert_eq!(got, [piece(want)], "{}", pieces[0].escape_ascii());
    }
    // A `{n+}` URL the cage sent unasked is dropped with its command.
    let _ = c
        .writer
        .write_all(b"a8 APPEND INBOX CATENATE (URL {14+}\r\n/Secret/;UID=1)\r\n")
        .await;
    assert_eq!(
        c.line().await,
        b"a8 NO APPEND not permitted (CATENATE URL with folder lists set)\r\n"
    );
    // A literal new name is read by the relay, judged, and dropped.
    let got = c
        .command(&[piece("a9 RENAME A {4}\r\n"), piece("Work"), piece("\r\n")])
        .await
        .unwrap();
    assert_eq!(
        got,
        [
            piece("+ Ready for the mailbox name\r\n"),
            piece("a9 NO RENAME Work parent of a folder_denylist entry\r\n")
        ]
    );
    let got = c.command(&[piece("b1 NOOP\r\n")]).await.unwrap();
    assert_eq!(got, [piece("b1 OK NOOP completed\r\n")]);
    assert_eq!(rec.lock().unwrap().commands[1..], [piece("b1 NOOP\r\n")]);
    assert_eq!(upstream_raw(&rec), "b1 NOOP\r\n");
    let records = audit_json(&sink);
    let reasons: Vec<&str> = arr(&records)
        .iter()
        .map(|r| {
            assert_eq!(text(r.get("decision").unwrap()), "blocked");
            text(r.get("reason").unwrap())
        })
        .collect();
    assert_eq!(
        reasons,
        [
            "parent of a folder_denylist entry",
            "parent of a folder_denylist entry",
            "parent of a folder_denylist entry",
            "CATENATE URL with folder lists set",
            "CATENATE URL with folder lists set",
            "URLAUTH with folder lists set",
            "URLAUTH with folder lists set",
            "CATENATE URL with folder lists set",
            "parent of a folder_denylist entry",
        ]
    );
    relay.stop().await;
    task.abort();
}

/// A `URL` part, or a denied new name, that only shows up after a literal:
/// the first line is upstream by then, so the relay ends the session, and
/// the part of the command that mattered never follows.
#[tokio::test]
async fn a_side_door_after_a_literal_ends_the_session() {
    let cases: [(&[&str], &str, &str, &str); 5] = [
        (
            &[
                "a APPEND INBOX CATENATE (TEXT {5}\r\n",
                "hello",
                " URL \"/Secret/;UID=1\")\r\n",
            ],
            "CATENATE URL with folder lists set",
            "a APPEND INBOX CATENATE (TEXT {5}\r\nhello",
            "APPEND",
        ),
        (
            &[
                "a APPEND INBOX CATENATE (TEXT {5+}\r\n",
                "hello",
                " URL {14+}\r\n",
                "/Secret/;UID=1",
                ")\r\n",
            ],
            "CATENATE URL with folder lists set",
            "a APPEND INBOX CATENATE (TEXT {5}\r\nhello",
            "APPEND",
        ),
        (
            &[
                "a APPEND {5}\r\n",
                "INBOX",
                " CATENATE (URL \"/Secret/;UID=1\")\r\n",
            ],
            "CATENATE URL with folder lists set",
            "a APPEND {5}\r\nINBOX",
            "APPEND",
        ),
        (
            &["a RENAME {1}\r\n", "A", " Work\r\n"],
            "RENAME Work parent of a folder_denylist entry",
            "a RENAME {1}\r\nA",
            "RENAME",
        ),
        (
            &["a RENAME {1}\r\n", "A", " {4}\r\n", "Work", "\r\n"],
            "RENAME mailbox not parseable",
            "a RENAME {1}\r\nA",
            "RENAME",
        ),
    ];
    for (pieces, why, upstream, command) in cases {
        let (relay, sink, mut c, task, rec) = plain_session(DENY_BOTH).await;
        let pieces: Vec<Vec<u8>> = pieces.iter().map(|p| piece(p)).collect();
        let Err(Eof(got)) = c.command(&pieces).await else {
            panic!("{why}: the command completed");
        };
        assert_eq!(
            got.last().unwrap(),
            &piece(&format!("* BYE {why}\r\n")),
            "{why}"
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert_eq!(upstream_raw(&rec), upstream, "{why}");
        let records = json::to_string(&audit_json(&sink));
        assert!(
            records.contains(&format!(r#""command": "{command}""#))
                && records.contains(r#""decision": "blocked""#),
            "{records}"
        );
        relay.stop().await;
        task.abort();
    }
}

/// Ordinary commands still go through with a folder list set, literal
/// forms included.
#[tokio::test]
async fn permitted_commands_still_reach_the_upstream() {
    let (relay, sink, mut c, task, rec) = plain_session(DENY_BOTH).await;
    let cases: [&[&str]; 8] = [
        &["a1 RENAME Archive Archive2\r\n"],
        &["a2 RENAME Archive {8}\r\n", "Archive2", "\r\n"],
        &["a3 RENAME {7}\r\n", "Archive", " Archive2\r\n"],
        &["a4 DELETE Archive\r\n"],
        &["a5 APPEND INBOX (\\Seen) {5}\r\n", "hello", "\r\n"],
        &["a6 APPEND INBOX CATENATE (TEXT {5}\r\n", "hello", ")\r\n"],
        &[
            "a7 APPEND INBOX CATENATE (TEXT {5+}\r\n",
            "hello",
            " TEXT {6+}\r\n",
            " world",
            ")\r\n",
        ],
        &["a8 APPEND {5}\r\n", "INBOX", " {5}\r\n", "hello", "\r\n"],
    ];
    let mut sent = String::new();
    for pieces in cases {
        let pieces: Vec<Vec<u8>> = pieces.iter().map(|p| piece(p)).collect();
        let got = c.command(&pieces).await.unwrap();
        let tag = String::from_utf8_lossy(&pieces[0][..2]).into_owned();
        let last = String::from_utf8_lossy(got.last().unwrap()).into_owned();
        assert!(last.starts_with(&format!("{tag} OK ")), "{last}");
        // The upstream is always asked with a synchronising literal.
        sent.push_str(&String::from_utf8_lossy(&pieces.concat()).replace("+}", "}"));
    }
    assert_eq!(upstream_raw(&rec), sent);
    assert_eq!(json::to_string(&audit_json(&sink)), "[]");
    relay.stop().await;
    task.abort();
}

/// A control character in a command line, or a tag and command that are
/// not exactly one space apart, is refused: a server splitting words only
/// at SP would run `a1<TAB>X EXPUNGE` as an `EXPUNGE` tagged `a1<TAB>X`.
#[test]
fn control_characters_and_loose_separators_are_refused() {
    let control = Some("BAD control character in command line".to_owned());
    for policy in [r#"{"write_mode": "none"}"#, r#"{"write_mode": "full"}"#] {
        for byte in (1u8..0x20).filter(|b| !b"\r\n".contains(b)).chain([0x7f]) {
            let mut line = b"a1".to_vec();
            line.push(byte);
            line.extend_from_slice(b"X EXPUNGE\r\n");
            let (got, audit) = decide_with(policy, &line, None);
            assert_eq!(got, control, "{byte:#x}");
            assert_eq!(
                audit,
                format!(
                    "[{}]",
                    blocked_record("", None, "control character in command line")
                )
            );
            // Anywhere on the line, a quoted string included.
            let mut line = b"a1 SEARCH SUBJECT \"a".to_vec();
            line.push(byte);
            line.extend_from_slice(b"b\"\r\n");
            assert_eq!(decide_with(policy, &line, None).0, control, "{byte:#x}");
        }
        let separator = Some("BAD tag and command not separated by one space".to_owned());
        for line in [
            "a1  EXPUNGE\r\n",
            " a1 EXPUNGE\r\n",
            "a1 \r\n",
            "a1   X EXPUNGE\n",
        ] {
            assert_eq!(decide(policy, line), separator, "{line:?}");
        }
        // One space, a bare LF, and lines with no space at all are fine.
        for line in ["a1 NOOP\r\n", "a1 NOOP\n", "a1 SEARCH  ALL\r\n", "DONE\r\n"] {
            assert_eq!(decide(policy, line), None, "{line:?}");
        }
    }
    assert_eq!(line_fault(b" URL \"x\tx\")\r\n"), Some(CONTROL));
    assert_eq!(line_fault(b" Archive2\r\n"), None);
}

/// End to end: the line the relay and an SP-only server would read
/// differently never reaches the upstream.
#[tokio::test]
async fn a_tab_between_tag_and_command_never_reaches_the_upstream() {
    let (relay, sink, mut c, task, rec) = plain_session(r#"{"write_mode": "none"}"#).await;
    let _ = c.writer.write_all(b"a1\tX EXPUNGE\r\n").await;
    assert_eq!(
        c.line().await,
        b"a1 BAD control character in command line\r\n"
    );
    let _ = c.writer.write_all(b"a2  EXPUNGE\r\n").await;
    assert_eq!(
        c.line().await,
        b"a2 BAD tag and command not separated by one space\r\n"
    );
    let got = c.command(&[piece("a3 NOOP\r\n")]).await.unwrap();
    assert_eq!(got, [piece("a3 OK NOOP completed\r\n")]);
    assert_eq!(rec.lock().unwrap().commands[1..], [piece("a3 NOOP\r\n")]);
    assert_eq!(
        json::to_string(&audit_json(&sink)),
        format!(
            "[{}, {}]",
            blocked_record("", None, "control character in command line"),
            blocked_record("", None, "tag and command not separated by one space")
        )
    );
    relay.stop().await;
    task.abort();
}

/// The lines both the sequence rules and the form rules refuse get one
/// reply and one audit record each, and the session agrees with
/// `policy_check`: a misplaced separator is reported as that, and only a
/// line with no space at all is an empty line or a missing command.
#[tokio::test]
async fn a_line_with_no_command_is_refused_once_whatever_its_spacing() {
    const SEPARATOR: &str = "tag and command not separated by one space";
    let (relay, sink, mut c, task, rec) = plain_session("{}").await;
    for (send, reply) in [
        (&b"a1\r\n"[..], "a1 BAD missing command\r\n".to_owned()),
        (b"\r\n", "* BAD empty line\r\n".to_owned()),
        (b" \r\n", format!("* BAD {SEPARATOR}\r\n")),
        (b"   \n", format!("* BAD {SEPARATOR}\r\n")),
        (b"a1 \r\n", format!("a1 BAD {SEPARATOR}\r\n")),
        (b"a1  \r\n", format!("a1 BAD {SEPARATOR}\r\n")),
        (b" a1\r\n", format!("a1 BAD {SEPARATOR}\r\n")),
        (b"a2 NOOP\r\n", "a2 OK NOOP completed\r\n".to_owned()),
    ] {
        let _ = c.writer.write_all(send).await;
        assert_eq!(
            String::from_utf8_lossy(&c.line().await),
            reply,
            "{:?}",
            String::from_utf8_lossy(send)
        );
    }
    for line in [" \r\n", "   \n", "a1 \r\n", "a1  \r\n", " a1\r\n"] {
        assert_eq!(
            decide("{}", line),
            Some(format!("BAD {SEPARATOR}")),
            "{line:?}"
        );
    }
    assert_eq!(upstream_commands(&rec), ["a2 NOOP\r\n"]);
    assert_eq!(
        json::to_string(&audit_json(&sink)),
        format!(
            "[{}, {}, {}]",
            blocked_record("", None, "missing command"),
            blocked_record("", None, "empty line"),
            [blocked_record("", None, SEPARATOR).as_str(); 5].join(", ")
        )
    );
    relay.stop().await;
    task.abort();
}

// ── Upstream TLS ────────────────────────────────────────

mod tls_upstream {
    use super::*;
    use rcgen::{BasicConstraints, CertificateParams, IsCa, KeyPair, SanType};

    struct Minted {
        pem: String,
        cert: rustls::pki_types::CertificateDer<'static>,
        key: rustls::pki_types::PrivateKeyDer<'static>,
    }

    /// A self-signed, CA-flagged certificate for `name`, the shape a local
    /// decrypting daemon mints at setup.
    fn mint(name: &str, ip_san: bool) -> Minted {
        let key = KeyPair::generate().unwrap();
        let mut params = CertificateParams::new(vec![name.to_owned()]).unwrap();
        if ip_san {
            params
                .subject_alt_names
                .push(SanType::IpAddress("127.0.0.1".parse().unwrap()));
        }
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        let cert = params.self_signed(&key).unwrap();
        Minted {
            pem: cert.pem(),
            cert: cert.der().clone(),
            key: rustls::pki_types::PrivateKeyDer::Pkcs8(key.serialize_der().into()),
        }
    }

    async fn tls_upstream(minted: &Minted) -> (u16, tokio::task::JoinHandle<()>) {
        let config = rustls::ServerConfig::builder_with_provider(Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![minted.cert.clone()], minted.key.clone_key())
        .unwrap();
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let task = tokio::spawn(async move {
            loop {
                let (s, _) = listener.accept().await.unwrap();
                let acceptor = acceptor.clone();
                tokio::spawn(async move {
                    let Ok(tls) = acceptor.accept(s).await else {
                        return;
                    };
                    let (r, mut w) = tokio::io::split(tls);
                    let mut r = Reader::new(r);
                    let _ = w
                        .write_all(b"* OK [CAPABILITY IMAP4rev1] fake tls upstream\r\n")
                        .await;
                    let Ok(Line::Data(l)) = r.read_line(65536).await else {
                        return;
                    };
                    let tag = l.split(|&b| b == b' ').next().unwrap_or(b"").to_vec();
                    let _ = w
                        .write_all(
                            &[&tag[..], b" OK [CAPABILITY IMAP4rev1] logged in\r\n"].concat(),
                        )
                        .await;
                    while !r.read_some(4096).await.unwrap_or_default().is_empty() {}
                });
            }
        });
        (port, task)
    }

    async fn greeting(up_port: u16, upstream: &str) -> (Vec<u8>, Vec<Json>) {
        let e = yaml(
            &json::parse(&format!(
                r#"{{"name": "extra-ca-imap", "type": "imap", "listen": "127.0.0.1:0",
                    "upstream": {{"host": "127.0.0.1", "port": {up_port}, "tls": true {upstream}}}}}"#
            ))
            .unwrap(),
        );
        let sink = Arc::new(MemorySink::default());
        let cfg = ImapConfig::parse(&e).unwrap();
        let relay = ImapRelay::with_credentials(
            cfg,
            USER.into(),
            PASS.into(),
            sink.clone(),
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
        let line = match tokio::time::timeout(Duration::from_secs(10), r.read_line(65536)).await {
            Ok(Ok(Line::Data(l))) => l,
            _ => Vec::new(),
        };
        relay.stop().await;
        (line, sink.entries())
    }

    fn pem_json(pem: &str) -> String {
        json::to_string(&Json::string(pem))
    }

    fn errors(audit: &[Json]) -> Vec<String> {
        audit
            .iter()
            .filter(|e| e.get("kind").and_then(Json::as_str) == Some("imap_upstream_unreachable"))
            .map(|e| e.get("error").and_then(Json::as_str).unwrap().to_owned())
            .collect()
    }

    #[tokio::test]
    async fn extra_ca_connects_to_a_self_signed_upstream() {
        let m = mint("bridge.local", false);
        let (port, task) = tls_upstream(&m).await;
        let extra = format!(
            r#", "ca_pem": {}, "tls_servername": "bridge.local""#,
            pem_json(&m.pem)
        );
        let (line, _) = greeting(port, &extra).await;
        assert!(
            line.starts_with(b"* PREAUTH"),
            "{}",
            String::from_utf8_lossy(&line)
        );
        task.abort();
    }

    #[tokio::test]
    async fn a_self_signed_upstream_is_refused_without_the_extra_ca() {
        let m = mint("bridge.local", false);
        let (port, task) = tls_upstream(&m).await;
        let (line, audit) = greeting(port, r#", "tls_servername": "bridge.local""#).await;
        assert_eq!(line, b"* BYE upstream unreachable\r\n");
        let errs = errors(&audit);
        assert_eq!(errs.len(), 1);
        assert!(errs[0].contains("certificate verify failed"), "{errs:?}");
        task.abort();
    }

    #[tokio::test]
    async fn a_pinned_certificate_still_needs_the_right_name() {
        let m = mint("bridge.local", false);
        let (port, task) = tls_upstream(&m).await;
        let extra = format!(r#", "ca_pem": {}"#, pem_json(&m.pem));
        let (line, audit) = greeting(port, &extra).await;
        assert_eq!(line, b"* BYE upstream unreachable\r\n");
        let errs = errors(&audit);
        assert!(errs[0].contains("not valid for '127.0.0.1'"), "{errs:?}");
        task.abort();
    }

    #[tokio::test]
    async fn an_ip_san_certificate_needs_no_servername() {
        let m = mint("bridge.local", true);
        let (port, task) = tls_upstream(&m).await;
        let extra = format!(r#", "ca_pem": {}"#, pem_json(&m.pem));
        let (line, _) = greeting(port, &extra).await;
        assert!(
            line.starts_with(b"* PREAUTH"),
            "{}",
            String::from_utf8_lossy(&line)
        );
        task.abort();
    }

    #[tokio::test]
    async fn an_unrelated_ca_does_not_satisfy_verification() {
        let m = mint("bridge.local", false);
        let other = mint("impostor.local", false);
        let (port, task) = tls_upstream(&m).await;
        let extra = format!(
            r#", "ca_pem": {}, "tls_servername": "bridge.local""#,
            pem_json(&other.pem)
        );
        let (line, audit) = greeting(port, &extra).await;
        assert_eq!(line, b"* BYE upstream unreachable\r\n");
        assert!(errors(&audit)[0].contains("certificate verify failed"));
        task.abort();
    }

    #[test]
    fn ca_pem_extends_the_mozilla_roots() {
        let m = mint("bridge.local", false);
        assert!(crate::relays::tls::client_config(&m.pem).is_ok());
        assert!(crate::relays::tls::client_config("garbage").is_err());
    }
}
