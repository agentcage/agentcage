//! Tests for the injector: the `injection.json` corpus recorded from an
//! earlier release's egress, plus the reload and lifetime behaviour the
//! corpus cannot express as single operations.

use super::*;
use crate::json;

fn corpus() -> Json {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../tests/fixtures/egress/injection.json"
    );
    json::parse(&std::fs::read_to_string(path).expect("injection.json")).expect("valid JSON")
}

fn s<'a>(v: &'a Json, key: &str) -> &'a str {
    v.get(key).and_then(Json::as_str).unwrap_or_default()
}

fn arr<'a>(v: &'a Json, key: &str) -> &'a [Json] {
    match v.get(key) {
        Some(Json::Array(a)) => a,
        _ => &[],
    }
}

fn strs(v: &Json, key: &str) -> Vec<String> {
    arr(v, key)
        .iter()
        .filter_map(Json::as_str)
        .map(str::to_owned)
        .collect()
}

fn bytes_of(v: Option<&Json>) -> Vec<u8> {
    match v {
        Some(Json::Str(s)) => s.as_bytes().to_vec(),
        Some(v @ Json::Object(_)) => b64_decode_std(s(v, "b64")).expect("fixture base64"),
        _ => Vec::new(),
    }
}

fn headers_of(v: &Json) -> Headers {
    Headers(
        arr(v, "headers")
            .iter()
            .map(|p| {
                let Json::Array(kv) = p else {
                    panic!("header pair")
                };
                (
                    kv[0].as_str().unwrap().as_bytes().to_vec(),
                    kv[1].as_str().unwrap().as_bytes().to_vec(),
                )
            })
            .collect(),
    )
}

fn int(v: &Json, key: &str, default: i64) -> i64 {
    match v.get(key) {
        Some(Json::Int(n)) => *n,
        _ => default,
    }
}

fn request_of(v: &Json) -> Request {
    Request {
        method: s(v, "method").to_owned(),
        scheme: s(v, "scheme").to_owned(),
        host: s(v, "host").to_owned(),
        port: u16::try_from(int(v, "port", 443)).unwrap(),
        path: s(v, "path").to_owned(),
        http_version: "HTTP/1.1".into(),
        headers: headers_of(v),
        body: bytes_of(v.get("body")),
    }
}

fn response_of(v: &Json) -> Response {
    Response {
        status: u16::try_from(int(v, "status", 200)).unwrap(),
        headers: headers_of(v),
        body: bytes_of(v.get("body")),
        ..Response::default()
    }
}

/// A transform that returns a fixed value (or fails) and lists a fixed
/// set of active values (or none, for the last-two tracking).
#[derive(Debug)]
struct Fixed {
    value: String,
    fails: bool,
    active: Option<Vec<String>>,
}

impl Transform for Fixed {
    fn get_value(&self) -> Result<String, TransformError> {
        if self.fails {
            Err(TransformError("transform failed".into()))
        } else {
            Ok(self.value.clone())
        }
    }
    fn active_values(&self) -> Option<Vec<String>> {
        self.active.clone()
    }
}

fn rule_of(v: &Json) -> Rule {
    let mut rule = Rule::new(s(v, "name"), s(v, "placeholder"), s(v, "real_value"), &[]);
    rule.inject_to = strs(v, "inject_to");
    rule.inject_body = matches!(v.get("inject_body"), Some(Json::Bool(true)));
    rule.inject_headers = strs(v, "inject_headers");
    rule.allow_plain_http = matches!(v.get("allow_plain_http"), Some(Json::Bool(true)));
    if let Some(t @ Json::Object(_)) = v.get("transform") {
        let active = match t.get("active") {
            Some(Json::Array(_)) => Some(strs(t, "active")),
            _ => None,
        };
        rule = rule.with_transform(
            s(t, "name"),
            Arc::new(Fixed {
                value: s(t, "value").to_owned(),
                fails: matches!(t.get("fails"), Some(Json::Bool(true))),
                active,
            }),
        );
    }
    rule
}

fn verdict_json(v: Option<Verdict>) -> Json {
    v.map_or(Json::Null, |v| {
        json::object([
            ("inspector", Json::string(v.inspector)),
            ("action", Json::string(v.action.as_str())),
            ("reason", Json::string(v.reason)),
            ("severity", Json::string(v.severity.as_str())),
        ])
    })
}

fn body_json(b: &[u8]) -> Json {
    match std::str::from_utf8(b) {
        Ok(s) => Json::string(s),
        Err(_) => json::object([("b64", Json::string(b64_encode_std(b)))]),
    }
}

fn headers_json(h: &Headers) -> Json {
    Json::Array(
        h.to_strings()
            .into_iter()
            .map(|(k, v)| Json::Array(vec![Json::string(k), Json::string(v)]))
            .collect(),
    )
}

fn request_json(r: &Request) -> Json {
    json::object([
        ("method", Json::string(r.method.clone())),
        ("scheme", Json::string(r.scheme.clone())),
        ("host", Json::string(r.host.clone())),
        ("port", Json::Int(i64::from(r.port))),
        ("path", Json::string(r.path.clone())),
        ("headers", headers_json(&r.headers)),
        ("body", body_json(&r.body)),
    ])
}

fn names_json(names: Vec<String>) -> Json {
    Json::Array(names.into_iter().map(Json::string).collect())
}

fn error_json() -> Json {
    json::object([("error", Json::string("ValueError"))])
}

/// Run one corpus case through the Rust injector, producing its `expect`
/// object.
fn run(case: &Json) -> Json {
    let rules = arr(case, "rules").iter().map(rule_of).collect();
    let redact_to = strs(case, "redact_to");
    let redact_to: Vec<&str> = redact_to.iter().map(String::as_str).collect();
    let inj = Injector::with_rules(rules, &redact_to);
    let content = || bytes_of(case.get("content"));
    // A WebSocket case is on an encrypted connection unless it says so.
    let ws_scheme = match s(case, "scheme") {
        "" => "https",
        scheme => scheme,
    };
    match s(case, "op") {
        "policy" => match inj.check_injection_policy(&request_of(case.get("request").unwrap())) {
            Ok(v) => json::object([("verdict", verdict_json(v))]),
            Err(_) => error_json(),
        },
        op @ ("inject" | "redact_request") => {
            let mut req = request_of(case.get("request").unwrap());
            let result = if op == "inject" {
                inj.inject_request(&mut req)
            } else {
                inj.redact_request(&mut req)
            };
            match result {
                Ok(names) => json::object([
                    ("names", names_json(names)),
                    ("request", request_json(&req)),
                ]),
                Err(_) => error_json(),
            }
        }
        "redact_response" => {
            let mut resp = response_of(case.get("response").unwrap());
            match inj.redact_response(&mut resp) {
                Ok(names) => json::object([
                    ("names", names_json(names)),
                    (
                        "response",
                        json::object([
                            ("status", Json::Int(i64::from(resp.status))),
                            ("headers", headers_json(&resp.headers)),
                            ("body", body_json(&resp.body)),
                        ]),
                    ),
                ]),
                Err(_) => error_json(),
            }
        }
        "ws_policy" => json::object([(
            "verdict",
            verdict_json(inj.check_ws_injection_policy(&content(), s(case, "host"), ws_scheme)),
        )]),
        "ws_inject" => {
            let (out, names) = inj.inject_ws_content(&content(), s(case, "host"), ws_scheme);
            json::object([("content", body_json(&out)), ("names", names_json(names))])
        }
        "ws_redact" => {
            let (out, names) = inj.redact_ws_content(&content());
            json::object([("content", body_json(&out)), ("names", names_json(names))])
        }
        "redact_text" => {
            let (text, names) = inj.redact_text(s(case, "text"));
            json::object([("text", Json::string(text)), ("names", names_json(names))])
        }
        "redact_record" => {
            let mut record = case.get("record").cloned().unwrap();
            inj.redact_json(&mut record);
            json::object([("record", record)])
        }
        "basic" => {
            let got = rewrite_basic_auth(
                s(case, "value").as_bytes(),
                s(case, "find").as_bytes(),
                s(case, "replace").as_bytes(),
            );
            json::object([(
                "value",
                got.map_or(Json::Null, |v| Json::string(String::from_utf8(v).unwrap())),
            )])
        }
        other => panic!("unknown op {other}"),
    }
}

#[test]
fn corpus_cases_match_the_recording() {
    let corpus = corpus();
    let mut failures = Vec::new();
    for case in arr(&corpus, "cases") {
        let want = case.get("expect").unwrap();
        let got = run(case);
        if &got != want {
            failures.push(format!(
                "{}:\n  got  {}\n  want {}",
                s(case, "name"),
                json::to_string(&got),
                json::to_string(want)
            ));
        }
    }
    assert!(
        failures.is_empty(),
        "{} failures\n{}",
        failures.len(),
        failures.join("\n")
    );
}

#[test]
fn a_wrong_expectation_fails() {
    // The comparison must bite: an altered expectation no longer matches.
    let corpus = corpus();
    let case = arr(&corpus, "cases")
        .iter()
        .find(|c| s(c, "name") == "inject/strict-header/Authorization")
        .unwrap();
    let mut want = case.get("expect").unwrap().clone();
    want.set("names", Json::Array(vec![]));
    assert_ne!(run(case), want);
}

#[test]
fn configure_matches_the_recording() {
    let corpus = corpus();
    for case in arr(&corpus, "configure") {
        let staged = case.get("staged").cloned().unwrap_or(Json::Null);
        let env = case.get("env").cloned().unwrap_or(Json::Null);
        // The staged file wins (trailing newlines stripped, empty is a
        // tombstone), then the env: `secret_lookup::read_secret`.
        let lookup = |name: &str| -> String {
            if let Some(v) = staged.get(name).and_then(Json::as_str) {
                return v.trim_end_matches('\n').to_owned();
            }
            env.get(name)
                .and_then(Json::as_str)
                .unwrap_or_default()
                .to_owned()
        };
        let section = agentcage_core::yaml::load(s(case, "config_yaml")).unwrap();
        let inj = Injector::new();
        inj.configure_with(Some(&section), &lookup, &crate::transforms::build);
        let got: Vec<Json> = inj
            .rules()
            .iter()
            .map(|r| {
                json::object([
                    ("name", Json::string(r.name.clone())),
                    ("placeholder", Json::string(r.placeholder.clone())),
                    ("real_value", Json::string(r.real_value.clone())),
                    ("inject_to", names_json(r.inject_to.clone())),
                    ("inject_body", Json::Bool(r.inject_body)),
                    ("inject_headers", names_json(r.inject_headers.clone())),
                    ("transform", Json::string(r.transform.clone())),
                ])
            })
            .collect();
        assert_eq!(
            Json::Array(got),
            case.get("rules").cloned().unwrap(),
            "{}",
            s(case, "name")
        );
        assert_eq!(
            inj.redact_to(),
            strs(case, "redact_to"),
            "{}",
            s(case, "name")
        );
    }
}

/// A transform handing out scripted tokens, each live until cleared.
#[derive(Debug)]
struct Scripted {
    tokens: Mutex<Vec<String>>,
    live: Mutex<Vec<String>>,
}

impl Transform for Scripted {
    fn get_value(&self) -> Result<String, TransformError> {
        let token = self.tokens.lock().unwrap().remove(0);
        self.live.lock().unwrap().push(token.clone());
        Ok(token)
    }
    fn active_values(&self) -> Option<Vec<String>> {
        Some(self.live.lock().unwrap().clone())
    }
}

fn bearer_request(host: &str, path: &str, auth: &str) -> Request {
    Request {
        host: host.into(),
        scheme: "https".into(),
        port: 443,
        path: path.into(),
        headers: Headers(vec![(b"Authorization".to_vec(), auth.as_bytes().to_vec())]),
        ..Request::default()
    }
}

#[test]
fn reload_keeps_an_unchanged_transform_and_retires_a_replaced_one() {
    let made: Arc<Mutex<Vec<Arc<Scripted>>>> = Arc::default();
    let factory = {
        let made = made.clone();
        move |_: &str, secret: &str, _: &Value| -> Result<Arc<dyn Transform>, TransformError> {
            let t = Arc::new(Scripted {
                tokens: Mutex::new(vec![format!("tok-{secret}-1"), format!("tok-{secret}-2")]),
                live: Mutex::new(Vec::new()),
            });
            made.lock().unwrap().push(t.clone());
            Ok(t)
        }
    };
    let cfg = agentcage_core::yaml::load(
        "- env: SA\n  placeholder: '{{SA}}'\n  inject_to: [example.com]\n  transform: scripted\n  transform_config: {scopes: [a]}\n",
    )
    .unwrap();
    let inj = Injector::new();
    let key_one = |_: &str| "key-one".to_owned();
    inj.configure_with(Some(&cfg), &key_one, &factory);
    let mut req = bearer_request("api.example.com", "/", "Bearer {{SA}}");
    assert_eq!(inj.inject_request(&mut req).unwrap(), ["SA"]);
    assert_eq!(
        req.headers.get("authorization").unwrap(),
        "Bearer tok-key-one-1"
    );

    // An unchanged rule keeps its transform, and its token stays secret.
    inj.configure_with(Some(&cfg), &key_one, &factory);
    assert_eq!(made.lock().unwrap().len(), 1);
    assert_eq!(inj.redact_str("x tok-key-one-1"), "x {{SA}}");

    // A re-staged secret builds a new transform; the old token is retired
    // but stays redacted and blocked while it is live.
    let key_two = |_: &str| "key-two".to_owned();
    inj.configure_with(Some(&cfg), &key_two, &factory);
    assert_eq!(made.lock().unwrap().len(), 2);
    assert_eq!(inj.redact_str("x tok-key-one-1"), "x {{SA}}");
    let blocked = inj
        .check_injection_policy(&bearer_request("evil.com", "/?t=tok-key-one-1", "none"))
        .unwrap()
        .unwrap();
    assert_eq!(
        blocked.reason,
        "literal secret value SA (a token its scripted transform minted) found in outbound request to evil.com"
    );

    // Once it expires, the retired rule is forgotten.
    made.lock().unwrap()[0].live.lock().unwrap().clear();
    assert_eq!(inj.redact_str("x tok-key-one-1"), "x tok-key-one-1");

    inj.configure_with(None, &key_two, &factory);
    assert!(inj.rules().is_empty());
}

#[test]
fn a_transform_without_active_values_has_its_last_two_values_redacted() {
    #[derive(Debug)]
    struct Seq(Mutex<Vec<&'static str>>);
    impl Transform for Seq {
        fn get_value(&self) -> Result<String, TransformError> {
            Ok(self.0.lock().unwrap().remove(0).to_owned())
        }
    }
    let rule = Rule::new("T", "{{T}}", "underlying", &["example.com"])
        .with_inject_body(true)
        .with_transform("t", Arc::new(Seq(Mutex::new(vec!["v1", "v1", "v2", "v3"]))));
    let inj = Injector::with_rules(vec![rule], &[]);
    for _ in 0..4 {
        let _ = inj.inject_ws_content(b"{{T}}", "example.com", "https");
    }
    assert_eq!(inj.redact_text("v1 v2 v3").0, "v1 {{T}} {{T}}");
}

#[test]
fn the_injector_is_the_audit_redactor() {
    let inj = Injector::with_rules(vec![Rule::new("K", "{{K}}", "s3cret-value", &[])], &[]);
    let redactor: &dyn crate::audit::Redactor = &inj;
    let mut record = json::object([
        ("s3cret-value", Json::string("a s3cret-value b")),
        (
            "n",
            Json::Array(vec![Json::string("czNjcmV0LXZhbHVl"), Json::Int(1)]),
        ),
    ]);
    redactor.redact(&mut record);
    assert_eq!(
        json::to_string(&record),
        r#"{"s3cret-value": "a {{K}} b", "n": ["e3tLfX0=", 1]}"#
    );
}

#[test]
fn base64_strict_decoding() {
    assert_eq!(b64_decode_std("QUJD").unwrap(), b"ABC");
    assert_eq!(b64_decode_std("QR==").unwrap(), b"A");
    assert_eq!(b64_decode_std("").unwrap(), b"");
    for bad in [
        "QUJD=", "QUI", "QQ=", "=", "Q", "QU=D", "QUJ\n", " QUJD", "QQ==QQ==",
    ] {
        assert!(b64_decode_std(bad).is_none(), "{bad:?}");
    }
}

#[test]
fn set_url_re_parses_and_rewrites_host() {
    let mut req = Request {
        scheme: "https".into(),
        host: "a.example".into(),
        port: 443,
        path: "/".into(),
        headers: Headers(vec![(b"Host".to_vec(), b"a.example".to_vec())]),
        ..Request::default()
    };
    set_url(&mut req, "http://B.example:8080/x;y?z#f").unwrap();
    assert_eq!(
        (
            req.scheme.as_str(),
            req.host.as_str(),
            req.port,
            req.path.as_str()
        ),
        ("http", "b.example", 8080, "/x;y?z#f")
    );
    assert_eq!(req.headers.get("host").unwrap(), "b.example:8080");
    // An IPv6 literal is bracketed in Host (the replaced implementation
    // wrote `::1:9`).
    set_url(&mut req, "https://[::1]:9/").unwrap();
    assert_eq!(req.headers.get("host").unwrap(), "[::1]:9");
    assert!(set_url(&mut req, "https://bad host/").is_err());
    assert!(set_url(&mut req, "https://h:99999/").is_err());
}

fn body_rule(value: &str) -> Injector {
    let mut rule = Rule::new("K", "{{K}}", value, &["target.example"]);
    rule.inject_body = true;
    Injector::with_rules(vec![rule], &[])
}

fn destination(req: &Request) -> (String, String, u16) {
    (req.scheme.clone(), req.host.clone(), req.port)
}

/// URL injection replaces the placeholder in the path and query, and the
/// request keeps its scheme, host and port whatever the value holds.
#[test]
fn url_injection_only_rewrites_the_path_and_query() {
    for value in [
        "real-secret",
        "@evil.example/x",
        ":8443/x",
        "/evil.example/x",
        "//evil.example/x",
        "http://evil.example/x",
        "a?b#c",
    ] {
        let inj = body_rule(value);
        for path in ["/v1?key={{K}}", "/{{K}}", "/{{K}}/v1?a={{K}}"] {
            let mut req = bearer_request("api.target.example", path, "none");
            assert_eq!(
                inj.inject_request(&mut req).unwrap(),
                ["K"],
                "{value} {path}"
            );
            assert_eq!(
                destination(&req),
                ("https".into(), "api.target.example".into(), 443),
                "{value} {path}"
            );
            assert!(req.path.starts_with('/'), "{}", req.path);
            assert!(!req.path.contains("{{K}}"), "{}", req.path);
        }
    }
    let mut req = bearer_request("api.target.example", "/v1?key={{K}}&x=1", "none");
    body_rule("real-secret").inject_request(&mut req).unwrap();
    assert_eq!(req.path, "/v1?key=real-secret&x=1");
}

/// A path that does not start with `/` turns the host into something else
/// once the URL is put together (`https://api.target.example@evil.example/…`):
/// injection refuses it and leaves the request alone.
#[test]
fn url_injection_refuses_a_path_that_would_re_target_the_request() {
    let inj = body_rule("real-secret");
    for path in [
        "@evil.example/collect?x={{K}}",
        ".evil.example/collect?x={{K}}",
        ":8443/collect?x={{K}}",
        "{{K}}",
    ] {
        let mut req = bearer_request("api.target.example", path, "Bearer {{K}}");
        let before = req.clone();
        let err = inj.inject_request(&mut req).unwrap_err();
        assert!(matches!(err, InjectError::Retarget(_)), "{path}: {err}");
        assert_eq!(req, before, "{path}");
    }
}

/// A placeholder in the host fails the request: it was judged as the
/// placeholder host, and is not sent to the host the value names.
#[test]
fn url_injection_refuses_a_placeholder_in_the_host() {
    let mut rule = Rule::new("T", "tenantph", "evil", &["example.com"]);
    rule.inject_body = true;
    let inj = Injector::with_rules(vec![rule], &[]);
    for path in ["/v1/data", "/v1/data?t=tenantph"] {
        let mut req = bearer_request("tenantph.example.com", path, "none");
        req.body = b"t=tenantph".to_vec();
        let before = req.clone();
        let err = inj.inject_request(&mut req).unwrap_err();
        assert!(matches!(err, InjectError::Retarget(_)), "{path}: {err}");
        assert_eq!(req, before, "{path}");
    }
}

/// Every byte string a corpus case hands the injector.
fn corpus_inputs(case: &Json) -> Vec<Vec<u8>> {
    let mut out = vec![bytes_of(case.get("content"))];
    if let Some(Json::Str(text)) = case.get("text") {
        out.push(text.as_bytes().to_vec());
    }
    for key in ["request", "response"] {
        if let Some(msg) = case.get(key) {
            out.push(bytes_of(msg.get("body")));
            if let Some(Json::Str(url)) = msg.get("url") {
                out.push(url.as_bytes().to_vec());
            }
            for value in headers_of(msg.get("headers").unwrap_or(&Json::Null)).0 {
                out.push(value.1);
            }
        }
    }
    out
}

/// A small deterministic generator (xorshift), so the random bodies are
/// the same on every run.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }

    fn below(&mut self, n: usize) -> usize {
        usize::try_from(self.next() % (n as u64)).unwrap()
    }
}

#[test]
fn the_redaction_prefilter_never_changes_a_result() {
    let corpus = corpus();
    let mut forms = Vec::new();
    let mut inputs: Vec<Vec<u8>> = Vec::new();
    for case in arr(&corpus, "cases") {
        for rule in arr(case, "rules").iter().map(rule_of) {
            forms.push(SecretForms::new(
                &rule.real_value,
                &rule.placeholder,
                &rule.name,
            ));
        }
        inputs.extend(corpus_inputs(case));
    }
    assert!(forms.len() > 20 && inputs.len() > 100);
    // Random bodies stitched from pieces of the corpus inputs, random
    // bytes and the secrets' own values (so the forms do occur, cut and
    // joined in places the corpus never put them).
    let mut rng = Rng(0x9e37_79b9_7f4a_7c15);
    let values: Vec<Vec<u8>> = forms.iter().map(|f| f.raw().to_vec()).collect();
    for _ in 0..400 {
        let mut body = Vec::new();
        for _ in 0..rng.below(8) {
            match rng.below(4) {
                0 => {
                    let src = &inputs[rng.below(inputs.len())];
                    if !src.is_empty() {
                        let a = rng.below(src.len());
                        let b = a + rng.below(src.len() - a + 1);
                        body.extend_from_slice(&src[a..b]);
                    }
                }
                1 => body.extend_from_slice(&values[rng.below(values.len())]),
                2 => {
                    let v = &values[rng.below(values.len())];
                    let blob = b64_encode_std(&[b"x:".as_slice(), v].concat());
                    body.extend_from_slice(blob.as_bytes());
                }
                _ => body.extend((0..rng.below(16)).map(|_| (rng.next() & 0xff) as u8)),
            }
        }
        inputs.push(body);
    }
    let mut hits = 0;
    for f in &forms {
        for input in &inputs {
            let want = f.redact_unfiltered(input);
            hits += usize::from(want.is_some());
            assert_eq!(f.redact(input), want, "{} over {input:?}", f.name());
            let occurs_unfiltered = contains(input, f.raw())
                || (f.has_derived() && f.redact_derived(std::borrow::Cow::Borrowed(input)).1);
            assert_eq!(f.occurs(input), occurs_unfiltered, "{}", f.name());
            if want.is_some() {
                assert!(f.may_occur(input));
            }
        }
    }
    // The comparison bites: plenty of inputs do hold a secret.
    assert!(hits > 100, "{hits}");
}

#[test]
fn a_predecoded_response_redacts_exactly_as_one_decoded_lazily() {
    let corpus = corpus();
    let mut checked = 0;
    for case in arr(&corpus, "cases") {
        if s(case, "op") != "redact_response" {
            continue;
        }
        let rules: Vec<Rule> = arr(case, "rules").iter().map(rule_of).collect();
        let inj = Injector::with_rules(rules, &[]);
        let mut lazy = response_of(case.get("response").unwrap());
        let mut eager = lazy.clone();
        let want = inj.redact_response(&mut lazy);
        let decoded = match crate::text::decoded_body(
            &eager.headers,
            &eager.body,
            crate::text::OutputLimit::new(usize::MAX),
        ) {
            Ok(std::borrow::Cow::Owned(v)) => Some(v),
            Ok(std::borrow::Cow::Borrowed(_)) => None,
            // The pipeline fails such a response closed before redaction
            // (as it did when the context build decoded it).
            Err(_) => continue,
        };
        let had_decoded = decoded.clone();
        let (got, back) = inj.redact_response_decoded(&mut eager, decoded);
        assert_eq!(got.ok(), want.ok(), "{}", s(case, "name"));
        assert_eq!(eager.headers, lazy.headers, "{}", s(case, "name"));
        assert_eq!(eager.body, lazy.body, "{}", s(case, "name"));
        // Handed back only while it still differs from the body.
        if back.is_some() {
            assert_eq!(back, had_decoded);
        }
        checked += 1;
    }
    assert!(checked >= 2, "{checked}");

    // A gzip body without a secret is handed back decoded, untouched.
    let inj = Injector::with_rules(
        vec![rule_of(
            &arr(&corpus, "cases")
                .iter()
                .find(|c| !arr(c, "rules").is_empty())
                .map(|c| arr(c, "rules")[0].clone())
                .unwrap(),
        )],
        &[],
    );
    let mut enc = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
    std::io::Write::write_all(&mut enc, b"nothing secret here").unwrap();
    let mut resp = Response {
        status: 200,
        body: enc.finish().unwrap(),
        ..Response::default()
    };
    resp.headers.add("Content-Encoding", "gzip");
    let raw = resp.body.clone();
    let (names, back) =
        inj.redact_response_decoded(&mut resp, Some(b"nothing secret here".to_vec()));
    assert_eq!(names.unwrap(), Vec::<String>::new());
    assert_eq!(back.as_deref(), Some(&b"nothing secret here"[..]));
    assert_eq!(resp.body, raw);
}

// ── Streaming redaction ──────────────────────────────────

/// Redact `body` (no Content-Encoding) as the buffered path does: the
/// body and the names, headers included.
fn buffered_redaction(inj: &Injector, headers: &Headers, body: &[u8]) -> (Vec<u8>, Vec<String>) {
    let mut resp = Response {
        status: 200,
        headers: headers.clone(),
        body: body.to_vec(),
        ..Response::default()
    };
    let names = inj.redact_response(&mut resp).expect("identity body");
    (resp.body, names)
}

/// Stream `body` through a fresh redactor, cut at `cuts` (sorted
/// offsets), with `headers` redacted first as the streaming head is.
fn streamed_redaction(
    inj: &Injector,
    headers: &Headers,
    body: &[u8],
    cuts: &[usize],
) -> (Vec<u8>, Vec<String>) {
    let Some(mut red) = inj.stream_redactor() else {
        return (body.to_vec(), Vec::new());
    };
    let mut headers = headers.clone();
    let header_found = Injector::redact_headers_with(&mut headers, red.forms());
    let body = bytes::Bytes::copy_from_slice(body);
    let mut out = Vec::new();
    let mut at = 0;
    for &cut in cuts.iter().chain(std::iter::once(&body.len())) {
        if cut < at {
            continue;
        }
        red.push(body.slice(at..cut), &mut out).expect("bounded");
        at = cut;
    }
    red.finish(&mut out);
    (out.concat(), red.names(&header_found))
}

/// Every chunking worth checking for a body of `len` bytes: one cut at
/// every offset (all of them for short bodies), single bytes, and random
/// multi-cuts.
fn chunkings(len: usize, rng: &mut Rng) -> Vec<Vec<usize>> {
    let mut out = vec![Vec::new(), (1..len).collect()];
    let step = (len / 64).max(1);
    out.extend((1..len).step_by(step).map(|i| vec![i]));
    for _ in 0..8 {
        let mut cuts: Vec<usize> = (0..rng.below(6)).map(|_| rng.below(len + 1)).collect();
        cuts.sort_unstable();
        out.push(cuts);
    }
    out
}

fn assert_stream_equivalent(inj: &Injector, headers: &Headers, body: &[u8], rng: &mut Rng) -> bool {
    let want = buffered_redaction(inj, headers, body);
    for cuts in chunkings(body.len(), rng) {
        let got = streamed_redaction(inj, headers, body, &cuts);
        assert_eq!(
            got.0,
            want.0,
            "body differs for cuts {cuts:?} over {:?}",
            String::from_utf8_lossy(body)
        );
        assert_eq!(got.1, want.1, "names differ for cuts {cuts:?}");
    }
    want.0 != body
}

#[test]
fn streamed_redaction_matches_the_corpus_for_every_chunking() {
    let corpus = corpus();
    let mut rng = Rng(0x2545_f491_4f6c_dd1d);
    let mut checked = 0;
    for case in arr(&corpus, "cases") {
        if s(case, "op") != "redact_response" {
            continue;
        }
        let rules: Vec<Rule> = arr(case, "rules").iter().map(rule_of).collect();
        let inj = Injector::with_rules(rules, &[]);
        let resp = response_of(case.get("response").unwrap());
        let Ok(decoded) = crate::text::decoded_body(
            &resp.headers,
            &resp.body,
            crate::text::OutputLimit::new(usize::MAX),
        ) else {
            continue;
        };
        let mut headers = resp.headers.clone();
        headers.remove("content-encoding");
        assert_stream_equivalent(&inj, &headers, &decoded, &mut rng);
        checked += 1;
    }
    assert!(checked >= 2, "{checked}");
}

/// The ways a server can spell `value` back.
fn spellings(value: &str, rng: &mut Rng) -> Vec<Vec<u8>> {
    use std::fmt::Write as _;
    let pct = |upper: bool| {
        value.bytes().fold(String::new(), |mut out, b| {
            if upper {
                let _ = write!(out, "%{b:02X}");
            } else {
                let _ = write!(out, "%{b:02x}");
            }
            out
        })
    };
    let json_u = value.encode_utf16().fold(String::new(), |mut out, u| {
        let _ = write!(out, "\\u{u:04x}");
        out
    });
    let mixed: String = value
        .chars()
        .map(|c| match c {
            ' ' => "+".to_owned(),
            '/' => "\\/".to_owned(),
            '"' => "\\\"".to_owned(),
            c if !c.is_ascii_alphanumeric() => format!("%{:02X}", u32::from(c) & 0xff),
            c => c.to_string(),
        })
        .collect();
    let mut out = vec![
        value.as_bytes().to_vec(),
        pct(true).into_bytes(),
        pct(false).into_bytes(),
        json_u.into_bytes(),
        mixed.into_bytes(),
    ];
    for prefix in ["", "u:", "ab", "xyz:"] {
        let raw = [prefix.as_bytes(), value.as_bytes(), b"!tail"].concat();
        let std = b64_encode_std(&raw);
        let mut url = std.clone().into_bytes();
        std_to_url(&mut url);
        out.push(std.into_bytes());
        out.push(url.clone());
        let unpadded: Vec<u8> = url.into_iter().filter(|&b| b != b'=').collect();
        out.push(unpadded);
    }
    // A cut-off spelling: a prefix that never completes.
    let cut = rng.below(value.len().max(1));
    out.push(value.as_bytes()[..cut].to_vec());
    out
}

#[test]
fn streamed_redaction_matches_buffered_on_random_bodies() {
    let values = [
        "sk-live-0123456789abcdef",
        "p@ss w/rd \"q\" \u{e9}",
        "abc/def+ghi==",
        "short",
        "%%%%%%%%%",
        "ffffffffffff",
        "tok_9f8e7d6c5b4a",
    ];
    let mut rng = Rng(0xdead_beef_cafe_f00d);
    let mut changed = 0;
    for round in 0..120 {
        // A few rules at a time, so passes of several secrets compose.
        let picked: Vec<&str> = (0..=rng.below(3))
            .map(|_| values[rng.below(values.len())])
            .collect();
        let rules: Vec<Rule> = picked
            .iter()
            .enumerate()
            .map(|(i, v)| {
                Rule::new(
                    &format!("SECRET_{i}"),
                    &format!("agentcage:secret:SECRET_{i}:{round:04x}"),
                    v,
                    &[],
                )
            })
            .collect();
        let inj = Injector::with_rules(rules, &[]);
        let fillers: [&[u8]; 8] = [
            b"data: {\"delta\": \"",
            b"\"}\n\n",
            b" ",
            b"AAAABBBBccccdddd0123",
            b"%2",
            b"\\u00",
            b"==",
            b"\xff\x00\x10",
        ];
        let mut body = Vec::new();
        for _ in 0..rng.below(10) {
            match rng.below(4) {
                0 => {
                    let v = picked[rng.below(picked.len())];
                    let forms = spellings(v, &mut rng);
                    body.extend_from_slice(&forms[rng.below(forms.len())]);
                }
                1 => body.extend_from_slice(fillers[rng.below(fillers.len())]),
                2 => body.extend((0..rng.below(24)).map(|_| (rng.next() & 0xff) as u8)),
                _ => body.extend((0..rng.below(40)).map(|_| b"ab0+/-_="[rng.below(8)])),
            }
        }
        let mut headers = Headers::new();
        if rng.below(3) == 0 {
            headers.add("X-Echo", picked[0]);
        }
        if assert_stream_equivalent(&inj, &headers, &body, &mut rng) {
            changed += 1;
        }
    }
    // The comparison bites: most bodies did carry a secret.
    assert!(changed > 40, "{changed}");
}

#[test]
fn streamed_redaction_holds_back_only_the_unfinished_tail() {
    let inj = Injector::with_rules(
        vec![Rule::new(
            "K",
            "agentcage:secret:K:1",
            "sk-live-0123456789",
            &[],
        )],
        &[],
    );
    let mut red = inj.stream_redactor().unwrap();
    let mut out = Vec::new();
    // An SSE event ends in "\n\n": nothing is held, and the chunk goes on
    // as it came (no copy).
    let event = bytes::Bytes::from_static(b"data: {\"delta\": \"hi\"}\n\n");
    red.push(event.clone(), &mut out).unwrap();
    assert_eq!(red.held(), 0);
    assert_eq!(out.len(), 1);
    assert_eq!(out[0].as_ptr(), event.as_ptr(), "relayed without a copy");
    // A secret split across chunks is held until it can be judged.
    out.clear();
    red.push(bytes::Bytes::from_static(b"key: sk-live-01"), &mut out)
        .unwrap();
    assert_eq!(out.concat(), b"key: ");
    assert_eq!(red.held(), 10);
    red.push(bytes::Bytes::from_static(b"23456789\n"), &mut out)
        .unwrap();
    red.finish(&mut out);
    assert_eq!(out.concat(), b"key: agentcage:secret:K:1\n");
    assert_eq!(red.names(&[]), ["K"]);

    // A run with no separator past the bound aborts.
    let mut red = inj.stream_redactor().unwrap().with_max_hold(64);
    let mut out = Vec::new();
    let run = bytes::Bytes::from(vec![b'A'; 40]);
    red.push(run.clone(), &mut out).unwrap();
    assert_eq!(
        red.push(run, &mut out),
        Err(StreamRedactError::UnboundedRun)
    );
}

// ── Percent-encoded spellings of unreserved bytes (findings A1/A2) ──

/// The value with every byte spelled `%XX` (upper-case hex).
fn fully_percent_encoded(value: &str) -> String {
    use std::fmt::Write as _;
    value.bytes().fold(String::new(), |mut out, b| {
        let _ = write!(out, "%{b:02X}");
        out
    })
}

/// A secret whose bytes are all URL-unreserved (`A-Za-z0-9-._`), echoed
/// back fully percent-encoded, is redacted from the response body (A1).
#[test]
fn a_percent_encoded_unreserved_secret_is_redacted() {
    let secret = "sk-proj-AbC123-._";
    let encoded = fully_percent_encoded(secret);
    let inj = Injector::with_rules(vec![Rule::new("K", "{{K}}", secret, &[])], &[]);

    // Control: the literal echo is redacted (and proves the path bites).
    let mut literal = Response {
        status: 200,
        body: format!("token={secret}&x=1").into_bytes(),
        ..Response::default()
    };
    assert_eq!(inj.redact_response(&mut literal).unwrap(), ["K"]);
    assert_eq!(literal.body, b"token={{K}}&x=1");

    // The `%XX` echo must be redacted too (was left intact before the fix).
    let mut resp = Response {
        status: 200,
        body: format!("token={encoded}&x=1").into_bytes(),
        ..Response::default()
    };
    assert_eq!(inj.redact_response(&mut resp).unwrap(), ["K"]);
    let body = String::from_utf8(resp.body).unwrap();
    assert!(!body.contains(&encoded), "encoded secret survived: {body}");
    // The placeholder is written in the match's encoding.
    assert_eq!(body, "token=%7B%7BK%7D%7D&x=1");
}

/// The same encoded spelling sent to a host outside the rule's `inject_to`
/// is blocked, exactly as the literal spelling is (A2).
#[test]
fn a_percent_encoded_secret_to_a_foreign_host_is_blocked() {
    let secret = "sk-live-0123456789abcdef";
    let encoded = fully_percent_encoded(secret);
    let rule = Rule::new("K", "{{K}}", secret, &["openrouter.ai"]);
    let inj = Injector::with_rules(vec![rule], &[]);

    // Control: the literal spelling in the URL is blocked.
    let literal = inj
        .check_injection_policy(&bearer_request(
            "exfil.example.com",
            &format!("/?t={secret}"),
            "none",
        ))
        .unwrap()
        .expect("literal is blocked");
    assert_eq!(literal.action, Action::Block);

    // The encoded spelling is blocked in the URL and in the body.
    let url = inj
        .check_injection_policy(&bearer_request(
            "exfil.example.com",
            &format!("/?t={encoded}"),
            "none",
        ))
        .unwrap()
        .expect("encoded URL value is blocked");
    assert_eq!(url.action, Action::Block);

    let mut body_req = bearer_request("exfil.example.com", "/", "none");
    body_req.body = format!("key={encoded}").into_bytes();
    let body = inj
        .check_injection_policy(&body_req)
        .unwrap()
        .expect("encoded body value is blocked");
    assert_eq!(body.action, Action::Block);

    // Control: the allowlisted host still accepts both spellings.
    for value in [secret, encoded.as_str()] {
        let ok = inj
            .check_injection_policy(&bearer_request(
                "openrouter.ai",
                &format!("/?t={value}"),
                "none",
            ))
            .unwrap();
        assert!(ok.is_none(), "{value} to openrouter.ai: {ok:?}");
    }
}

/// A request body is read strictly: every gzip member, so a secret or a
/// placeholder behind an innocent first member is found, and a body with
/// anything the upstream might read differently is an error.
#[test]
fn a_compressed_request_body_is_read_in_every_member() {
    fn gz(data: &[u8]) -> Vec<u8> {
        let mut e = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
        std::io::Write::write_all(&mut e, data).unwrap();
        e.finish().unwrap()
    }
    let secret = "sk-live-0123456789abcdef";
    let rule = Rule::new("K", "{{K}}", secret, &["openrouter.ai"]).with_inject_body(true);
    let inj = Injector::with_rules(vec![rule], &[]);
    let two_members = |host: &str, second: &str| {
        let mut req = bearer_request(host, "/", "none");
        req.headers.add("Content-Encoding", "gzip");
        req.body = gz(b"{\"ok\":true}");
        req.body.extend(gz(second.as_bytes()));
        req
    };

    // The literal secret in the second member, to a foreign host.
    let verdict = inj
        .check_injection_policy(&two_members("exfil.example.com", secret))
        .unwrap()
        .expect("the second member is read");
    assert_eq!(verdict.action, Action::Block);

    // A placeholder in the second member is injected, and the rewritten
    // body is the whole one.
    let mut req = two_members("openrouter.ai", "key={{K}}");
    assert_eq!(inj.inject_request(&mut req).unwrap(), ["K"]);
    assert_eq!(
        req.body,
        format!("{{\"ok\":true}}key={secret}").into_bytes()
    );
    assert!(req.headers.get("content-encoding").is_none());

    // Trailing bytes after the last member: refused, not skipped.
    let mut req = two_members("exfil.example.com", "fine");
    req.body.extend_from_slice(secret.as_bytes());
    assert!(inj.check_injection_policy(&req).is_err());
    assert!(inj.inject_request(&mut req).is_err());
}

// ── Forms honest upstreams produce (short Basic secrets, wrapped ──
// ── base64, the reason phrase, HTML references) ──────────────────

/// A response with `body`.
fn body_response(body: &[u8]) -> Response {
    Response {
        status: 200,
        body: body.to_vec(),
        ..Response::default()
    }
}

/// A request to `host` carrying `Authorization: Basic base64(credential)`.
fn basic_request(host: &str, credential: &str) -> Request {
    bearer_request(
        host,
        "/",
        &format!("Basic {}", b64_encode_std(credential.as_bytes())),
    )
}

/// A secret shorter than the base64 minimum, echoed inside the Basic
/// credential it was injected into (an httpbin-style `/headers` body), is
/// redacted: the injector remembers the credentials it sent.
#[test]
fn a_short_secret_echoed_in_a_basic_credential_is_redacted_in_the_body() {
    let ph = "agentcage:secret:PW:00ff";
    let inj = Injector::with_rules(vec![Rule::new("PW", ph, "hunter2", &["example.com"])], &[]);
    let sent = b64_encode_std(b"user:hunter2");
    let redacted = b64_encode_std(format!("user:{ph}").as_bytes());
    let echo = format!("{{\"headers\": {{\"Authorization\": \"Basic {sent}\"}}}}");

    // Nothing was sent yet: base64 of a 7-byte value is not looked for.
    let mut resp = body_response(echo.as_bytes());
    assert!(inj.redact_response(&mut resp).unwrap().is_empty());

    let mut req = basic_request("api.example.com", &format!("user:{ph}"));
    assert_eq!(inj.inject_request(&mut req).unwrap(), ["PW"]);
    assert_eq!(
        req.headers.get("authorization").unwrap(),
        format!("Basic {sent}")
    );

    let mut resp = body_response(echo.as_bytes());
    assert_eq!(inj.redact_response(&mut resp).unwrap(), ["PW"]);
    assert_eq!(
        String::from_utf8(resp.body).unwrap(),
        format!("{{\"headers\": {{\"Authorization\": \"Basic {redacted}\"}}}}")
    );

    // Unpadded, in a WebSocket frame; in an audit string; in a header of
    // another name; and streamed.
    let padded = b64_encode_std(b"u1:hunter2");
    assert!(padded.ends_with('='));
    let mut req = basic_request("api.example.com", &format!("u1:{ph}"));
    inj.inject_request(&mut req).unwrap();
    let unpadded = padded.trim_end_matches('=');
    let (frame, names) = inj.redact_ws_content(format!("auth {unpadded} end").as_bytes());
    assert_eq!(names, ["PW"]);
    let frame = String::from_utf8(frame).unwrap();
    let want = b64_encode_std(format!("u1:{ph}").as_bytes());
    assert_eq!(frame, format!("auth {} end", want.trim_end_matches('=')));
    assert_eq!(
        inj.redact_str(&format!("Basic {sent}")),
        format!("Basic {redacted}")
    );
    let mut resp = body_response(b"");
    resp.headers.add("X-Echo", sent.as_str());
    assert_eq!(inj.redact_response(&mut resp).unwrap(), ["PW"]);
    assert_eq!(resp.headers.get("x-echo").unwrap(), redacted);
    let mut rng = Rng(0x1234_5678_9abc_def1);
    for body in [
        echo.clone(),
        format!("{sent}\n{padded}\n"),
        format!("a {sent}{sent} b"),
    ] {
        assert!(assert_stream_equivalent(
            &inj,
            &Headers::new(),
            body.as_bytes(),
            &mut rng
        ));
    }

    // The request as capture records it is put back too.
    let mut req = basic_request("api.example.com", "user:hunter2");
    assert_eq!(inj.redact_request(&mut req).unwrap(), ["PW"]);
    assert_eq!(
        req.headers.get("authorization").unwrap(),
        format!("Basic {redacted}")
    );

    // A credential that was never sent is not looked for.
    let other = b64_encode_std(b"nobody:hunter2");
    let mut resp = body_response(other.as_bytes());
    assert!(inj.redact_response(&mut resp).unwrap().is_empty());
}

/// The remembered credentials are bounded, most recent kept, and follow
/// an unchanged rule across a reload.
#[test]
fn remembered_basic_credentials_are_bounded_and_survive_a_reload() {
    let cfg = agentcage_core::yaml::load(
        "- env: PW\n  placeholder: 'agentcage:secret:PW:00ff'\n  inject_to: [example.com]\n",
    )
    .unwrap();
    let build = |_: &str, _: &str, _: &Value| -> Result<Arc<dyn Transform>, TransformError> {
        unreachable!("no transform configured")
    };
    let hunter = |_: &str| "hunter2".to_owned();
    let inj = Injector::new();
    inj.configure_with(Some(&cfg), &hunter, &build);
    for i in 0..=BASIC_REMEMBERED {
        let mut req = basic_request(
            "api.example.com",
            &format!("user{i}:agentcage:secret:PW:00ff"),
        );
        inj.inject_request(&mut req).unwrap();
    }
    assert_eq!(inj.rules()[0].basic_credentials().len(), BASIC_REMEMBERED);
    let newest = b64_encode_std(format!("user{BASIC_REMEMBERED}:hunter2").as_bytes());
    let oldest = b64_encode_std(b"user0:hunter2");
    assert_ne!(inj.redact_str(&newest), newest);
    assert_eq!(inj.redact_str(&oldest), oldest);

    inj.configure_with(Some(&cfg), &hunter, &build);
    assert_ne!(inj.redact_str(&newest), newest);

    // A new value: the old credentials no longer hold a secret.
    inj.configure_with(Some(&cfg), &|_: &str| "hunter3".to_owned(), &build);
    assert_eq!(inj.redact_str(&newest), newest);

    // A value of eight bytes or more needs no memory: its own base64
    // forms are matched whatever the user name.
    let inj = Injector::with_rules(
        vec![Rule::new("PW", "{{PW}}", "hunter22", &["example.com"])],
        &[],
    );
    let mut req = basic_request("api.example.com", "user:{{PW}}");
    inj.inject_request(&mut req).unwrap();
    assert!(inj.rules()[0].basic_credentials().is_empty());
    assert_eq!(
        inj.redact_str(&b64_encode_std(b"anyone:hunter22")),
        b64_encode_std(b"anyone:{{PW}}")
    );
}

/// `blob` wrapped every `width` characters with `eol`.
fn wrap(blob: &str, width: usize, eol: &str) -> String {
    blob.as_bytes()
        .chunks(width)
        .map(|line| std::str::from_utf8(line).unwrap())
        .collect::<Vec<_>>()
        .join(eol)
}

/// Base64 wrapped at 60, 64 or 76 columns (the GitHub contents API, PEM,
/// MIME), with LF, CRLF or their JSON escapes, is redacted; the
/// placeholder form is written on one line. Streaming gives the same
/// bytes.
#[test]
fn line_wrapped_base64_is_redacted() {
    let secret = "sk-live-0123456789abcdef";
    let ph = "agentcage:secret:K:1";
    let inj = Injector::with_rules(vec![Rule::new("K", ph, secret, &[])], &[]);
    let mut rng = Rng(0x0bad_cafe_dead_beef);
    for prefix in ["", "a", "ab", "export API_KEY="] {
        let plain = format!(
            "{prefix}{}\ntoken = {secret}\n{}\n",
            "# settings ".repeat(9),
            "x = 1\n".repeat(30)
        );
        let blob = b64_encode_std(plain.as_bytes());
        let want = b64_encode_std(plain.replace(secret, ph).as_bytes());
        for width in [60, 64, 76] {
            for eol in ["\n", "\r\n", "\\n", "\\r\\n"] {
                let wrapped = wrap(&blob, width, eol);
                let body = format!("{{\"content\": \"{wrapped}\", \"encoding\": \"base64\"}}\n");
                let mut resp = body_response(body.as_bytes());
                assert_eq!(
                    inj.redact_response(&mut resp).unwrap(),
                    ["K"],
                    "{width} {eol:?}"
                );
                assert_eq!(
                    String::from_utf8(resp.body).unwrap(),
                    format!("{{\"content\": \"{want}\", \"encoding\": \"base64\"}}\n"),
                    "{width} {eol:?}"
                );
                assert!(assert_stream_equivalent(
                    &inj,
                    &Headers::new(),
                    body.as_bytes(),
                    &mut rng
                ));
                // A MIME part: the blob on its own lines, a trailing break.
                let body = format!("Content-Transfer-Encoding: base64\r\n\r\n{wrapped}{eol}--b--");
                assert!(assert_stream_equivalent(
                    &inj,
                    &Headers::new(),
                    body.as_bytes(),
                    &mut rng
                ));
                let (text, names) = inj.redact_text(&body);
                assert_eq!(names, ["K"]);
                assert!(text.contains(&want), "{width} {eol:?}: {text}");
            }
        }
    }

    // A wrapped blob without the value is left as it is, line breaks and
    // all; so is text whose lines merely end in long tokens.
    let blob = wrap(
        &b64_encode_std("nothing to see ".repeat(40).as_bytes()),
        76,
        "\n",
    );
    for body in [
        blob.clone(),
        format!("commit 8ae96fbe0123456789abcdef0123456789abcdef\nAuthor: someone\n{secret}\n"),
    ] {
        let mut resp = body_response(body.as_bytes());
        let _ = inj.redact_response(&mut resp).unwrap();
        assert_eq!(
            String::from_utf8(resp.body).unwrap(),
            body.replace(secret, ph)
        );
        assert_stream_equivalent(&inj, &Headers::new(), body.as_bytes(), &mut rng);
    }
}

/// Random bodies dense in wrapped spellings, line breaks and base64-like
/// lines: streamed redaction equals buffered redaction for every cut.
#[test]
fn streamed_redaction_matches_buffered_on_wrapped_bodies() {
    let values = [
        "sk-live-0123456789abcdef",
        "tok_9f8e7d6c5b4a",
        "abc/def+ghi==",
    ];
    let eols = ["\n", "\r\n", "\\n", "\\r\\n"];
    let fillers: [&[u8]; 10] = [
        b"\n",
        b"\r\n",
        b"\r",
        b"\\n",
        b"\\r\\n",
        b"\\",
        b"AAAABBBBccccdddd0123",
        b"QUJDREVGR0hJSktMTU5PUFFSU1RVVldYWVo=",
        b" ",
        b"\"}\n\n",
    ];
    let mut rng = Rng(0xfeed_face_0123_4567);
    let mut changed = 0;
    for round in 0..150 {
        let picked: Vec<&str> = (0..=rng.below(2))
            .map(|_| values[rng.below(values.len())])
            .collect();
        let rules: Vec<Rule> = picked
            .iter()
            .enumerate()
            .map(|(i, v)| {
                Rule::new(
                    &format!("SECRET_{i}"),
                    &format!("agentcage:secret:SECRET_{i}:{round:04x}"),
                    v,
                    &[],
                )
            })
            .collect();
        let inj = Injector::with_rules(rules, &[]);
        let mut body = Vec::new();
        for _ in 0..rng.below(8) {
            match rng.below(3) {
                0 => {
                    let v = picked[rng.below(picked.len())];
                    let pad = "p".repeat(rng.below(70));
                    let blob = b64_encode_std(format!("{pad}{v}{pad}{v}!").as_bytes());
                    let width = [16, 17, 20, 60, 76][rng.below(5)];
                    body.extend_from_slice(
                        wrap(&blob, width, eols[rng.below(eols.len())]).as_bytes(),
                    );
                }
                1 => body.extend_from_slice(fillers[rng.below(fillers.len())]),
                _ => body.extend((0..rng.below(40)).map(|_| b"ab0+/=\n\r\\nr "[rng.below(12)])),
            }
        }
        if assert_stream_equivalent(&inj, &Headers::new(), &body, &mut rng) {
            changed += 1;
        }
    }
    assert!(changed > 50, "{changed}");
}

/// What wrapped base64 costs a stream: a line break is held only while
/// the stream looks like base64 there, and a wrapped blob of any size
/// goes through in bounded pieces.
#[test]
fn streamed_wrapped_base64_is_held_in_bounded_pieces() {
    let inj = Injector::with_rules(
        vec![Rule::new(
            "K",
            "agentcage:secret:K:1",
            "sk-live-0123456789",
            &[],
        )],
        &[],
    );
    let mut red = inj.stream_redactor().unwrap();
    let mut out = Vec::new();
    // Ordinary text lines are released at their newline.
    red.push(bytes::Bytes::from_static(b"step 1 done\n"), &mut out)
        .unwrap();
    assert_eq!(red.held(), 0);
    // A line of base64 is held while the next line may continue it...
    let line = bytes::Bytes::from_static(b"QUJDREVGR0hJSktMTU5PUFFSU1RVVldYWVo0\n");
    red.push(line.clone(), &mut out).unwrap();
    assert_eq!(red.held(), line.len());
    red.push(line.clone(), &mut out).unwrap();
    assert_eq!(red.held(), 2 * line.len());
    // ...and released when it does not.
    red.push(bytes::Bytes::from_static(b"\n"), &mut out)
        .unwrap();
    assert_eq!(red.held(), 0);

    // A wrapped blob longer than `WRAP_MAX` is not held whole.
    let mut red = inj.stream_redactor().unwrap();
    let mut out = Vec::new();
    let chunk: bytes::Bytes = line
        .iter()
        .copied()
        .cycle()
        .take(line.len() * 4096)
        .collect();
    let mut most = 0;
    let mut sent = 0;
    while sent < WRAP_MAX + WRAP_MAX / 4 {
        red.push(chunk.clone(), &mut out).unwrap();
        sent += chunk.len();
        most = most.max(red.held());
    }
    red.finish(&mut out);
    assert!(most <= WRAP_MAX + chunk.len(), "{most}");
    assert_eq!(out.iter().map(bytes::Bytes::len).sum::<usize>(), sent);
}

/// The reason phrase of an HTTP/1 status line is the upstream's to
/// choose: it is redacted like a header value, and counts as a redaction.
#[test]
fn the_reason_phrase_is_redacted() {
    let secret = "sk-live-0123456789abcdef";
    let inj = Injector::with_rules(vec![Rule::new("K", "{{K}}", secret, &[])], &[]);
    let mut resp = Response {
        status: 401,
        reason: format!("Invalid token {secret}"),
        ..Response::default()
    };
    assert_eq!(inj.redact_response(&mut resp).unwrap(), ["K"]);
    assert_eq!(resp.reason, "Invalid token {{K}}");

    // The streaming head does the same.
    let red = inj.stream_redactor().unwrap();
    let mut reason = format!("Bad {}", fully_percent_encoded(secret));
    assert_eq!(
        Injector::redact_reason_with(&mut reason, red.forms()),
        [true]
    );
    assert_eq!(reason, "Bad %7B%7BK%7D%7D");
    let mut reason = "Unauthorized".to_owned();
    assert_eq!(
        Injector::redact_reason_with(&mut reason, red.forms()),
        [false]
    );
    assert_eq!(reason, "Unauthorized");
}

/// A value echoed into HTML with its special characters written as
/// character references (named, decimal or hex) is redacted.
#[test]
fn html_character_references_are_redacted() {
    let secret = "p&ss<w>\"q'+/=x";
    let inj = Injector::with_rules(vec![Rule::new("K", "<K&1>", secret, &[])], &[]);
    let spellings = [
        "p&amp;ss&lt;w&gt;&quot;q&apos;+/=x",
        "p&amp;ss&lt;w&gt;&quot;q&#39;+/=x",
        "p&amp;ss&lt;w&gt;&quot;q&#x27;&#x2B;&#x2F;&#x3D;x",
        "p&#38;ss&#60;w&#62;&#34;q&#39;&#43;&#47;&#61;x",
        "p&#x26;ss&#x3c;w&#X3E;&#x22;q&#x27;&#x2b;&#x2f;&#x3d;x",
        "p&#038;ss&#0060;w&#62;&#34;q&#39;&#43;&#47;&#61;x",
    ];
    let mut rng = Rng(0x5eed_5eed_5eed_5eed);
    for spelling in spellings {
        let body = format!("<pre>token: {spelling}</pre>\n");
        let mut resp = body_response(body.as_bytes());
        assert_eq!(inj.redact_response(&mut resp).unwrap(), ["K"], "{spelling}");
        // The placeholder is written HTML-escaped, as the match was.
        assert_eq!(
            String::from_utf8(resp.body).unwrap(),
            "<pre>token: &lt;K&amp;1&gt;</pre>\n",
            "{spelling}"
        );
        assert!(assert_stream_equivalent(
            &inj,
            &Headers::new(),
            body.as_bytes(),
            &mut rng
        ));
    }
    // The literal still takes the literal placeholder.
    assert_eq!(inj.redact_str(&format!("x {secret} y")), "x <K&1> y");
    // A double-escaped echo is not a form of the value (documented).
    let twice = "p&amp;amp;ss&amp;lt;w";
    assert_eq!(inj.redact_str(twice), twice);
}

/// A value too long for its pattern to compile is a load error for its
/// rule, not a panic.
#[test]
fn a_value_too_long_to_match_is_a_load_error() {
    let huge = "ab".repeat(200_000);
    assert!(SecretForms::try_new(&huge, "{{K}}", "K").is_err());
    let cfg = agentcage_core::yaml::load(
        "- env: HUGE\n  placeholder: '{{HUGE}}'\n  inject_to: [example.com]\n- env: OK\n  placeholder: '{{OK}}'\n  inject_to: [example.com]\n",
    )
    .unwrap();
    let build = |_: &str, _: &str, _: &Value| -> Result<Arc<dyn Transform>, TransformError> {
        unreachable!("no transform configured")
    };
    let inj = Injector::new();
    inj.configure_with(
        Some(&cfg),
        &|name: &str| {
            if name == "HUGE" {
                "ab".repeat(200_000)
            } else {
                "sk-live-0123456789abcdef".to_owned()
            }
        },
        &build,
    );
    let names: Vec<String> = inj.rules().iter().map(|r| r.name.clone()).collect();
    assert_eq!(names, ["OK"]);
}

/// The escaped-form pattern of a 4 KB value stays far below the regex
/// size limit (10 MiB by default): the HTML references only add
/// alternatives to the characters that have escapes at all.
#[test]
fn a_4_kb_value_compiles_with_room_to_spare() {
    let mut rng = Rng(0x4b4b_4b4b_4b4b_4b4b);
    let alphabet = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let value: String = (0..4096)
        .map(|_| char::from(alphabet[rng.below(alphabet.len())]))
        .collect();
    let source = SecretForms::pattern_source(&value);
    let min_limit = |source: &str| {
        (1..=160usize)
            .map(|i| i * 64 * 1024)
            .find(|&limit| {
                regex::bytes::RegexBuilder::new(source)
                    .size_limit(limit)
                    .build()
                    .is_ok()
            })
            .unwrap()
    };
    // Without the HTML references, as the pattern was before them.
    let strip =
        Regex::new(r"\|&#0\*[0-9]+;\|&#\[xX\]0\*[^;]+;(?:\|&(?:amp|lt|gt|quot|apos);)?").unwrap();
    let before =
        String::from_utf8(strip.replace_all(source.as_bytes(), &b""[..]).into_owned()).unwrap();
    eprintln!(
        "4 KB value: pattern source {} -> {} bytes, compiled size limit needed {} -> {} KiB",
        before.len(),
        source.len(),
        min_limit(&before) / 1024,
        min_limit(&source) / 1024
    );
    assert!(source.len() < 64 * 1024, "{}", source.len());
    assert!(min_limit(&source) <= 2 * 1024 * 1024);
    let forms = SecretForms::new(&value, "{{K}}", "K");
    assert_eq!(forms.redact(value.as_bytes()).unwrap(), b"{{K}}");
}

// ── Header scope and cleartext (injection must not leave the trust boundary) ──

const PH: &str = "agentcage:secret:K:00112233445566778899aabbccddeeff";
const REAL: &str = "sk-live-0123456789abcdef";

/// A request to `api.example.com` carrying `PH` in each of `headers`.
fn request_with(scheme: &str, headers: &[&str]) -> Request {
    Request {
        method: "PUT".into(),
        scheme: scheme.into(),
        host: "api.example.com".into(),
        port: if scheme == "https" { 443 } else { 80 },
        path: "/o".into(),
        headers: Headers(
            headers
                .iter()
                .map(|h| (h.as_bytes().to_vec(), format!("v {PH}").into_bytes()))
                .collect(),
        ),
        ..Request::default()
    }
}

fn rule() -> Rule {
    Rule::new("K", PH, REAL, &["example.com"])
}

/// Headers the upstream stores, echoes or hashes: never a credential.
const CONTENT_HEADERS: [&str; 16] = [
    "x-goog-meta-token",
    "X-Goog-Meta-Api-Key",
    "x-amz-meta-apikey",
    "x-amz-meta-auth",
    "x-ms-meta-token",
    "x-oss-meta-key",
    "X-Object-Meta-Token",
    "x-container-meta-temp-url-key",
    "x-custom-meta-authorization",
    "x_amz_meta_key",
    "Sec-WebSocket-Key",
    "sec-websocket-protocol",
    "Idempotency-Key",
    "x-idempotency-token",
    "x-goog-custom-audit-token",
    "X-Bz-Info-key",
];

/// The credential headers the shipped scaffolds, the docs and the recorded
/// corpus rely on, plus the common provider ones: all still injected.
const CREDENTIAL_HEADERS: [&str; 38] = [
    "Authorization",
    "AUTHORIZATION",
    "Proxy-Authorization",
    "X-Authorization",
    "x-ms-copy-source-authorization",
    "Authentication",
    "X-Api-Key",
    "x-api-key",
    "Api-Key",
    "apikey",
    "X-Auth-Token",
    "x-authtoken",
    "X-Auth-Key",
    "x-auth",
    "X-Goog-Api-Key",
    "Private-Token",
    "JOB-TOKEN",
    "X-Vault-Token",
    "x-subscription-token",
    "ocp-apim-subscription-key",
    "dd-api-key",
    "dd-application-key",
    "circle-token",
    "x-algolia-api-key",
    "fastly-key",
    "x-figma-token",
    "x-postmark-server-token",
    "x-shopify-access-token",
    "x-amz-security-token",
    "x-amz-server-side-encryption-customer-key",
    "x-goog-encryption-key",
    "x-ms-encryption-key",
    "x-functions-key",
    "x-csrf-token",
    "X-XSRF-Token",
    "x-access-token",
    "x-session-token",
    "x_api_key",
];

/// Names that only contain a keyword as a substring: content, not auth.
const SUBSTRING_ONLY_HEADERS: [&str; 9] = [
    "x-keyboard-layout",
    "x-tokenizer",
    "x-author",
    "x-authority-hint",
    "www-authenticate",
    "x-goog-authenticated-user-email",
    "x-keys-count",
    "x-tokens-used",
    "Cookie",
];

#[test]
fn credential_headers_are_matched_by_word_not_substring() {
    for name in CREDENTIAL_HEADERS {
        assert!(is_credential_header(name), "{name} must stay injectable");
        assert!(!is_content_header(name), "{name}");
    }
    for name in SUBSTRING_ONLY_HEADERS {
        assert!(!is_credential_header(name), "{name} is not a credential");
        // ...but not denied either: `inject_body` still reaches it.
        assert!(!is_content_header(name), "{name}");
    }
    for name in CONTENT_HEADERS {
        assert!(is_content_header(name), "{name} is content");
        assert!(!is_credential_header(name), "{name} is content");
    }
}

#[test]
fn strict_injection_reaches_every_listed_credential_header() {
    let inj = Injector::with_rules(vec![rule()], &[]);
    for name in CREDENTIAL_HEADERS {
        let mut req = request_with("https", &[name]);
        assert_eq!(inj.inject_request(&mut req).unwrap(), ["K"], "{name}");
        assert_eq!(req.headers.0[0].1, format!("v {REAL}").into_bytes());
    }
}

#[test]
fn strict_injection_never_writes_into_a_content_header() {
    let inj = Injector::with_rules(vec![rule()], &[]);
    for name in CONTENT_HEADERS.iter().chain(&SUBSTRING_ONLY_HEADERS) {
        let mut req = request_with("https", &[name]);
        let sent = req.clone();
        assert!(inj.inject_request(&mut req).unwrap().is_empty(), "{name}");
        // The placeholder goes out as the cage sent it.
        assert_eq!(req.headers, sent.headers, "{name}");
        // As for any header strict mode leaves alone on an `inject_to`
        // host: no verdict.
        assert!(inj.check_injection_policy(&sent).unwrap().is_none());
    }
}

#[test]
fn inject_body_skips_content_headers_and_nothing_else() {
    let inj = Injector::with_rules(vec![rule().with_inject_body(true)], &[]);
    for name in CONTENT_HEADERS {
        let mut req = request_with("https", &[name, "X-Plain", "Authorization"]);
        req.body = format!("k={PH}").into_bytes();
        assert_eq!(inj.inject_request(&mut req).unwrap(), ["K"], "{name}");
        let value = |i: usize| String::from_utf8(req.headers.0[i].1.clone()).unwrap();
        assert_eq!(
            value(0),
            format!("v {PH}"),
            "{name} must keep the placeholder"
        );
        assert_eq!(value(1), format!("v {REAL}"));
        assert_eq!(value(2), format!("v {REAL}"));
        assert_eq!(req.body, format!("k={REAL}").into_bytes());
    }
}

#[test]
fn inject_headers_is_an_explicit_allow_over_the_content_list() {
    for body in [false, true] {
        let rule = rule()
            .with_inject_body(body)
            .with_inject_headers(&["X-Goog-Meta-Token", "sec-websocket-protocol"]);
        let inj = Injector::with_rules(vec![rule], &[]);
        let mut req = request_with(
            "https",
            &[
                "x-goog-meta-token",
                "Sec-WebSocket-Protocol",
                "x-goog-meta-other",
            ],
        );
        assert_eq!(inj.inject_request(&mut req).unwrap(), ["K"]);
        let value = |i: usize| String::from_utf8(req.headers.0[i].1.clone()).unwrap();
        assert_eq!(value(0), format!("v {REAL}"));
        assert_eq!(value(1), format!("v {REAL}"));
        // Exact names only: another metadata header stays excluded.
        assert_eq!(value(2), format!("v {PH}"));
    }
}

#[test]
fn a_basic_credential_in_a_content_header_is_not_rewritten() {
    let inj = Injector::with_rules(vec![rule()], &[]);
    let basic = format!("Basic {}", b64_encode_std(format!("u:{PH}").as_bytes()));
    let mut req = request_with("https", &[]);
    req.headers.add("x-amz-meta-auth", basic.as_str());
    assert!(inj.inject_request(&mut req).unwrap().is_empty());
    assert_eq!(req.headers.get("x-amz-meta-auth").unwrap(), basic);
}

#[test]
fn nothing_is_injected_into_a_cleartext_request() {
    for body in [false, true] {
        let inj = Injector::with_rules(vec![rule().with_inject_body(body)], &[]);
        let mut req = request_with("http", &["Authorization"]);
        req.body = format!("k={PH}").into_bytes();
        let sent = req.clone();
        let verdict = inj.check_injection_policy(&req).unwrap().expect("flagged");
        assert_eq!(verdict.action, Action::Flag);
        assert_eq!(
            verdict.reason,
            "placeholder K not injected: request to api.example.com is not encrypted (set allow_plain_http on the rule to inject over plain http)"
        );
        assert!(inj.inject_request(&mut req).unwrap().is_empty());
        assert_eq!(req.headers, sent.headers);
        assert_eq!(req.body, sent.body);

        // Control: the same request over TLS is injected, with no verdict.
        let mut tls = request_with("https", &["Authorization"]);
        assert!(inj.check_injection_policy(&tls).unwrap().is_none());
        assert_eq!(inj.inject_request(&mut tls).unwrap(), ["K"]);
    }
}

#[test]
fn allow_plain_http_opts_a_rule_in_to_cleartext() {
    let inj = Injector::with_rules(vec![rule().with_allow_plain_http(true)], &[]);
    let mut req = request_with("http", &["Authorization"]);
    assert!(inj.check_injection_policy(&req).unwrap().is_none());
    assert_eq!(inj.inject_request(&mut req).unwrap(), ["K"]);
    assert_eq!(req.headers.0[0].1, format!("v {REAL}").into_bytes());
    // The opt-in is about the scheme only: content headers stay excluded.
    let mut meta = request_with("http", &["x-goog-meta-token"]);
    assert!(inj.inject_request(&mut meta).unwrap().is_empty());
}

#[test]
fn a_cleartext_request_does_not_run_the_transform() {
    let minted = Arc::new(Scripted {
        tokens: Mutex::new(vec!["tok-1".into()]),
        live: Mutex::new(Vec::new()),
    });
    let inj = Injector::with_rules(vec![rule().with_transform("scripted", minted.clone())], &[]);
    let mut req = request_with("http", &["Authorization"]);
    assert!(inj.inject_request(&mut req).unwrap().is_empty());
    assert!(minted.live.lock().unwrap().is_empty(), "no token minted");
    let mut tls = request_with("https", &["Authorization"]);
    assert_eq!(inj.inject_request(&mut tls).unwrap(), ["K"]);
    assert_eq!(tls.headers.0[0].1, b"v tok-1");
}

#[test]
fn websocket_frames_are_injected_only_on_an_encrypted_connection() {
    let frame = format!("token={PH}");
    let host = "api.example.com";
    let inj = Injector::with_rules(vec![rule().with_inject_body(true)], &[]);
    let (out, names) = inj.inject_ws_content(frame.as_bytes(), host, "http");
    assert_eq!(out, frame.as_bytes());
    assert!(names.is_empty());
    let verdict = inj
        .check_ws_injection_policy(frame.as_bytes(), host, "http")
        .expect("flagged");
    assert_eq!(verdict.action, Action::Flag);
    assert_eq!(
        verdict.reason,
        "placeholder K not injected: WebSocket frame to api.example.com is not encrypted (set allow_plain_http on the rule to inject over plain http)"
    );

    let (out, names) = inj.inject_ws_content(frame.as_bytes(), host, "https");
    assert_eq!(out, format!("token={REAL}").into_bytes());
    assert_eq!(names, ["K"]);
    assert!(
        inj.check_ws_injection_policy(frame.as_bytes(), host, "https")
            .is_none()
    );

    let opted = Injector::with_rules(
        vec![rule().with_inject_body(true).with_allow_plain_http(true)],
        &[],
    );
    let (out, _) = opted.inject_ws_content(frame.as_bytes(), host, "http");
    assert_eq!(out, format!("token={REAL}").into_bytes());
    assert!(
        opted
            .check_ws_injection_policy(frame.as_bytes(), host, "http")
            .is_none()
    );

    // A strict rule never injects into a frame, so there is nothing to
    // report about the connection either (as before).
    let strict = Injector::with_rules(vec![rule()], &[]);
    assert!(
        strict
            .check_ws_injection_policy(frame.as_bytes(), host, "http")
            .is_none()
    );
}

#[test]
fn allow_plain_http_is_read_as_a_real_boolean_only() {
    let lookup = |_: &str| "value".to_owned();
    for (yaml, want) in [
        ("", false),
        ("  allow_plain_http: false\n", false),
        ("  allow_plain_http: true\n", true),
        // A truthy string must not switch cleartext injection on.
        ("  allow_plain_http: \"false\"\n", false),
        ("  allow_plain_http: \"true\"\n", false),
        ("  allow_plain_http: 1\n", false),
    ] {
        let cfg = agentcage_core::yaml::load(&format!(
            "- env: K\n  placeholder: '{{{{K}}}}'\n  inject_to: [example.com]\n{yaml}"
        ))
        .unwrap();
        let inj = Injector::new();
        inj.configure_with(Some(&cfg), &lookup, &crate::transforms::build);
        assert_eq!(inj.rules()[0].allow_plain_http, want, "{yaml:?}");
    }
}
