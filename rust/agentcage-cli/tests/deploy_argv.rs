//! argv assertions over the deploy sequence, with no podman in sight.
//!
//! `services.build_and_deploy` is the one function PR D6 exists for, and
//! its acceptance check is an e2e run against real podman — which is the
//! right check and a bad regression suite: five minutes, a live daemon,
//! and a failure that says "the cage did not come up" rather than "the
//! volume unit is restarted after the network unit".
//!
//! So the same path runs here against [`FakeRunner`], and what is
//! asserted is the argv, in order. Three things that would otherwise be
//! invisible until a cage failed to boot:
//!
//! * the **order** of the systemd calls — network, then the two cert
//!   volumes, then `<name>-cage.service`. A cage started before its
//!   network unit is a quadlet whose static IP has no subnet.
//! * the **secret-store probe** that makes `Secret=` emission
//!   store-aware (issue #262), which happens *before* the render and
//!   whose failure has to degrade to "emit everything" rather than
//!   abort.
//! * that the metadata write lands **before** `start`, so
//!   `collect_used_octets` can read the real octet even if the start
//!   fails.

use std::collections::BTreeSet;

use agentcage_cli::backend::ContainerBackend;
use agentcage_cli::backends::AnyBackend;
use agentcage_cli::services::{self, DeployPlan};
use agentcage_core::config::{Config, FixedHost, load};
use agentcage_exec::{Elevation, FakeRunner, Reply};
use agentcage_state::{Paths, TestDir};

/// A minimal container cage, parsed the way `cage create` parses one.
fn config(name: &str) -> Config {
    let host = FixedHost {
        isolation: "container".to_owned(),
        dns_servers: Ok(vec!["192.0.2.53".to_owned()]),
    };
    load(
        "cage.yaml",
        &format!(
            "name: {name}\n\
             container:\n  \
               image: node:22-slim\n\
             domains:\n  \
               allow:\n    \
                 - example.com\n"
        ),
        &host,
    )
    .expect("the fixture parses")
}

/// `podman info`'s answer, reduced to the one key the renderer reads.
const PODMAN_INFO: &str = r#"{"host": {"security": {"rootless": true}}}"#;

/// Stub the calls a deploy makes, in the order it makes them.
fn stub_deploy(fake: &FakeRunner) {
    // A first deploy: the cage's network does not exist yet.
    stub_deploy_with_network(fake, &[Reply::failed(125, "network not found")]);
}

/// [`stub_deploy`], with `network` answering what `start` asks podman
/// about the cage's existing network.
fn stub_deploy_with_network(fake: &FakeRunner, network: &[Reply]) {
    fake.assume_installed();
    // `build_artifacts`: one `podman build` of the egress image.
    fake.push(Reply::success());
    // `generate_units`: `podman info`, then the secret-store probe.
    fake.push(Reply::ok(PODMAN_INFO));
    fake.push(Reply::ok(""));
    // `install_units`: `systemctl --user daemon-reload`.
    fake.push(Reply::success());
    // `start`: is Podman's DNS on for the existing network (and, if so,
    // its removal)...
    fake.push_all(network.iter().cloned());
    // ...then three restarts and one start.
    fake.push_all([
        Reply::success(),
        Reply::success(),
        Reply::success(),
        Reply::success(),
    ]);
}

const NETWORK_INSPECT: [&str; 6] = [
    "podman",
    "network",
    "inspect",
    "--format",
    "{{.DNSEnabled}}",
    "acme-net",
];

/// The network unit is `podman network create --ignore`, which leaves an
/// existing network alone. A cage created before the unit said
/// `DisableDNS=true` therefore keeps aardvark-dns on its bridge unless
/// the deploy removes the network first, so that the restart of the
/// network unit recreates it.
#[test]
fn a_network_with_podman_dns_is_removed_before_its_unit_restarts() {
    let dir = TestDir::new("deploy-retire-dns");
    let paths = Paths::under(dir.path());
    let fake = FakeRunner::new();
    stub_deploy_with_network(&fake, &[Reply::ok("true\n"), Reply::success()]);

    deploy(&paths, &fake, &config("acme"), Some(77));

    let unit = std::fs::read_to_string(paths.quadlet_dir().join("acme-net.network"))
        .expect("the network unit was installed");
    assert!(unit.contains("\nDisableDNS=true\n"), "{unit}");
    // The recreated network keeps its subnet: the unit carries it.
    assert!(unit.contains("10.89.77.0/24"), "{unit}");

    let calls = fake.argv_sequence();
    let position = |want: &[&str]| {
        calls
            .iter()
            .position(|argv| argv.as_slice() == want)
            .unwrap_or_else(|| panic!("{want:?} was not run: {calls:#?}"))
    };
    let inspect = position(&NETWORK_INSPECT);
    let remove = position(&["podman", "network", "rm", "acme-net"]);
    let restart = position(&["systemctl", "--user", "restart", "acme-net-network.service"]);
    assert!(inspect < remove && remove < restart, "{calls:#?}");
    fake.assert_drained();
}

/// A network that already has no Podman DNS is left where it is.
#[test]
fn a_network_without_podman_dns_is_not_removed() {
    let dir = TestDir::new("deploy-keep-net");
    let paths = Paths::under(dir.path());
    let fake = FakeRunner::new();
    stub_deploy_with_network(&fake, &[Reply::ok("false\n")]);

    deploy(&paths, &fake, &config("acme"), None);

    assert!(
        fake.argv_sequence().iter().all(|argv| !argv.starts_with(&[
            "podman".to_owned(),
            "network".to_owned(),
            "rm".to_owned()
        ])),
        "{:#?}",
        fake.argv_sequence()
    );
    fake.assert_drained();
}

/// A network podman will not remove (a container is still attached) is
/// a warning, and the cage is started all the same.
#[test]
fn a_network_that_cannot_be_removed_does_not_fail_the_deploy() {
    let dir = TestDir::new("deploy-net-busy");
    let paths = Paths::under(dir.path());
    let fake = FakeRunner::new();
    stub_deploy_with_network(
        &fake,
        &[
            Reply::ok("true\n"),
            Reply::failed(2, "network is being used"),
        ],
    );

    deploy(&paths, &fake, &config("acme"), None);

    let calls = fake.argv_sequence();
    assert_eq!(
        calls.last().expect("calls"),
        &["systemctl", "--user", "start", "acme-cage.service"]
    );
    fake.assert_drained();
}

/// `cage start` on a cage whose installed unit predates `DisableDNS`
/// (agentcage was upgraded, the cage not yet updated) asks podman
/// nothing: removing the network would only have the old unit recreate
/// it as it was.
#[test]
fn a_unit_that_keeps_podman_dns_asks_nothing_about_the_network() {
    let dir = TestDir::new("deploy-old-unit");
    let paths = Paths::under(dir.path());
    std::fs::create_dir_all(paths.quadlet_dir()).unwrap();
    std::fs::write(
        paths.quadlet_dir().join("acme-net.network"),
        "[Network]\nNetworkName=acme-net\nInternal=true\nSubnet=10.89.77.0/24\n",
    )
    .unwrap();
    let fake = FakeRunner::new();
    fake.assume_installed();
    fake.push_all([
        Reply::success(),
        Reply::success(),
        Reply::success(),
        Reply::success(),
    ]);
    let backend = ContainerBackend::with_elevation(&paths, &fake, "9.9.9", Elevation::none());

    backend.start("acme", true).expect("the cage starts");

    assert_eq!(
        fake.argv(0),
        ["systemctl", "--user", "restart", "acme-net-network.service"]
    );
    fake.assert_drained();
}

fn deploy(paths: &Paths, fake: &FakeRunner, config: &Config, network_octet: Option<u32>) {
    // A development build embeds no egress, and the build step needs one
    // to stage (the stubbed `podman build` never looks at it).
    agentcage_cli::egress_image::provide_binary_for_tests(b"stub egress");
    let backend = AnyBackend::Container(ContainerBackend::with_elevation(
        paths,
        fake,
        "9.9.9",
        Elevation::none(),
    ));
    let used: BTreeSet<u32> = BTreeSet::new();
    services::build_and_deploy(
        &backend,
        paths,
        &DeployPlan {
            config,
            config_host_path: "/state/acme/cage.yaml",
            deploy_name: &config.name,
            used_octets: Some(&used),
            network_octet,
            quiet: true,
            no_cache: false,
            pull: false,
        },
    )
    .expect("the deploy succeeds against the stubs");
}

/// The whole sequence, exactly.
#[test]
fn the_deploy_sequence_is_pinned() {
    let dir = TestDir::new("deploy-argv");
    let paths = Paths::under(dir.path());
    let fake = FakeRunner::new();
    stub_deploy(&fake);

    deploy(&paths, &fake, &config("acme"), None);

    // The egress build. Its `-f` and context arguments are absolute
    // paths into the asset cache -- the one structural difference from
    // earlier releases, whose package `data/` directory was already
    // on disk -- so they are checked by shape and the rest of
    // the line byte for byte.
    let build = fake.argv(0);
    let containerfile = build[5].clone();
    let context = build[build.len() - 1].clone();
    assert!(
        containerfile.ends_with("/containers/Containerfile.egress"),
        "containerfile: {containerfile}"
    );
    assert!(context.ends_with("/data"), "build context: {context}");
    let tag = format!(
        "agentcage-egress:{}",
        agentcage_cli::egress_image::tag("9.9.9")
    );
    fake.assert_call(
        0,
        &[
            "podman",
            "build",
            "-t",
            // Tagged `<version>-<hash>`, the tag the egress quadlet's
            // `Image=` pin names.
            &tag,
            "-f",
            &containerfile,
            // A floating base picks up its fixes on every rebuild.
            "--pull=newer",
            // `setfcap` for dnsmasq's NET_BIND_SERVICE file capability;
            // the rest mirror the legacy proxy build.
            "--cap-add",
            "CAP_CHOWN",
            "--cap-add",
            "CAP_FOWNER",
            "--cap-add",
            "CAP_SETUID",
            "--cap-add",
            "CAP_SETGID",
            "--cap-add",
            "CAP_DAC_OVERRIDE",
            "--cap-add",
            "CAP_SETFCAP",
            &context,
        ],
    );

    // Everything after it, in order and with nothing extra.
    let rest: Vec<Vec<String>> = fake.argv_sequence().into_iter().skip(1).collect();
    let expected = [
        // `rootless=` comes from here, and it defaults to true when the
        // key is absent -- as it always has.
        vec!["podman", "info", "--format", "json"],
        // The store-aware `Secret=` probe (issue #262), before the
        // render rather than after it.
        vec![
            "podman",
            "secret",
            "ls",
            "--noheading",
            "--format",
            "{{.Name}}",
        ],
        vec!["systemctl", "--user", "daemon-reload"],
        // Whether an existing network still has Podman's DNS, which the
        // unit about to be restarted turns off.
        NETWORK_INSPECT.to_vec(),
        // Network first, then both cert volumes, then the cage. Any
        // other order starts a quadlet whose static IP has no subnet.
        vec!["systemctl", "--user", "restart", "acme-net-network.service"],
        vec![
            "systemctl",
            "--user",
            "restart",
            "acme-certs-volume.service",
        ],
        vec![
            "systemctl",
            "--user",
            "restart",
            "acme-public-certs-volume.service",
        ],
        vec!["systemctl", "--user", "start", "acme-cage.service"],
    ];
    assert_eq!(rest.len(), expected.len(), "{rest:#?}");
    for (actual, want) in rest.iter().zip(expected) {
        assert_eq!(actual.as_slice(), want.as_slice());
    }
    fake.assert_drained();
}

/// The metadata write happens before `start`, and records the octet the
/// renderer actually allocated.
#[test]
fn the_assigned_octet_is_persisted_before_the_cage_starts() {
    let dir = TestDir::new("deploy-octet");
    let paths = Paths::under(dir.path());
    let fake = FakeRunner::new();
    stub_deploy(&fake);

    // `cage update`'s shape: pin the subnet rather than re-deriving it.
    deploy(&paths, &fake, &config("acme"), Some(77));

    let metadata = paths.load_metadata("acme").expect("metadata was written");
    assert_eq!(
        metadata.get("network_octet"),
        Some(&agentcage_core::har::json::Json::Int(77)),
        "the pinned octet must be what is persisted, not the hash-derived one"
    );
    // And the units it rendered used it.
    let unit = std::fs::read_to_string(paths.quadlet_dir().join("acme-net.network"))
        .expect("the network unit was installed");
    assert!(unit.contains("10.89.77.0/24"), "{unit}");
}

/// A cage's five quadlet files land in the quadlet directory, not the
/// systemd user directory — §2.7's second trap, where a `.service` in
/// the quadlet dir fails silently at boot.
#[test]
fn every_unit_lands_in_the_directory_its_extension_calls_for() {
    let dir = TestDir::new("deploy-dirs");
    let paths = Paths::under(dir.path());
    let fake = FakeRunner::new();
    stub_deploy(&fake);

    deploy(&paths, &fake, &config("acme"), None);

    for unit in [
        "acme-net.network",
        "acme-certs.volume",
        "acme-public-certs.volume",
        "acme-egress.container",
        "acme-cage.container",
    ] {
        assert!(
            paths.quadlet_dir().join(unit).is_file(),
            "{unit} is not in the quadlet directory"
        );
    }
    assert!(
        std::fs::read_dir(paths.user_unit_dir())
            .expect("the user unit dir is created either way")
            .next()
            .is_none(),
        "a cage with no watcher should install no plain .service"
    );
}

/// The two `resolv.conf` files the quadlets bind-mount are written into
/// the shared patches directory before the render, because the render
/// bakes their paths into the units.
#[test]
fn the_resolv_files_are_written_before_the_units_that_mount_them() {
    let dir = TestDir::new("deploy-resolv");
    let paths = Paths::under(dir.path());
    let fake = FakeRunner::new();
    stub_deploy(&fake);

    deploy(&paths, &fake, &config("acme"), Some(5));

    let cage = paths.patches_dir().join("resolv-acme.conf");
    let egress = paths.patches_dir().join("resolv-egress-acme.conf");
    // The cage resolves through its own egress sidecar, whose dnsmasq
    // is allowlist-scoped...
    assert_eq!(
        std::fs::read_to_string(&cage).unwrap(),
        "nameserver 10.89.5.10\n"
    );
    // ...and the egress gets the configured upstreams and nothing else.
    assert_eq!(
        std::fs::read_to_string(&egress).unwrap(),
        "nameserver 192.0.2.53\n"
    );

    // The egress mount is `rw` on purpose: the supervisor prepends the
    // default-route gateway to this file at start, so what is seeded
    // here is the deterministic *fallback*. See `egress.container.j2`.
    let unit = std::fs::read_to_string(paths.quadlet_dir().join("acme-egress.container")).unwrap();
    assert!(
        unit.contains(&format!("{}:/etc/resolv.conf:rw", egress.display())),
        "the egress unit does not mount its seeded resolv.conf:\n{unit}"
    );
}

/// A secret-store probe that fails degrades to emit-everything rather
/// than failing the deploy.
///
/// Issue #262 cuts both ways: a store that *can* be queried drops a
/// `Secret=` whose entry is gone, and a store that cannot be queried at
/// all must keep the legacy behaviour. A deploy that aborted here would
/// make every podman hiccup a failed `cage update`.
#[test]
fn an_unqueryable_secret_store_does_not_fail_the_deploy() {
    let dir = TestDir::new("deploy-secrets");
    let paths = Paths::under(dir.path());
    let fake = FakeRunner::new();
    fake.assume_installed();
    fake.push(Reply::success());
    fake.push(Reply::ok(PODMAN_INFO));
    // `podman secret ls` fails.
    fake.push(Reply::failed(125, "cannot connect to podman"));
    fake.push_all([
        Reply::success(),
        // `podman network inspect`, which cannot connect either.
        Reply::failed(125, "cannot connect to podman"),
        Reply::success(),
        Reply::success(),
        Reply::success(),
        Reply::success(),
    ]);

    deploy(&paths, &fake, &config("acme"), None);
    fake.assert_drained();
}

/// The same config, with HAR capture on.
fn capture_config(name: &str) -> Config {
    let host = FixedHost {
        isolation: "container".to_owned(),
        dns_servers: Ok(vec!["192.0.2.53".to_owned()]),
    };
    load(
        "cage.yaml",
        &format!(
            "name: {name}\n\
             container:\n  \
               image: node:22-slim\n\
             domains:\n  \
               allow:\n    \
                 - example.com\n\
             capture:\n  \
               enable_har: true\n"
        ),
        &host,
    )
    .expect("the fixture parses")
}

/// The same config, with the domains decider on.
fn decider_config(name: &str) -> Config {
    let host = FixedHost {
        isolation: "container".to_owned(),
        dns_servers: Ok(vec!["192.0.2.53".to_owned()]),
    };
    load(
        "cage.yaml",
        &format!(
            "name: {name}\n\
             container:\n  \
               image: node:22-slim\n\
             domains:\n  \
               allow:\n    \
                 - example.com\n\
             agents:\n  \
               decider:\n    \
                 enable: true\n    \
                 provider: anthropic\n    \
                 model: claude-fake-1\n    \
                 api_key: env:FAKE_DECIDER_KEY\n"
        ),
        &host,
    )
    .expect("the fixture parses")
}

/// The grants overlay directory has to exist after a deploy that mounts
/// it — the capture directory's bug, a second time.
///
/// The egress unit bind-mounts it whenever the decider or the watcher is
/// on, behind an `ExecStartPre=` chgrp/chmod that fails on a missing
/// directory, so without the mkdir a new cage's egress never starts.
#[test]
fn a_decider_deploy_creates_the_grants_directory() {
    let dir = TestDir::new("deploy-grants");
    let paths = Paths::under(dir.path());
    let fake = FakeRunner::new();
    stub_deploy(&fake);

    let grants = paths.grants_dir("acme");
    assert!(!grants.exists(), "the fixture starts without it");

    deploy(&paths, &fake, &decider_config("acme"), None);

    assert!(
        grants.is_dir(),
        "deploying a cage with agents.decider.enable must create {}",
        grants.display()
    );
}

/// ... and a cage with neither agent nor expiring entry does not get one.
#[test]
fn a_deploy_without_agents_creates_no_grants_directory() {
    let dir = TestDir::new("deploy-no-grants");
    let paths = Paths::under(dir.path());
    let fake = FakeRunner::new();
    stub_deploy(&fake);

    deploy(&paths, &fake, &config("acme"), None);

    assert!(
        !paths.grants_dir("acme").exists(),
        "a cage without agents must not get a grants dir"
    );
}

/// The capture directory has to EXIST after a deploy, not merely be
/// named by one.
///
/// `state.capture_dir()` creates it as a side effect of computing its
/// path, and `quadlets.py` calls it while rendering the egress unit.
/// This port made the renderer pure, so the mkdir belongs on the deploy
/// path — and for a while it was nowhere: `Paths::ensure_capture_dir`
/// existed with no caller.
///
/// The cost was not a missing directory. With `capture.enable_har` the
/// egress unit carries
///
/// ```text
/// ExecStartPre=... podman unshare chown 200:200 "<dir>" \
///                  2>/dev/null || chmod 1777 "<dir>"
/// ```
///
/// and both halves fail on a directory that is not there, so the egress
/// never starts and `systemctl` reports only "A dependency job for
/// <name>-cage.service failed" — naming neither the unit nor the
/// reason. It reproduced on a CI runner and on no developer machine,
/// because any machine that had captured for this cage name before
/// already had the directory.
#[test]
fn a_capture_deploy_creates_the_capture_directory() {
    let dir = TestDir::new("deploy-capture");
    let paths = Paths::under(dir.path());
    let fake = FakeRunner::new();
    stub_deploy(&fake);

    let capture = paths.capture_dir("acme");
    assert!(!capture.exists(), "the fixture starts without it");

    deploy(&paths, &fake, &capture_config("acme"), None);

    assert!(
        capture.is_dir(),
        "deploying a cage with capture.enable_har must create {}",
        capture.display()
    );
}

/// ... and a cage without capture does not get one.
///
/// Same reason the render is guarded: `capture_dir()` is only called
/// when `enable_har` is set, so a cage without it leaves nothing on
/// disk. Asserted so the fix above cannot drift into an unconditional
/// mkdir that litters the data root.
#[test]
fn a_deploy_without_capture_creates_no_capture_directory() {
    let dir = TestDir::new("deploy-no-capture");
    let paths = Paths::under(dir.path());
    let fake = FakeRunner::new();
    stub_deploy(&fake);

    deploy(&paths, &fake, &config("acme"), None);

    assert!(
        !paths.capture_dir("acme").exists(),
        "a cage without capture.enable_har must not get a capture dir"
    );
}

// ── destroy: cleartext leftovers of encrypted secrets ───────────

/// `podman secret rm <name>` calls in a recorded sequence.
fn removed_secrets(fake: &FakeRunner) -> Vec<String> {
    fake.argv_sequence()
        .into_iter()
        .filter(|argv| argv.len() == 4 && argv[..3] == ["podman", "secret", "rm"])
        .map(|argv| argv[3].clone())
        .collect()
}

/// A cage with one systemd-creds secret (`API_KEY`, a `.cred` blob) and
/// two podman secrets: a leftover cleartext copy of `API_KEY`, which a
/// unit rendered by an earlier release created at every egress start,
/// and `PLAIN`, which exists only in the podman store.
fn stub_destroy(paths: &Paths, fake: &FakeRunner) {
    let cred = paths.cred_path("acme", "API_KEY");
    std::fs::create_dir_all(cred.parent().expect("creds/")).expect("creds dir");
    std::fs::write(&cred, b"ciphertext").expect("the blob");
    fake.assume_installed();
    fake.on(
        ["podman", "secret", "ls"],
        Reply::ok("acme.API_KEY\nacme.PLAIN\nother.API_KEY\n"),
    );
    fake.default_reply(Reply::success());
}

/// `cage destroy` removes every podman secret of the cage, the leftover
/// cleartext copies included, and nobody else's.
#[test]
fn destroy_removes_the_cleartext_leftovers_of_encrypted_secrets() {
    let dir = TestDir::new("destroy-leftovers");
    let paths = Paths::under(dir.path());
    let fake = FakeRunner::new();
    stub_destroy(&paths, &fake);

    let removed = ContainerBackend::with_elevation(&paths, &fake, "9.9.9", Elevation::none())
        .destroy_resources("acme", false)
        .expect("destroys");

    assert_eq!(removed_secrets(&fake), ["acme.API_KEY", "acme.PLAIN"]);
    assert!(
        removed.contains(&"secret:acme.API_KEY".to_owned()),
        "{removed:?}"
    );
}

/// `--keep-secrets` keeps the value, not a cleartext copy of it: the
/// `.cred` blob is what survives, so the podman secret shadowing it
/// still goes. A secret that lives only in the podman store is the kept
/// value itself and stays.
#[test]
fn destroy_keeping_secrets_still_removes_the_cleartext_copy_of_an_encrypted_one() {
    let dir = TestDir::new("destroy-keep-leftovers");
    let paths = Paths::under(dir.path());
    let fake = FakeRunner::new();
    stub_destroy(&paths, &fake);

    let removed = ContainerBackend::with_elevation(&paths, &fake, "9.9.9", Elevation::none())
        .destroy_resources("acme", true)
        .expect("destroys");

    assert_eq!(removed_secrets(&fake), ["acme.API_KEY"]);
    assert!(
        !removed.contains(&"secret:acme.PLAIN".to_owned()),
        "{removed:?}"
    );
    assert!(
        paths.cred_path("acme", "API_KEY").is_file(),
        "the blob is kept"
    );
}
