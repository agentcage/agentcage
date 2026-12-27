//! `agentcage secret set NAME KEY` — store a value, and make it take
//! effect.
//!
//! `cli.py:3813`, plus `cli._store_secret` (`cli.py:131`) and
//! `cli._declare_injection_rule` (`cli.py:3769`), which live here
//! because this is their only interesting caller — `cage create -s` is
//! the other, and it calls into [`SecretWriter`] below.
//!
//! # Where the value comes from
//!
//! Not from argv. `secret set` takes the cage and the key as
//! arguments; the value arrives on stdin, or from a terminal read with
//! echo off when stdin is a tty. There is no `--value`, deliberately,
//! and adding one would put every credential this tool handles into the
//! operator's shell history.
//!
//! The one place that shape is *not* honoured is `cage create
//! -s KEY=VALUE`, which is pre-existing, operator-facing, and
//! documented as such in [`agentcage_cli::secrets`]. It is reproduced,
//! not extended: nothing new in this PR accepts a value as an argument.

use std::io::{IsTerminal as _, Read as _};
use std::path::PathBuf;
use std::process::ExitCode;

use agentcage_cli::cage_podman::CagePodman;
use agentcage_core::config::Config;
use agentcage_core::yaml::{Mapping, Value};
use agentcage_exec::CommandRunner;
use clap::ArgMatches;

use crate::cli::context::{Ctx, EXIT_FAILURE};
use crate::cli::secret::{apple, check_cage, load_config, require_store_backend};
use agentcage_cli::secrets::{
    Environment, Platform, SecretHost, plaintext_store_for, resolve_store,
};

/// `cli._store_secret` — persist a value at rest through the cage's
/// configured backend, fail-closed.
///
/// Held as a struct rather than a free function because `cage create
/// -s` sets several secrets in a row and the capability probes behind
/// [`SecretHost`] (is there a working `systemd-creds`? which scope?)
/// are memoized per host, not per key.
pub(crate) struct SecretWriter<'a> {
    host: SecretHost<'a>,
    /// [`None`] on `isolation: apple-container`, which has no podman
    /// secret store at all.
    ///
    /// For the other two it is the store *that cage's* containers read,
    /// which on `vm` is inside the Lima guest. Writing a vm cage's
    /// secret to host podman would not fail; it would succeed and the
    /// cage would never see the value.
    podman: Option<CagePodman<'a>>,
    config: &'a Config,
    name: &'a str,
    state_dir: PathBuf,
}

impl<'a> SecretWriter<'a> {
    /// A writer for one cage.
    ///
    /// The cage's `isolation:` decides the podman handle and the
    /// `source:` scheme, so neither is a parameter here: an apple cage
    /// gets no podman handle and no scheme, everything else gets both. Deriving it rather than passing it
    /// is what keeps `secret set` and `cage create -s` from disagreeing
    /// about which store an apple cage's value goes to.
    pub(crate) fn new(
        runner: &'a dyn CommandRunner,
        env: &'a dyn Environment,
        config: &'a Config,
        name: &'a str,
        state_dir: PathBuf,
    ) -> Self {
        Self {
            host: SecretHost::detect(runner, env),
            podman: (!apple::is_apple_container(config))
                .then(|| CagePodman::for_cage(runner, &config.isolation, name)),
            config,
            name,
            state_dir,
        }
    }

    /// The `source:` scheme declared for `key`, or the empty string.
    ///
    /// It is what decides the store: a rule that says
    /// `source: systemd-creds:` gets the creds store *by name*, which —
    /// as PR D3 pinned — skips the availability probe that selecting
    /// the same store automatically would have run.
    ///
    /// Always empty on apple-container, and that is the load-bearing
    /// half of this method rather than an optimization. The scheme is
    /// decorative on that backend — what stands in for both a systemd
    /// credential and a podman `Secret=` env is the staged file the
    /// egress addon reads — so honouring `systemd-creds:` here would
    /// select a store whose binary does not exist on a Mac, and break
    /// `secret set` for exactly the cages that asked for the more
    /// careful spelling. `AppleBackend::stage_secrets` resolves the
    /// store with no scheme for the same reason; a `set` that wrote
    /// somewhere `stage_secrets` does not read would store a value the
    /// cage never sees.
    fn source_scheme(&self, key: &str) -> &str {
        if self.podman.is_none() {
            return "";
        }
        self.config
            .secret_injection
            .iter()
            .find(|rule| rule.env == key)
            .map_or("", |rule| rule.source.split(':').next().unwrap_or_default())
    }

    /// The podman store as `resolve_store` wants it.
    fn podman_secrets(&self) -> Option<&dyn agentcage_cli::secrets::PodmanSecrets> {
        self.podman
            .as_ref()
            .map(|podman| podman as &dyn agentcage_cli::secrets::PodmanSecrets)
    }

    /// Store `value` for `key`, printing what `cli._store_secret`
    /// prints.
    ///
    /// # Errors
    ///
    /// [`EXIT_FAILURE`] when no store will take it, or when the chosen
    /// store failed and no fallback was permitted. The messages are
    /// built from the key name, the store name and the store's own
    /// error — never from `value`.
    pub(crate) fn set(&self, key: &str, value: &str) -> Result<(), ExitCode> {
        let store = resolve_store(
            self.config,
            &self.host,
            self.podman_secrets(),
            self.source_scheme(key),
            Platform::host(),
        )
        .map_err(|error| {
            eprintln!(
                "error: refusing to store secret '{key}': {}",
                error.message()
            );
            eprintln!(
                "  Fix: enable an encrypting backend (Linux: systemd-creds with a \
                 TPM2/host/per-user key; macOS: an unlocked login keychain or \
                 passwordless sudo for the System keychain) or, to accept \
                 unencrypted at-rest storage, set `secrets:\\n  allow_plaintext: \
                 true` in cage.yaml."
            );
            ExitCode::from(EXIT_FAILURE)
        })?;

        let full = format!("{}.{key}", self.name);
        let mut store = store;
        if let Err(error) = store.set(self.name, key, value, &self.state_dir) {
            // An encrypting backend failed at runtime (TPM2 contention,
            // a locked keychain). Fall back only when it was allowed.
            if self.config.secrets.allow_plaintext && store.name() != "plaintext" {
                eprintln!(
                    "warning: {} storage failed: {}",
                    store.name(),
                    error.message()
                );
                store = plaintext_store_for(self.config, self.podman_secrets());
                if let Err(error) = store.set(self.name, key, value, &self.state_dir) {
                    eprintln!("error: failed to store secret '{key}': {}", error.message());
                    return Err(ExitCode::from(EXIT_FAILURE));
                }
            } else {
                eprintln!("error: failed to store secret '{key}': {}", error.message());
                return Err(ExitCode::from(EXIT_FAILURE));
            }
        }

        if store.name() != "plaintext" {
            self.refresh_guest_copy(key, value);
        }

        match store.name() {
            "plaintext" => {
                eprintln!("warning: secret '{full}' stored UNENCRYPTED at rest.");
                println!("Secret '{full}' set (unencrypted).");
            }
            "systemd-creds" => println!("Secret '{key}' encrypted with systemd-creds."),
            "keychain" => println!("Secret '{key}' stored in the macOS keychain."),
            other => println!("Secret '{full}' set ({other})."),
        }
        if let Some(warning) = weak_value_warning(key, value) {
            eprintln!("{warning}");
        }
        Ok(())
    }

    /// Bring the podman copies of a vm cage's encrypted secret in line
    /// with the value just stored. Does nothing for any other cage, or
    /// while the guest is down: a deploy copies the value in.
    ///
    /// The guest cannot decrypt what the host's store holds, so its
    /// egress unit takes the value from the *guest's* podman store, and
    /// does so again whenever systemd restarts it. Nothing on the host
    /// runs then, so the copy has to be there, and has to be the new
    /// value. The systemd-creds store has just deleted it: on a
    /// container cage a podman secret of that name is only a leftover.
    ///
    /// The leftover of a vm cage is on the host, where `cage restore`
    /// puts it. A deploy copies the host's podman secrets into the guest
    /// after the decrypted ones, so an old value there would win over
    /// this one.
    ///
    /// Warnings, not errors: the value is stored, and the next deploy
    /// tries again.
    fn refresh_guest_copy(&self, key: &str, value: &str) {
        let Some(guest) = self.podman.as_ref().filter(|podman| podman.is_guest()) else {
            return;
        };
        let full = format!("{}.{key}", self.name);

        let host = agentcage_exec::tools::podman::Podman::new(self.host.runner());
        // A host without podman, a Mac say, has no such copy.
        if host.secret_exists(&full).unwrap_or(false) && !host.secret_remove(&full).unwrap_or(false)
        {
            eprintln!(
                "warning: could not remove the old podman secret '{full}' from this host. \
                 The next deploy would copy it into the VM over the new value; remove it \
                 with 'podman secret rm {full}'."
            );
        }

        // podman has no replace verb. "No such secret" is not a failure.
        let _ = guest.secret_remove(&full);
        if let Err(error) = guest.secret_create(&full, value) {
            eprintln!(
                "warning: could not update '{full}' in the VM: {error}. Run 'agentcage cage \
                 restart {}' to copy it in; until then the egress cannot restart by itself.",
                self.name
            );
        }
    }
}

/// The stderr line for a value short enough to be guessed through the
/// egress's own leak protection, or [`None`]. The value is stored all
/// the same: operators have real short credentials. See
/// [`agentcage_core::config::secret::weak_secret_warning`].
fn weak_value_warning(key: &str, value: &str) -> Option<String> {
    agentcage_core::config::secret::weak_secret_warning(key, value)
        .map(|warning| format!("warning: {warning}"))
}

/// The body.
pub(crate) fn main(ctx: &Ctx, matches: &ArgMatches) -> ExitCode {
    match run(ctx, matches) {
        Ok(()) => ExitCode::SUCCESS,
        Err(code) => code,
    }
}

fn run(ctx: &Ctx, matches: &ArgMatches) -> Result<(), ExitCode> {
    let name = matches
        .get_one::<String>("name")
        .expect("required by the parser")
        .clone();
    let key = matches
        .get_one::<String>("key")
        .expect("required by the parser")
        .clone();
    let placeholder_opt = matches
        .get_one::<String>("placeholder_opt")
        .cloned()
        .unwrap_or_default();
    let inject_to: Vec<String> = matches
        .get_many::<String>("inject_to")
        .map_or_default(|values| values.cloned().collect());
    let allow_plain_http = matches.get_flag("allow_plain_http");
    // `--placeholder`, `--inject-to` and `--allow-plain-http` are only
    // meaningful on a rule that is about to be written, so any of them
    // implies `--declare`.
    let declare = matches.get_flag("declare")
        || !placeholder_opt.is_empty()
        || !inject_to.is_empty()
        || allow_plain_http;

    check_cage(ctx, &name, true)?;
    if declare {
        declare_injection_rule(
            ctx,
            &name,
            &key,
            &placeholder_opt,
            &inject_to,
            allow_plain_http,
        )?;
    }
    let config = load_config(ctx, &name)?;
    require_store_backend(&config, &name)?;

    let value = read_value(&key)?;
    if value.is_empty() {
        eprintln!("error: empty secret value");
        return Err(ExitCode::from(EXIT_FAILURE));
    }

    let env = agentcage_cli::secrets::SystemEnv;
    let writer = SecretWriter::new(
        ctx.runner.as_ref(),
        &env,
        &config,
        &name,
        ctx.paths.deployment_dir(&name),
    );
    writer.set(&key, &value)?;

    if apple::is_apple_container(&config) {
        // `secret_set`'s apple branch returns here (`cli.py:4149`), and
        // what it skips is as deliberate as what it does.
        //
        // No live apply: there is nowhere to stage to. The egress reads
        // the staged directory once at `start()` and the backend wipes
        // it immediately after, so a write into it on a running cage
        // would reach nothing — and asking
        // `cage_has_live_secret_channel` would mean asking host podman
        // about a microVM it has never heard of, which answers rather
        // than failing. Cycling the cage is the apply here.
        //
        // No orphan note either, which is the one asymmetry worth
        // naming: the "stored but never injected" hint below is
        // unreachable on this backend, because this branch returns
        // before reaching it, as it did in earlier releases. The hint
        // would be just as true here — an undeclared key is staged and
        // never injected on this backend too — but printing it would
        // change pinned output, so it is a separate decision.
        apple::restart_if_running(ctx, &config);
        return Ok(());
    }

    if !declare
        && !config.secret_injection.iter().any(|rule| rule.env == key)
        && !agentcage_cli::services::expected_secrets(&config).contains(&key)
    {
        eprintln!(
            "note: '{key}' has no secret_injection rule — the value is stored but \
             never injected (orphan). Re-run with --declare (optionally \
             --inject-to <domain>) to declare one."
        );
    }

    crate::cli::secret::live::apply_or_restart(ctx, &name, &key, &value);
    Ok(())
}

/// The value, from a terminal read with echo off or from stdin.
///
/// For the piped case, all of stdin with *all* trailing newlines
/// stripped, not one, so `printf 'v\n\n' | …` and `echo v | …` store
/// the same thing. Trailing `\r` is not stripped: a value that
/// genuinely ends in one must survive.
///
/// # Errors
///
/// [`EXIT_FAILURE`] if stdin cannot be read.
fn read_value(key: &str) -> Result<String, ExitCode> {
    if std::io::stdin().is_terminal() {
        return agentcage_cli::terminal::prompt_hidden(&format!("Value for {key}")).map_err(
            |error| {
                eprintln!("error: could not read a value for {key}: {error}");
                ExitCode::from(EXIT_FAILURE)
            },
        );
    }
    let mut buffer = String::new();
    std::io::stdin()
        .read_to_string(&mut buffer)
        .map_err(|error| {
            eprintln!("error: could not read a value for {key}: {error}");
            ExitCode::from(EXIT_FAILURE)
        })?;
    Ok(buffer.trim_end_matches('\n').to_owned())
}

/// `cli._declare_injection_rule` — append a `secret_injection` rule for
/// `key` to the **stored** `cage.yaml`.
///
/// An existing rule is left alone, with a note: editing one is
/// `cage edit`'s job, and silently rewriting a rule an operator tuned
/// (its `inject_to`, its `strict`) because they re-ran `secret set
/// --declare` would be a surprise with security consequences.
///
/// The placeholder defaults to a freshly minted entropic token. It is
/// not a secret — it is the decoy the workload sees — but its entropy
/// is load-bearing: a guessable one lets an outbound document that
/// happens to contain the literal string have a real credential
/// substituted into it.
fn declare_injection_rule(
    ctx: &Ctx,
    name: &str,
    key: &str,
    placeholder: &str,
    inject_to: &[String],
    allow_plain_http: bool,
) -> Result<bool, ExitCode> {
    let mut raw = ctx
        .paths
        .load_raw_config(name, agentcage_state::AgentSchema::Check)
        .map_err(|error| {
            eprintln!("error: {error}");
            ExitCode::from(EXIT_FAILURE)
        })?;

    let rules = rules_for_append(&mut raw).ok_or_else(|| {
        eprintln!(
            "error: cage '{name}' has a secret_injection section that is neither a \
             list of rules nor a mapping with a 'rules:' key — declare the rule by \
             hand with 'agentcage cage edit {name}'"
        );
        ExitCode::from(EXIT_FAILURE)
    })?;

    if rules.iter().any(|entry| {
        entry
            .as_mapping()
            .and_then(|rule| rule.get("env"))
            .and_then(Value::as_str)
            == Some(key)
    }) {
        eprintln!(
            "note: a secret_injection rule for '{key}' already exists; edit it via \
             'agentcage cage edit {name}'."
        );
        return Ok(false);
    }

    let token = if placeholder.is_empty() {
        agentcage_state::mint_placeholder(key)
    } else {
        placeholder.to_owned()
    };
    rules.push(Value::Mapping(declared_rule(
        key,
        &token,
        inject_to,
        allow_plain_http,
    )));

    ctx.paths.save_raw_config(name, &raw).map_err(|error| {
        eprintln!("error: {error}");
        ExitCode::from(EXIT_FAILURE)
    })?;
    println!("Declared secret_injection rule for '{key}' (placeholder {token}).");
    if inject_to.is_empty() {
        eprintln!(
            "note: no --inject-to given — the real value will be injected for ALL \
             allowed domains. Add domains to scope it."
        );
    }
    if allow_plain_http {
        eprintln!(
            "note: --allow-plain-http given — the real value will also be injected \
             into requests that leave unencrypted (http://, ws://)."
        );
    }
    Ok(true)
}

/// The rule `--declare` writes: `env`, `placeholder`, then `inject_to`
/// and `allow_plain_http` only when asked for.
///
/// `allow_plain_http` is written as a real YAML boolean and never as
/// `false`: both readers refuse anything else, and a rule without the
/// key is the TLS-only default, so a cage declared without the flag
/// keeps the document (and the fingerprint) it always had.
fn declared_rule(
    key: &str,
    placeholder: &str,
    inject_to: &[String],
    allow_plain_http: bool,
) -> Mapping {
    let mut entry = Mapping::new();
    entry.insert(
        Value::String("env".to_owned()),
        Value::String(key.to_owned()),
    );
    entry.insert(
        Value::String("placeholder".to_owned()),
        Value::String(placeholder.to_owned()),
    );
    if !inject_to.is_empty() {
        entry.insert(
            Value::String("inject_to".to_owned()),
            Value::Sequence(
                inject_to
                    .iter()
                    .map(|domain| Value::String(domain.clone()))
                    .collect(),
            ),
        );
    }
    if allow_plain_http {
        entry.insert(
            Value::String("allow_plain_http".to_owned()),
            Value::Bool(true),
        );
    }
    entry
}

/// The rule list to push onto, creating the section when there is none.
///
/// `agentcage_core::config::injection_rules_mut` is the *reader*: it
/// hands back a slice, which is enough to rotate a placeholder and not
/// enough to add a rule. This is the writer's half, and it is the one
/// that has to decide what an unusable section means. `cli.py` answers
/// that by `append`ing to whatever it found — which raises
/// `AttributeError` on a scalar `secret_injection: nonsense`; here the
/// same document gets a refusal naming the fix.
fn rules_for_append(raw: &mut Value) -> Option<&mut Vec<Value>> {
    let Value::Mapping(document) = raw else {
        return None;
    };
    let key = Value::String("secret_injection".to_owned());
    // `if si is None: raw["secret_injection"] = si = []`.
    let section = document
        .entry(key)
        .or_insert_with(|| Value::Sequence(Vec::new()));
    if matches!(section, Value::Null) {
        *section = Value::Sequence(Vec::new());
    }
    match section {
        // `si.setdefault("rules", [])`.
        Value::Mapping(block) => {
            let rules = block
                .entry(Value::String("rules".to_owned()))
                .or_insert_with(|| Value::Sequence(Vec::new()));
            match rules {
                Value::Sequence(items) => Some(items),
                _ => None,
            }
        }
        Value::Sequence(items) => Some(items),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::{SecretWriter, declared_rule, rules_for_append, weak_value_warning};
    use agentcage_core::config::Config;
    use agentcage_core::config::types::SecretInjectionRule;
    use agentcage_core::yaml;
    use agentcage_exec::{FakeRunner, Reply};
    use agentcage_state::TestDir;

    /// An apple cage's value goes to the apple store, whatever the
    /// rule's `source:` says.
    ///
    /// The rule here asks for `systemd-creds:`, which on the container
    /// path selects that store *by name* and skips its availability
    /// probe. Honouring it on apple-container would pick a backend
    /// whose binary does not exist on a Mac — and, worse, write
    /// somewhere `AppleBackend::stage_secrets` does not read, since
    /// that resolves the store with no scheme and would never find the
    /// value again. So the value has to land in the plaintext store's
    /// file and no subprocess may be run to put it there: a
    /// `systemd-creds encrypt` or a `security add-generic-password`
    /// would both show up as a call here.
    #[test]
    fn an_apple_cage_ignores_a_rules_source_scheme() {
        let dir = TestDir::new("secret-set-apple-scheme");
        let fake = FakeRunner::new();
        let env = agentcage_cli::secrets::SystemEnv;
        let mut config = Config {
            name: "acme".to_owned(),
            isolation: "apple-container".to_owned(),
            ..Config::default()
        };
        config.secrets.backend = "plaintext".to_owned();
        config.secret_injection.push(SecretInjectionRule {
            env: "API_KEY".to_owned(),
            source: "systemd-creds:API_KEY".to_owned(),
            ..SecretInjectionRule::default()
        });

        let writer = SecretWriter::new(&fake, &env, &config, "acme", dir.path().to_path_buf());
        assert_eq!(writer.source_scheme("API_KEY"), "");
        writer
            .set("API_KEY", "a-value")
            .expect("the apple store takes it");

        let stored = std::fs::read_to_string(dir.join("pending_secrets.json")).expect("the file");
        assert!(stored.contains("API_KEY"), "{stored}");
        assert_eq!(fake.call_count(), 0, "{:?}", fake.argv_sequence());
    }

    /// The same rule on a container cage still gets the scheme, which
    /// is the behaviour the apple branch above must not have taken
    /// away.
    #[test]
    fn a_container_cage_still_honours_a_rules_source_scheme() {
        let dir = TestDir::new("secret-set-container-scheme");
        let fake = FakeRunner::new();
        let env = agentcage_cli::secrets::SystemEnv;
        let mut config = Config {
            name: "acme".to_owned(),
            isolation: "container".to_owned(),
            ..Config::default()
        };
        config.secret_injection.push(SecretInjectionRule {
            env: "API_KEY".to_owned(),
            source: "systemd-creds:API_KEY".to_owned(),
            ..SecretInjectionRule::default()
        });

        let writer = SecretWriter::new(&fake, &env, &config, "acme", dir.path().to_path_buf());
        assert_eq!(writer.source_scheme("API_KEY"), "systemd-creds");
    }

    /// A `vm` cage called `acme` whose guest is up, with systemd-creds
    /// as its store, and a fake that answers for all of it.
    fn running_vm(isolation: &str, guest: &str) -> (Config, FakeRunner) {
        let mut config = Config {
            name: "acme".to_owned(),
            isolation: isolation.to_owned(),
            ..Config::default()
        };
        config.secrets.scope = "user".to_owned();
        config.secret_injection.push(SecretInjectionRule {
            env: "API_KEY".to_owned(),
            source: "systemd-creds:".to_owned(),
            ..SecretInjectionRule::default()
        });
        let fake = FakeRunner::new();
        fake.assume_installed();
        fake.on(
            ["limactl", "list"],
            Reply::ok(format!(
                "{{\"name\": \"agentcage-acme\", \"status\": \"{guest}\"}}\n"
            )),
        );
        fake.default_reply(Reply::success());
        (config, fake)
    }

    /// The podman verbs run on the secret, in order, each with where it
    /// ran and what it got on stdin.
    fn podman_secret_calls(fake: &FakeRunner) -> Vec<(&'static str, String, Option<String>)> {
        fake.calls()
            .iter()
            .filter_map(|call| {
                let argv = call.raw_argv();
                let at = argv.iter().position(|arg| arg == "podman")?;
                let place = if argv[0] == "limactl" {
                    "guest"
                } else {
                    "host"
                };
                assert!(!argv.iter().any(|arg| arg.contains("the-new-value")));
                Some((place, argv[at + 2].clone(), call.stdin_text()))
            })
            .collect()
    }

    /// The guest's egress reads the guest's podman store on every start,
    /// so the last thing to happen to that copy must be its creation
    /// with the new value. The host's copy would overwrite it on the
    /// next deploy, so that one goes.
    #[test]
    fn a_running_vm_gets_the_new_value_and_the_host_keeps_no_copy() {
        let dir = TestDir::new("secret-set-vm-running");
        let env = agentcage_cli::secrets::SystemEnv;
        let (config, fake) = running_vm("vm", "Running");
        SecretWriter::new(&fake, &env, &config, "acme", dir.path().to_path_buf())
            .set("API_KEY", "the-new-value")
            .expect("stored");

        let calls = podman_secret_calls(&fake);
        let host: Vec<_> = calls.iter().filter(|call| call.0 == "host").collect();
        assert_eq!(host.last().map(|call| call.1.as_str()), Some("rm"));
        let last = calls.iter().rfind(|call| call.0 == "guest").expect("one");
        assert_eq!(last.1, "create");
        assert_eq!(last.2.as_deref(), Some("the-new-value"));
    }

    /// With the guest down, and on a container cage, a podman copy is a
    /// cleartext leftover: removed, never written.
    #[test]
    fn no_podman_copy_is_written_without_a_running_guest() {
        for (isolation, guest) in [("vm", "Stopped"), ("container", "Stopped")] {
            let dir = TestDir::new("secret-set-no-guest");
            let env = agentcage_cli::secrets::SystemEnv;
            let (config, fake) = running_vm(isolation, guest);
            SecretWriter::new(&fake, &env, &config, "acme", dir.path().to_path_buf())
                .set("API_KEY", "the-new-value")
                .expect("stored");
            let calls = podman_secret_calls(&fake);
            assert_eq!(calls.last().map(|call| call.1.as_str()), Some("rm"));
            assert!(
                calls
                    .iter()
                    .all(|call| call.0 == "host" && call.1 != "create"),
                "{isolation}: {calls:?}"
            );
        }
    }

    /// A short value is stored with a warning that names the key and
    /// never the value; a long one is stored silently.
    #[test]
    fn a_short_value_is_warned_about_and_never_quoted() {
        let warning = weak_value_warning("DB_PASSWORD", "hunter2-pw").expect("a warning");
        assert!(
            warning.starts_with("warning: secret 'DB_PASSWORD' is shorter than 16 bytes."),
            "{warning}"
        );
        assert!(!warning.contains("hunter2"), "{warning}");
        assert!(weak_value_warning("API_KEY", "sk-0123456789abcdef0123").is_none());
    }

    fn document(text: &str) -> yaml::Value {
        yaml::load(text).expect("valid YAML")
    }

    /// The three shapes `secret_injection:` is written in, plus the one
    /// that is not a shape at all.
    #[test]
    fn a_rule_can_be_appended_to_every_documented_shape() {
        // Absent entirely: the section is created.
        let mut absent = document("name: acme\n");
        assert_eq!(
            rules_for_append(&mut absent).map(|rules| rules.len()),
            Some(0)
        );
        assert!(absent.get("secret_injection").is_some());

        // `secret_injection:` with nothing under it parses as null.
        let mut null = document("secret_injection:\n");
        assert_eq!(
            rules_for_append(&mut null).map(|rules| rules.len()),
            Some(0)
        );

        // A bare list.
        let mut list = document("secret_injection:\n  - env: A\n");
        assert_eq!(
            rules_for_append(&mut list).map(|rules| rules.len()),
            Some(1)
        );

        // A mapping with `rules:`, and one without it.
        let mut mapping = document("secret_injection:\n  rules:\n    - env: A\n");
        assert_eq!(
            rules_for_append(&mut mapping).map(|rules| rules.len()),
            Some(1)
        );
        let mut bare_mapping = document("secret_injection:\n  strict: true\n");
        assert_eq!(
            rules_for_append(&mut bare_mapping).map(|rules| rules.len()),
            Some(0)
        );

        // A scalar is refused rather than `append`ed to. `cli.py`
        // raises `AttributeError` here; the refusal is this port's, and
        // it is the one behavioural difference in this file.
        let mut scalar = document("secret_injection: nonsense\n");
        assert!(rules_for_append(&mut scalar).is_none());
    }

    /// `--allow-plain-http` parses as a flag of `secret set`, off unless
    /// given, next to the other rule-shaping options.
    #[test]
    fn allow_plain_http_is_a_flag_of_secret_set() {
        let parse = |argv: &[&str]| {
            let matches = crate::cli::secret::command()
                .try_get_matches_from(argv)
                .expect("a valid command line");
            let (_, set) = matches.subcommand().expect("the set subcommand");
            (
                set.get_flag("allow_plain_http"),
                set.get_flag("declare"),
                set.get_many::<String>("inject_to")
                    .map_or_default(|values| values.cloned().collect::<Vec<_>>()),
            )
        };
        assert_eq!(
            parse(&[
                "secret",
                "set",
                "acme",
                "API_KEY",
                "--declare",
                "--inject-to",
                "httpbin.org",
                "--allow-plain-http",
            ]),
            (true, true, vec!["httpbin.org".to_owned()])
        );
        assert_eq!(
            parse(&["secret", "set", "acme", "API_KEY", "--allow-plain-http"]),
            (true, false, Vec::new())
        );
        assert_eq!(
            parse(&["secret", "set", "acme", "API_KEY", "--declare"]),
            (false, true, Vec::new())
        );
        // A flag, not an option: it takes no value.
        assert!(
            crate::cli::secret::command()
                .try_get_matches_from(["secret", "set", "acme", "API_KEY", "--allow-plain-http=no"])
                .is_err()
        );
    }

    /// The declared rule carries `allow_plain_http: true` as a real
    /// boolean when asked for, and no such key otherwise; what is written
    /// is what the config parser reads back.
    #[test]
    fn a_declared_rule_opts_in_to_plain_http_only_when_asked() {
        let to = vec!["httpbin.org".to_owned()];

        let plain = yaml::Value::Mapping(declared_rule("API_KEY", "ph-1", &to, false));
        let emitted = yaml::dump(&plain).expect("emittable");
        assert!(!emitted.contains("allow_plain_http"), "{emitted}");

        let opted = declared_rule("API_KEY", "ph-1", &to, true);
        assert_eq!(
            opted.get("allow_plain_http"),
            Some(&yaml::Value::Bool(true))
        );
        let mut raw = document("name: acme\n");
        rules_for_append(&mut raw)
            .expect("a list")
            .push(yaml::Value::Mapping(opted));
        let emitted = yaml::dump(&raw).expect("emittable");
        assert!(emitted.contains("allow_plain_http: true"), "{emitted}");
        let host = agentcage_core::config::FixedHost::linux(&["192.0.2.53"]);
        let config = agentcage_core::config::load("<test>", &emitted, &host).expect("it parses");
        assert!(config.secret_injection[0].allow_plain_http);
        assert_eq!(config.secret_injection[0].inject_to, to);
    }

    /// Appending is a real mutation of the document that gets saved.
    #[test]
    fn an_appended_rule_lands_in_the_document() {
        let mut raw = document("name: acme\nsecret_injection:\n  - env: A\n");
        let rules = rules_for_append(&mut raw).expect("a list");
        rules.push(document("env: B\nplaceholder: t\n"));
        let emitted = yaml::dump(&raw).expect("emittable");
        assert!(emitted.contains("env: B"), "{emitted}");
        assert!(emitted.contains("placeholder: t"), "{emitted}");
    }
}
