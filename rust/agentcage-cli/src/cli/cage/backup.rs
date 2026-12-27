//! `cage backup` and `cage restore`.
//!
//! # The shape of a backup
//!
//! A gzipped tar with one top-level directory, `agentcage-backup/`,
//! holding a `manifest.json` and up to four subdirectories. The state
//! fixtures carry one that an earlier release produced, and
//! `agentcage-state/tests/state_compat.rs` pins its contract by reading
//! it through the system `tar`: twelve members, the whole manifest, the
//! bare secret values, and an archived `cage.yaml` equal by parsed value
//! to the one in the state tree. Backups taken by earlier releases have
//! to keep restoring, and
//! `tests::an_earlier_release_backup_restores_onto_the_state_fixtures`
//! is where that is checked.
//!
//! The container format itself — deterministic writing, traversal-safe
//! reading, and what happens to a `../../.bashrc` member — is
//! [`agentcage_cli::archive`].
//!
//! # What is restored, and in what order
//!
//! The order has been the same since earlier releases, and it is
//! observable:
//!
//! 0. **Extraction and the build-context preflight**, before anything
//!    destructive. `--force` destroys the existing cage and clears its
//!    state dir, so every refusal that could happen after that point
//!    has to happen before it — otherwise a tarball that cannot rebuild
//!    the cage leaves the host with neither the old cage nor a restored
//!    one, and with orphaned `<target>.KEY` secrets. The
//!    volume checks are part of it: [`volumes_to_import`], and
//!    [`clone_volume_collisions`], which refuses a `--name` clone that
//!    would mount volumes it does not own.
//! 1. **Secrets**, into the podman store, because the build that
//!    follows resolves `Secret=` directives against it.
//! 2. **Config**, through `save_deployment` — which validates the
//!    document rather than trusting the archive, so a hand-edited
//!    tarball cannot install a `cage.yaml` no other command would
//!    accept.
//! 3. **Derived files** (`proxy-config.yaml`, `dns-allowlist.conf`) are
//!    *regenerated*, never restored. `proxy-config.yaml` is in the
//!    archive because a human reading a backup wants to see what the
//!    proxy was told; it is not read back, because the generator is the
//!    source of truth and an old one would silently pin stale policy.
//! 4. **Build and start**, unless `--no-start`.
//! 5. **Volumes**, with the cage stopped again. podman would import
//!    into a volume a running container holds (measured on podman
//!    6.0.2), merging the archive into it under the agent's feet; the
//!    stop keeps the agent from writing to the volume during the import
//!    and starts it on the restored data. With
//!    `--no-start` there is no cage running, and they are created and
//!    imported in place of step 4, so the first `cage update` mounts
//!    them full. On `vm` only with the cage started, into its Lima
//!    guest: see [`importable_volumes`].
//! 6. **Capture**, last, because `build_and_deploy` does not touch it.
//!
//! # apple-container
//!
//! A second archive *shape*, not a second archive format: same
//! `agentcage-backup/` root, same `manifest.json`, one more member.
//! The three differences are all the backend's rather than this
//! command's, and they are enumerated on [`backup_apple`] —
//! `--include-secrets` is refused outright, `named_volumes` is always
//! empty, and `capture.jsonl`/`audit.jsonl` both come out of the
//! per-cage logs dir the egress microVM bind-mounts.
//!
//! Everything the two shapes genuinely share with [`backup_apple`] and
//! [`restore_apple`] — staging the config, the build-context preflight,
//! reinstalling the build context, rewriting `name:` for a clone — is
//! the same code, not a copy. That matters most for the step-0 ordering
//! above: it is one place rather than two.
//!
//! # vm
//!
//! No branch of its own: a vm archive takes the container path, and
//! [`require_known_backend`] has accepted `vm` since PR E6. `cage
//! backup` reads the cage's secrets and exports its named volumes from
//! its own store, inside the Lima guest, and refuses a cage with named
//! volumes whose guest is down. `cage restore` stages the secrets in the
//! *host* store, where the deploy mirrors them into the guest it creates
//! (see the comment at the restore's `Podman::new`), and imports the
//! named volumes into the guest after the deploy, with only the cage's
//! unit stopped ([`importable_volumes`]).

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use agentcage_core::config::Config;
use agentcage_core::har::datetime::DateTime;
use agentcage_core::har::json::{DumpOptions, Json, dumps, parse as parse_json};
use agentcage_core::quadlets::reserved_volume;
use clap::ArgMatches;

use crate::cli::context::{Ctx, EXIT_FAILURE, ensure_v022_cage};
use agentcage_cli::archive::{self, Member};
use agentcage_cli::backend::BackendError;
use agentcage_cli::scaffold::TempDir;
use agentcage_cli::services;

/// The top-level directory every member lives under.
const ROOT: &str = "agentcage-backup";

/// `isolation:` for the apple-container backend, spelled once.
///
/// Both halves of this command compare against it, and the restore
/// half compares a string that came out of a *file* — a manifest's
/// `isolation` — so the comparison has to be the same one the backup
/// half writes.
const APPLE_CONTAINER: &str = "apple-container";

/// The one format version this agentcage writes and the highest it
/// reads. `cli.py:3491` refuses anything greater and accepts anything
/// less, including the `0` a manifest with no such key reads as.
const FORMAT_VERSION: i64 = 1;

/// Entries in a cage's state dir that must never travel in a backup,
/// in *either* direction — skipped on the way in and on the way out, so
/// a tarball written by another build cannot smuggle one back into a
/// restored cage. `cli.py:502`.
///
/// * `creds` / `pending_secrets.json` — credential material and the
///   transient plaintext hand-off consumed at start. A backup taken
///   without `--include-secrets` must not carry either.
/// * `secret_keys.json` — the keychain store's *name index*. The values
///   live in the host keychain and never travel, so restoring the index
///   onto a clean host advertises every key as stored while none is,
///   which turns `cage update`'s fail-closed missing-secrets check into
///   a lie and starts the cage with no secrets at all. This is the one
///   entry here whose absence is a security property rather than tidiness.
/// * `fingerprint.json` — describes the *source* host's build. Restored
///   verbatim it makes `cage update` short-circuit with "already up to
///   date" and skip the rebuild the restored cage still needs.
/// * the rest is generated noise that restore recreates.
const BACKUP_EXCLUDE: &[&str] = &[
    "creds",
    "pending_secrets.json",
    "cage-env",
    "secret_keys.json",
    "fingerprint.json",
    "cage.yaml.bak",
    "cage.yaml.rejected",
];

/// The config files restore has always known how to reinstall by name.
/// Anything else in the dir is build context — the Containerfile and
/// what it `COPY`s.
const BACKUP_MANAGED_CONFIG: &[&str] = &["cage.yaml", "metadata.json", "proxy-config.yaml"];

/// Build noise that must never be copied into a backup: caches, VCS
/// metadata, dependency trees, soft-deleted leftovers. The same set
/// earlier releases left out, so a backup's member list does not change
/// across the upgrade.
///
/// Applied at the top level of the state dir as well as inside it: a
/// filter that only ran on the directories a tree copy walks would copy
/// a *top-level* `__pycache__/` or `Containerfile.deleted.<ts>`
/// wholesale, so [`stage_backup_config`] applies it to the first level
/// by hand.
fn is_build_noise(name: &str) -> bool {
    name == "__pycache__"
        || name == ".git"
        || name == "node_modules"
        // Case-sensitively, as `fnmatch` is on the hosts this runs on:
        // a file genuinely named `.PYC` is not bytecode.
        || Path::new(name).extension() == Some(std::ffi::OsStr::new("pyc"))
        // `*.deleted.*` — what `cage edit` renames a removed
        // Containerfile to, timestamp and all.
        || name.contains(".deleted.")
}

// ─────────────────────────────────────────────────────────
// cage backup
// ─────────────────────────────────────────────────────────

/// `cage backup` — the body.
pub(crate) fn backup(ctx: &Ctx, matches: &ArgMatches) -> ExitCode {
    match backup_inner(ctx, matches) {
        Ok(()) => ExitCode::SUCCESS,
        Err(code) => code,
    }
}

#[expect(
    clippy::too_many_lines,
    reason = "one body. The archive is assembled in the order the \
              staging directory is filled, and each section's decisions feed the manifest at the end — \
              splitting it would mean passing the member list and five \
              flags through helpers that mean nothing apart from this \
              sequence. Same reasoning as `create.rs`."
)]
fn backup_inner(ctx: &Ctx, matches: &ArgMatches) -> Result<(), ExitCode> {
    let name = matches
        .get_one::<String>("name")
        .expect("required by the parser")
        .clone();
    let include_secrets = matches.get_flag("include_secrets");

    if !ctx.paths.deployment_exists(&name) {
        eprintln!("error: cage '{name}' does not exist");
        return Err(ExitCode::from(EXIT_FAILURE));
    }
    ensure_v022_cage(&ctx.paths, &name)?;

    let config = ctx
        .paths
        .load_deployment_config(&name, &agentcage_cli::hostenv::RealHost)
        .map_err(|error| {
            eprintln!("error: {error}");
            ExitCode::from(EXIT_FAILURE)
        })?;
    // Dispatched on `config.isolation`, not a backend probe: the apple
    // branch needs no backend handle at all. The only thing it would
    // want one for is the cage's logs dir, which is a pure [`Paths`]
    // accessor. `domain.rs` and `cage/logs.rs` branch
    // the same way and reach for `as_apple()` only where there is
    // actually a backend call to make — which, for backup, there is not.
    if config.isolation == APPLE_CONTAINER {
        return backup_apple(ctx, &name, &config, matches);
    }
    require_known_backend(&config, "cage backup")?;

    let output = matches.get_one::<String>("output").map_or_else(
        || PathBuf::from(format!("{name}-backup-{}.tar.gz", file_timestamp())),
        PathBuf::from,
    );

    // The cage's own store, which on `vm` is inside the Lima guest.
    // Host podman would answer every question about a vm cage's
    // secrets wrongly rather than failing: `stored` would come back
    // empty and `--include-secrets` would write a tarball with no
    // secrets in it and no warning. `cli.py:3782`.
    let podman = agentcage_cli::cage_podman::CagePodman::for_cage(
        ctx.runner.as_ref(),
        &config.isolation,
        &name,
    );
    // A vm cage whose guest is down is refused before anything is
    // printed or staged, rather than archived without its named
    // volumes: the router has fallen back to host podman, which has
    // never heard of them, and every volume would come out as "does
    // not exist, skipping" — a backup missing the cage's workspace
    // that reports success.
    if config.isolation == "vm" && !config.container.named_volumes.is_empty() && !podman.is_guest()
    {
        eprintln!(
            "error: cage '{name}' has named volumes, which live in its Lima VM, \
             and the VM is not running. Start it and back up again: \
             agentcage cage start {name}"
        );
        return Err(ExitCode::from(EXIT_FAILURE));
    }
    let mut members: Vec<Member> = Vec::new();

    // ── Config ──────────────────────────────────────────
    //
    // The *whole* state dir minus [`BACKUP_EXCLUDE`], not a fixed
    // filename allowlist: a cage that builds from a staged
    // `Containerfile` has to carry that Containerfile and everything it
    // `COPY`s, or the tarball cannot rebuild it on a clean host.
    let state_dir = ctx.paths.deployment_dir(&name);
    let config_members = stage_backup_config(&state_dir);
    let has_build_context = build_context_included(&state_dir, &config_members);
    members.extend(config_members);

    // ── Secrets ─────────────────────────────────────────
    //
    // Two different lists, and the difference is the whole reason the
    // manifest has both `secret_keys` and `secrets_included`:
    // `expected` is what the *config* asks for (injection rules, podman
    // secrets, relay credentials and the agents' shared api_key), while
    // `stored` is what the store happens to hold right now. The
    // manifest records the first, so a restore can tell the operator
    // what to set; the archive carries the second, because that is all
    // there is to carry.
    // A third list, and the reason for it: the podman store is not
    // always where the value *lives*. When
    // [`agentcage_cli::secrets::SecretStore::runtime_decrypts`] is
    // false the podman entry is a copy, written at deploy time and
    // never refreshed by `secret set` — so a backup read from it can
    // carry a value two edits old. Measured on a vm cage on a Mac:
    // three copies, two values, and the tarball got the stale one. The
    // at-rest store is authoritative where it exists; the podman copy
    // covers the keys it does not know about.
    let expected = services::expected_secrets(&config);
    let prefix = format!("{name}.");
    let mut stored: Vec<String> = podman
        .secret_list(&prefix)
        .unwrap_or_default()
        .into_iter()
        .map(|full| full[prefix.len().min(full.len())..].to_owned())
        .collect();
    // Resolved only when the values are actually wanted. Resolving a
    // keychain store runs its write probe, which writes a throwaway
    // item to the operator's real login keychain — not something a
    // `cage backup` that archives no values has any business doing.
    let env = agentcage_cli::secrets::SystemEnv;
    let secret_host = agentcage_cli::secrets::SecretHost::detect(ctx.runner.as_ref(), &env);
    let at_rest = include_secrets
        .then(|| {
            agentcage_cli::secrets::at_rest_store(
                &config,
                &secret_host,
                Some(&podman),
                agentcage_cli::secrets::Platform::host(),
            )
        })
        .flatten();
    if let Some(store) = at_rest.as_ref() {
        merge_at_rest_keys(
            &mut stored,
            &agentcage_cli::secrets::at_rest_names(store.as_ref(), &name, &state_dir),
        );
    }

    // A fourth: the `.cred` blobs. A systemd-creds value is not in the
    // podman store at all — the egress unit decrypts the blob straight
    // into its tmpfs staging directory — so the blob's name is the only
    // record that the key is stored, and decrypting it here is the only
    // way to archive the value.
    let cred_keys = ctx.paths.list_cred_keys(&name).unwrap_or_default();
    merge_at_rest_keys(&mut stored, &cred_keys);

    if include_secrets {
        eprintln!("WARNING: Including secrets in backup. Store the tarball securely.");
        if !stored.is_empty() {
            members.push(Member::Dir(format!("{ROOT}/secrets")));
            for key in &stored {
                let at_rest_value = at_rest
                    .as_ref()
                    .and_then(|store| store.get(&name, key, &state_dir).ok())
                    .flatten();
                let value = match at_rest_value {
                    Some(value) => value,
                    None if cred_keys.contains(key) => {
                        let cred = ctx.paths.cred_path(&name, key);
                        secret_host
                            .decrypt_secret(key, &cred, &config.secrets.scope)
                            .map_err(|e| {
                                eprintln!("error: could not decrypt secret '{key}': {e}");
                                ExitCode::from(EXIT_FAILURE)
                            })?
                    }
                    None => podman.secret_read(&format!("{prefix}{key}")).map_err(|e| {
                        eprintln!("error: could not read secret '{key}': {e}");
                        ExitCode::from(EXIT_FAILURE)
                    })?,
                };
                members.push(Member::File(
                    format!("{ROOT}/secrets/{key}"),
                    value.into_bytes(),
                ));
            }
        }
    } else {
        println!(
            "Secrets not included. Use --include-secrets to include them. \
             You will need to re-set secrets after restore."
        );
    }

    // ── Volumes ─────────────────────────────────────────
    //
    // Exported to the staging directory rather than into memory: a
    // named volume is a workspace, and `podman volume export` writes a
    // tar of whatever is in it.
    let staging = TempDir::new("agentcage-backup-").map_err(|error| {
        eprintln!("error: could not create a staging directory: {error}");
        ExitCode::from(EXIT_FAILURE)
    })?;
    let mut volume_names: Vec<String> = Vec::new();
    // From the cage's own store, through the same router as the
    // secrets: the host's podman for `container`, the guest's for `vm`
    // (a vm cage whose guest is down was refused above).
    if !config.container.named_volumes.is_empty() {
        members.push(Member::Dir(format!("{ROOT}/volumes")));
        for volume in config.container.named_volumes.keys() {
            if podman.volume_exists(volume).unwrap_or(false) {
                let exported = staging.path().join(format!("{volume}.tar"));
                if let Err(error) = podman.volume_export(volume, &exported.display().to_string()) {
                    eprintln!("error: could not export volume '{volume}': {error}");
                    return Err(ExitCode::from(EXIT_FAILURE));
                }
                members.push(Member::FileFrom(
                    format!("{ROOT}/volumes/{volume}.tar"),
                    exported,
                ));
                volume_names.push(volume.clone());
            } else {
                eprintln!("warning: volume '{volume}' does not exist, skipping");
            }
        }
    }

    // ── Capture ─────────────────────────────────────────
    let capture = ctx.paths.capture_file(&name);
    let has_capture = capture
        .metadata()
        .is_ok_and(|meta| meta.is_file() && meta.len() > 0);
    if has_capture {
        members.push(Member::Dir(format!("{ROOT}/capture")));
        members.push(Member::FileFrom(
            format!("{ROOT}/capture/capture.jsonl"),
            capture,
        ));
    }

    // ── Manifest ────────────────────────────────────────
    //
    // Key order is the one earlier releases wrote, and what a human
    // diffing two backups sees.
    let manifest = Json::Object(vec![
        ("format_version".to_owned(), Json::Int(FORMAT_VERSION)),
        (
            "agentcage_version".to_owned(),
            Json::string(ctx.version.clone()),
        ),
        ("cage_name".to_owned(), Json::string(name.clone())),
        (
            "isolation".to_owned(),
            Json::string(config.isolation.clone()),
        ),
        (
            "timestamp".to_owned(),
            Json::string(DateTime::now_utc().isoformat()),
        ),
        ("has_secrets".to_owned(), Json::Bool(!expected.is_empty())),
        ("has_capture".to_owned(), Json::Bool(has_capture)),
        (
            "named_volumes".to_owned(),
            Json::Array(
                volume_names
                    .iter()
                    .map(|name| Json::string(name.as_str()))
                    .collect(),
            ),
        ),
        (
            "secret_keys".to_owned(),
            Json::Array(
                expected
                    .iter()
                    .map(|key| Json::string(key.as_str()))
                    .collect(),
            ),
        ),
        (
            "secrets_included".to_owned(),
            Json::Bool(include_secrets && !stored.is_empty()),
        ),
        (
            "build_context_included".to_owned(),
            Json::Bool(has_build_context),
        ),
    ]);
    members.push(Member::File(
        format!("{ROOT}/manifest.json"),
        format!("{}\n", dumps(&manifest, DumpOptions::indented())).into_bytes(),
    ));

    archive::write_targz(&output, &members).map_err(|error| {
        eprintln!("error: could not write {}: {error}", output.display());
        ExitCode::from(EXIT_FAILURE)
    })?;

    println!("Backup saved to {}", output.display());
    println!(
        "  Secrets: {} keys ({})",
        stored.len(),
        if include_secrets {
            "included"
        } else {
            "not included"
        }
    );
    println!("  Volumes: {}", volume_names.len());
    println!("  Capture: {}", if has_capture { "yes" } else { "no" });
    Ok(())
}

/// `cage backup` on the apple-container backend —
/// `_cage_backup_apple_container`, `cli.py:3400`.
///
/// Three things differ from the container path, and all three are
/// facts about the backend rather than choices this command makes.
/// The docstring at `cli.py:3403` enumerates them and this is that
/// list:
///
/// * **No host secret store.** This backend's secrets are env-passed
///   at start out of the invoking shell's environment, so after start
///   there is nothing on the host to read a value back out of — the
///   values were never agentcage's to keep. `--include-secrets` is
///   therefore a *refusal* and not a silent no-op: writing a tarball
///   with no secrets in it in response to a flag that asks for them is
///   how a restore ends up quietly credential-less. What travels is
///   the env *names*, so the restore host knows what to export.
/// * **No named volumes.** apple-container has no podman volume
///   equivalent; `container.named_volumes` is one of the knobs this
///   backend silently drops, so the manifest's `named_volumes` is
///   always `[]` and no `volumes/` member is emitted at all. (The
///   container path emits an *empty* `volumes/` directory whenever the
///   cage declares any, which is why the pinned fixture has one.)
/// * **Two log members.** `capture.jsonl` *and* `audit.jsonl` both sit
///   in the per-cage logs dir that the egress microVM bind-mounts
///   ([`Paths::apple_logs_dir`]). On a container cage the capture is
///   under `$XDG_DATA_HOME` and the audit stream is the journal, with
///   no file to carry — hence the extra `audit/` member here, and the
///   extra `has_audit` manifest key that goes with it.
///
/// [`Paths::apple_logs_dir`]: agentcage_state::Paths::apple_logs_dir
fn backup_apple(
    ctx: &Ctx,
    name: &str,
    config: &Config,
    matches: &ArgMatches,
) -> Result<(), ExitCode> {
    if matches.get_flag("include_secrets") {
        eprintln!(
            "error: --include-secrets is not supported on apple-container \
             (secrets are env-passed at start from the host environment, \
             not stored in a secret store; the backup manifest records the \
             expected env names so you can re-set them on the restore host)"
        );
        return Err(ExitCode::from(EXIT_FAILURE));
    }

    let output = matches.get_one::<String>("output").map_or_else(
        || PathBuf::from(format!("{name}-backup-{}.tar.gz", file_timestamp())),
        PathBuf::from,
    );

    // ── Config ──────────────────────────────────────────
    //
    // Shared with the container path, exclusions and build context and
    // all: a cage's state dir is the state dir whatever runs it.
    let state_dir = ctx.paths.deployment_dir(name);
    let mut members = stage_backup_config(&state_dir);
    let has_build_context = build_context_included(&state_dir, &members);

    // ── Secret env names, no values ─────────────────────
    //
    // `cfg.secret_injection` alone, *not* `expected_secrets`. The
    // container path records the wider list — injection rules plus
    // podman secrets, relay credentials and the agents' shared
    // `api_key` — because those are things its store can hold. Here
    // the manifest is a note to the operator about what to `export`,
    // and only an injection rule names an env var to export. The
    // difference is observable in `secret_keys`, so it is reproduced
    // rather than unified with the call above.
    let secret_envs: Vec<&str> = config
        .secret_injection
        .iter()
        .map(|rule| rule.env.as_str())
        .collect();
    if !secret_envs.is_empty() {
        println!(
            "Secrets not included (apple-container env-pass model). \
             After restore, re-set these on the host environment: {}",
            secret_envs.join(", ")
        );
    }

    // ── Capture and audit ───────────────────────────────
    let logs_dir = ctx.paths.apple_logs_dir(name);
    let has_capture = carry_apple_log(&logs_dir, "capture", &mut members);
    let has_audit = carry_apple_log(&logs_dir, "audit", &mut members);

    // ── Manifest ────────────────────────────────────────
    //
    // Key order is the one earlier releases wrote for this shape, which
    // is *not* the container manifest's: `has_audit` is wedged in after
    // `has_capture`. A human diffing two backups sees this order, so it
    // is kept rather than normalized against the other branch.
    let manifest = Json::Object(vec![
        ("format_version".to_owned(), Json::Int(FORMAT_VERSION)),
        (
            "agentcage_version".to_owned(),
            Json::string(ctx.version.clone()),
        ),
        ("cage_name".to_owned(), Json::string(name)),
        ("isolation".to_owned(), Json::string(APPLE_CONTAINER)),
        (
            "timestamp".to_owned(),
            Json::string(DateTime::now_utc().isoformat()),
        ),
        (
            "has_secrets".to_owned(),
            Json::Bool(!secret_envs.is_empty()),
        ),
        ("has_capture".to_owned(), Json::Bool(has_capture)),
        ("has_audit".to_owned(), Json::Bool(has_audit)),
        // Not supported on apple-container, and so not a `Vec` that
        // something upstream might have filled: the empty literal is
        // the statement.
        ("named_volumes".to_owned(), Json::Array(Vec::new())),
        (
            "secret_keys".to_owned(),
            Json::Array(secret_envs.iter().map(|env| Json::string(*env)).collect()),
        ),
        // Never true on this backend — there is no store to read from,
        // which is what the refusal above is about. `cage restore`
        // reads this key to decide whether to look for a `secrets/`
        // member, so a `false` here is what keeps it from reporting a
        // missing one.
        ("secrets_included".to_owned(), Json::Bool(false)),
        (
            "build_context_included".to_owned(),
            Json::Bool(has_build_context),
        ),
    ]);
    members.push(Member::File(
        format!("{ROOT}/manifest.json"),
        format!("{}\n", dumps(&manifest, DumpOptions::indented())).into_bytes(),
    ));

    archive::write_targz(&output, &members).map_err(|error| {
        eprintln!("error: could not write {}: {error}", output.display());
        ExitCode::from(EXIT_FAILURE)
    })?;

    println!("Backup saved to {}", output.display());
    println!(
        "  Secrets: {} env names (values not stored — re-set on restore host)",
        secret_envs.len()
    );
    println!("  Volumes: 0 (not supported on apple-container)");
    println!("  Capture: {}", if has_capture { "yes" } else { "no" });
    // Two spaces of padding, as `cli.py:3502` writes it, so the four
    // summary values line up in a terminal.
    println!("  Audit:   {}", if has_audit { "yes" } else { "no" });
    Ok(())
}

/// Add `<logs_dir>/<sub>.jsonl` to the archive as `<sub>/<sub>.jsonl`,
/// and say whether it was there to add.
///
/// Zero length counts as absent, which is the `st_size > 0` at
/// `cli.py:3460`. It is not pedantry: `start` creates the logs dir and
/// the egress microVM's supervisor opens both files before it has
/// written a line, so an empty one is "no stream yet" rather than "a
/// stream of nothing" — and a member plus a `true` flag would promise
/// a restore content the archive does not hold.
fn carry_apple_log(logs_dir: &Path, sub: &str, members: &mut Vec<Member>) -> bool {
    let source = logs_dir.join(format!("{sub}.jsonl"));
    if !source
        .metadata()
        .is_ok_and(|meta| meta.is_file() && meta.len() > 0)
    {
        return false;
    }
    members.push(Member::Dir(format!("{ROOT}/{sub}")));
    members.push(Member::FileFrom(
        format!("{ROOT}/{sub}/{sub}.jsonl"),
        source,
    ));
    true
}

/// The archive members for a cage's state dir. `cli.py:539`.
///
/// Walks the whole directory rather than naming three files, so a cage
/// that builds from a staged `Containerfile` carries its build context.
/// [`BACKUP_EXCLUDE`] is applied at the top level only — that is where
/// the generated state lives, and a `creds/` *inside* someone's build
/// context is their file, not ours — while [`is_build_noise`] applies
/// at every level.
///
/// Unreadable entries are skipped rather than fatal: a backup of most
/// of a cage is worth more than no backup, and the summary the command
/// prints is not a promise of completeness.
fn stage_backup_config(state_dir: &Path) -> Vec<Member> {
    let mut members = vec![Member::Dir(format!("{ROOT}/config"))];
    for (name, path) in read_sorted(state_dir) {
        if BACKUP_EXCLUDE.contains(&name.as_str()) || is_build_noise(&name) {
            continue;
        }
        collect_backup_entry(&path, &name, &mut members);
    }
    members
}

/// One state-dir entry and, for a directory, everything under it.
///
/// `relative` is the path inside `config/`, which is both the member
/// name and what [`archive::link_stays_inside`] judges a link against.
fn collect_backup_entry(path: &Path, relative: &str, members: &mut Vec<Member>) {
    let Ok(meta) = std::fs::symlink_metadata(path) else {
        return;
    };
    let name = format!("{ROOT}/config/{relative}");

    // Checked first, and never followed: `is_dir()`/`is_file()` both
    // resolve the link, so a link to a directory would be recursed into
    // and a link to a file would be copied by value — which is how a
    // link to `~/.ssh` ends up inside a backup.
    if meta.is_symlink() {
        let Ok(target) = std::fs::read_link(path) else {
            return;
        };
        let target = target.to_string_lossy().into_owned();
        if archive::link_stays_inside(Path::new(relative), &target) {
            members.push(Member::Symlink(name, target));
        } else {
            // Neither carried nor dereferenced. Carrying it makes the
            // whole tarball unrestorable — `extract_into` refuses it,
            // as does `tarfile`'s `data` filter — and dereferencing it
            // copies host content into the backup.
            eprintln!(
                "warning: skipped symlink {relative} -> {target} — it points \
                 outside the cage's config dir, or climbs with `..` after a \
                 directory name, which a backup cannot carry; re-create it on \
                 the restore host"
            );
        }
        return;
    }

    if meta.is_dir() {
        members.push(Member::Dir(name));
        for (child, child_path) in read_sorted(path) {
            if is_build_noise(&child) {
                continue;
            }
            collect_backup_entry(&child_path, &format!("{relative}/{child}"), members);
        }
        return;
    }

    if meta.is_file() {
        members.push(Member::FileFrom(name, path.to_owned()));
    }
}

/// A directory's entries as `(file name, path)`, sorted by name.
///
/// Sorted because `write_targz` sorts anyway and a stable walk makes
/// the warnings a backup prints reproducible; empty when the directory
/// cannot be read, which is the "skip rather than fail" above.
fn read_sorted(dir: &Path) -> Vec<(String, PathBuf)> {
    let mut entries: Vec<(String, PathBuf)> = std::fs::read_dir(dir)
        .into_iter()
        .flatten()
        .flatten()
        .map(|entry| {
            (
                entry.file_name().to_string_lossy().into_owned(),
                entry.path(),
            )
        })
        .collect();
    entries.sort();
    entries
}

/// Is the Containerfile the restored `cage.yaml` will build from
/// actually in this archive? `cli.py:593`.
///
/// Deliberately *not* "the state dir held entries beyond the managed
/// config": every state dir has generated siblings — `dns-allowlist.conf`,
/// a scaffold's `AGENTS.md` — so that test could never be false, and a
/// manifest field that is always true tells a restore nothing. A cage
/// with no build step records false, because there is no build context
/// to carry.
///
/// Both halves have to hold: the file has to be *resolvable* inside the
/// state dir, and it has to have been *emitted* as a member. The second
/// is what makes a Containerfile that [`is_build_noise`] filtered out,
/// or one reached through a pruned symlink, report false rather than
/// promising a rebuild the tarball cannot do.
fn build_context_included(state_dir: &Path, members: &[Member]) -> bool {
    let containerfile = backup_containerfile(state_dir);
    let Some(relative) = carried_containerfile(state_dir, &containerfile) else {
        return false;
    };
    let name = format!("{ROOT}/config/{}", relative.display());
    members.iter().any(|member| member.name() == name)
}

/// `container.build.containerfile` from the `cage.yaml` in `dir`, or
/// `""`. `cli.py:616`.
///
/// Reads the document rather than taking the field off a parsed
/// [`Config`]: restore asks this of a directory unpacked from an
/// archive, where there is no loaded config and the document may be one
/// the loader would reject. Every failure is `""`, which means "no
/// build step" and so "nothing to check" — the config loader is what
/// reports a malformed document, a page later and with a better message.
fn backup_containerfile(dir: &Path) -> String {
    let Ok(text) = std::fs::read_to_string(dir.join("cage.yaml")) else {
        return String::new();
    };
    let Ok(raw) = agentcage_core::yaml::load(&text) else {
        return String::new();
    };
    raw.get("container")
        .and_then(|container| container.get("build"))
        .and_then(|build| build.get("containerfile"))
        .and_then(agentcage_core::yaml::Value::as_str)
        .unwrap_or_default()
        .to_owned()
}

/// Resolve `containerfile` inside `dir`, or `None` if it is not carried
/// there. Returns the path *relative to `dir`*.
///
/// Both escaping shapes are refused rather than joined. Rust's
/// `Path::join` discards `dir` entirely when the argument is absolute,
/// and `..` segments
/// climb out, so a naive join reports a file that exists only on the
/// host as one the backup carries. That is the difference between
/// `build_context_included: true` and a restore that can actually build.
fn carried_containerfile(dir: &Path, containerfile: &str) -> Option<PathBuf> {
    if containerfile.is_empty() || Path::new(containerfile).is_absolute() {
        return None;
    }
    let mut relative = PathBuf::new();
    for component in Path::new(containerfile).components() {
        match component {
            std::path::Component::Normal(part) => relative.push(part),
            std::path::Component::CurDir => {}
            // `a/../Containerfile` is accepted (it resolves inside
            // `dir`, and earlier releases accepted it); only a climb
            // that actually leaves `dir` is refused.
            std::path::Component::ParentDir => {
                if !relative.pop() {
                    return None;
                }
            }
            std::path::Component::RootDir | std::path::Component::Prefix(_) => return None,
        }
    }
    if relative.as_os_str().is_empty() {
        return None;
    }
    dir.join(&relative).is_file().then_some(relative)
}

// ─────────────────────────────────────────────────────────
// cage restore
// ─────────────────────────────────────────────────────────

/// What `cage restore` reads out of `manifest.json`.
///
/// Every field is optional, as it has always been, except `cage_name`:
/// a manifest without one is a named refusal.
#[derive(Debug)]
struct Manifest {
    format_version: i64,
    cage_name: String,
    isolation: String,
    secret_keys: Vec<String>,
    secrets_included: bool,
    named_volumes: Vec<String>,
    /// Only ever reported back to the operator, never trusted: the
    /// preflight looks at what the archive *holds*, because a manifest
    /// is the part of a backup a person can edit.
    build_context_included: bool,
}

impl Manifest {
    fn parse(text: &str) -> Option<Self> {
        let value = parse_json(text).ok()?;
        let strings = |key: &str| -> Vec<String> {
            match value.get(key) {
                Some(Json::Array(items)) => items
                    .iter()
                    .filter_map(|item| item.as_str().map(ToOwned::to_owned))
                    .collect(),
                _ => Vec::new(),
            }
        };
        Some(Self {
            format_version: match value.get("format_version") {
                Some(&Json::Int(version)) => version,
                _ => 0,
            },
            cage_name: value.get("cage_name")?.as_str()?.to_owned(),
            isolation: value
                .get("isolation")
                .and_then(Json::as_str)
                .unwrap_or_default()
                .to_owned(),
            secret_keys: strings("secret_keys"),
            secrets_included: value.get("secrets_included").is_some_and(Json::is_truthy),
            named_volumes: strings("named_volumes"),
            build_context_included: value
                .get("build_context_included")
                .is_some_and(Json::is_truthy),
        })
    }
}

/// `cage restore` — the body.
pub(crate) fn restore(ctx: &Ctx, matches: &ArgMatches) -> ExitCode {
    match restore_inner(ctx, matches) {
        Ok(()) => ExitCode::SUCCESS,
        Err(code) => code,
    }
}

#[expect(
    clippy::too_many_lines,
    reason = "one body, matching `cli.py:3473`. As in `create.rs`: every \
              step reads what the previous one wrote, the order is \
              observable from outside, and splitting it would thread \
              half a dozen intermediates through helpers that mean \
              nothing apart from this sequence."
)]
fn restore_inner(ctx: &Ctx, matches: &ArgMatches) -> Result<(), ExitCode> {
    let tarball = PathBuf::from(
        matches
            .get_one::<String>("tarball")
            .expect("required by the parser"),
    );
    let new_name = matches.get_one::<String>("new_name").map(String::as_str);
    let force = matches.get_flag("force");
    let no_start = matches.get_flag("no_start");

    // ── Read manifest ───────────────────────────────────
    //
    // Every unreadable archive — not gzip, truncated, no manifest,
    // malformed manifest — lands on the same one-line refusal. (Earlier
    // releases printed a traceback for a tarball that was not a gzip
    // stream at all.)
    let manifest = match archive::read_member(&tarball, &format!("{ROOT}/manifest.json")) {
        Ok(Some(bytes)) => Manifest::parse(&String::from_utf8_lossy(&bytes)),
        Ok(None) => None,
        Err(error) => {
            eprintln!("error: invalid backup — {error}");
            return Err(ExitCode::from(EXIT_FAILURE));
        }
    };
    let Some(manifest) = manifest else {
        eprintln!("error: invalid backup — missing or corrupt manifest.json");
        return Err(ExitCode::from(EXIT_FAILURE));
    };

    // ── Validate ────────────────────────────────────────
    if manifest.format_version > FORMAT_VERSION {
        eprintln!(
            "error: unsupported backup format version {} \
             (this agentcage supports version {FORMAT_VERSION})",
            manifest.format_version
        );
        return Err(ExitCode::from(EXIT_FAILURE));
    }
    let target = new_name.unwrap_or(&manifest.cage_name).to_owned();
    if !is_valid_cage_name(&target) {
        eprintln!(
            "error: name must be 1-63 lowercase alphanumeric characters or \
             hyphens, starting with a letter or digit (got: '{target}')"
        );
        return Err(ExitCode::from(EXIT_FAILURE));
    }

    // ── Extract ─────────────────────────────────────────
    //
    // Into a 0700 directory: a `--include-secrets` backup holds bare
    // credentials, and `$TMPDIR` is usually world-traversable.
    //
    // Before the `--force` destroy below, and before any secret is
    // created, because every refusal from here to the end of the
    // preflight is a `return Err` — and `--force` destroys the cage and
    // clears its state dir. An abort after that point leaves the host
    // with neither the old cage nor a restored one, and with orphaned
    // `<target>.KEY` podman secrets. That was the bug: the destroy was
    // first and the archive was never even opened until after it.
    let staging = TempDir::new("agentcage-restore-").map_err(|error| {
        eprintln!("error: could not create a staging directory: {error}");
        ExitCode::from(EXIT_FAILURE)
    })?;
    if let Err(error) = archive::extract_into(&tarball, staging.path()) {
        eprintln!("error: invalid backup — {error}");
        return Err(ExitCode::from(EXIT_FAILURE));
    }
    let backup_dir = staging.path().join(ROOT);

    // ── Preflight ───────────────────────────────────────
    //
    // The links first: everything below reads the extracted tree, and
    // this is what makes "a path under `backup_dir`" mean "a file the
    // archive carried".
    if let Err(message) = check_staged_links(&backup_dir) {
        eprintln!("error: invalid backup — {message}");
        return Err(ExitCode::from(EXIT_FAILURE));
    }
    let config_src = backup_dir.join("config");
    if !is_staged_file(&config_src.join("cage.yaml")) {
        eprintln!("error: invalid backup — missing config/cage.yaml");
        return Err(ExitCode::from(EXIT_FAILURE));
    }
    check_restore_build_context(&manifest, &config_src)?;
    let volumes = volumes_to_import(&manifest, &backup_dir).map_err(|message| {
        eprintln!("error: invalid backup — {message}");
        ExitCode::from(EXIT_FAILURE)
    })?;
    let volumes = importable_volumes(&manifest.isolation, volumes, &tarball, no_start);
    // In the preflight, so a refusal comes before `--force` destroys
    // anything and before podman is asked to write anything.
    if let Err(message) = clone_volume_collisions(ctx, &manifest, &target, &config_src, &volumes) {
        eprintln!("error: {message}");
        return Err(ExitCode::from(EXIT_FAILURE));
    }

    // Branches on the *manifest's* `isolation`, not on the archived
    // `cage.yaml`'s and not on anything installed on this host: a
    // restore onto a clean machine has no stored config to read, and
    // the manifest is what says which shape the tarball is.
    //
    // The branch is here, after extraction and the preflight, rather
    // than at the top: both shapes need all four of those steps before
    // the `--force` destroy, and the one thing that must not exist in
    // two copies is that ordering.
    if manifest.isolation == APPLE_CONTAINER {
        return restore_apple(
            ctx,
            &tarball,
            &manifest,
            &target,
            &backup_dir,
            new_name,
            force,
            no_start,
        );
    }

    // ── Handle an existing cage ─────────────────────────
    if ctx.paths.deployment_exists(&target) {
        if !force {
            eprintln!("error: cage '{target}' already exists (use --force to overwrite)");
            return Err(ExitCode::from(EXIT_FAILURE));
        }
        println!("Destroying existing cage '{target}'...");
        // The existing cage's own backend, not the tarball's: restoring
        // over an apple-container cage must tear it down through Apple.
        let backend = ctx.backend_of(&target);
        backend.stop(&target);
        if let Err(error) = backend.destroy_resources(&target, false) {
            eprintln!("warning: {error}");
        }
        if ctx.paths.deployment_exists(&target)
            && let Err(error) = ctx.paths.remove_deployment(&target)
        {
            eprintln!("warning: {error}");
        }
    }

    // A backup never carries the CA, and neither does a restore: one
    // left under this name — by an earlier destroy, or by the
    // best-effort one above — goes before anything is restored.
    if let Err(message) = ctx.purge_stale_ca(&manifest.isolation, &target) {
        eprintln!("error: {message}");
        return Err(ExitCode::from(EXIT_FAILURE));
    }

    // Host podman, on purpose, even for a vm tarball — and unlike
    // `cage backup` that is right rather than merely faithful.
    //
    // `cli.py:3973` builds its handle *here*, after the `--force`
    // destroy has run `state.remove_deployment`, so
    // `_podman_for_cage`'s `deployment_exists` check is false by now
    // (and was false anyway for a restore onto a clean host) and the
    // router answers host on every path a restore can take. There is
    // no reachable input for which it restores into a guest store.
    //
    // That is the correct target, because the guest does not exist yet:
    // the Lima instance is created by the deploy further down. The host
    // store is where a vm cage's secrets are *staged*, and
    // [`VmBackend::bridge_secrets`] mirrors it into the guest on every
    // deploy — so the values arrive, one step later than they look
    // like they do.
    //
    // The gap is a host with no podman store at all, which on this
    // backend means a Mac: every `secret create` fails, so the values
    // are dropped. Measured on one — each one warns and the summary
    // says `Restored 0 secrets.`, so it is visible rather than silent,
    // but the cage still comes back without its secrets. Not fixed here, because the fix
    // is a re-ordering — stage into the guest after the deploy — and it
    // belongs with the backend rather than with this command. Pinned by
    // `a_vm_restore_uses_the_host_store`.
    let podman = agentcage_exec::tools::podman::Podman::new(ctx.runner.as_ref());

    // The config goes first, because where a container cage's values
    // are kept is the restored `cage.yaml`'s decision (`secrets:`), and
    // an encrypted one is a `.cred` blob in the deployment directory
    // that step creates.
    restore_config(ctx, &target, &backup_dir, new_name)?;
    let env = agentcage_cli::secrets::SystemEnv;
    let secret_host = agentcage_cli::secrets::SecretHost::detect(ctx.runner.as_ref(), &env);
    let state_dir = ctx.paths.deployment_dir(&target);
    let restored_config = ctx
        .paths
        .load_deployment_config(&target, &agentcage_cli::hostenv::RealHost)
        .ok();
    // The container backend only. A vm cage's values are staged in the
    // host podman store for `VmBackend::bridge_secrets`, as described
    // above, and that is unchanged here.
    let at_rest = restored_config
        .as_ref()
        .filter(|config| config.isolation == "container")
        .map(|config| RestoreStore {
            config,
            host: &secret_host,
            state_dir: &state_dir,
            platform: agentcage_cli::secrets::Platform::host(),
        });
    restore_secrets(&podman, &manifest, &target, &backup_dir, at_rest.as_ref());

    // ── Build and deploy ────────────────────────────────
    if no_start {
        // The named volumes go in now, not "on first start": nothing
        // runs at first start that could import them, and the
        // extracted tars are deleted with the staging dir when this
        // returns. podman creates and fills a volume without any
        // container, and the cage's unit mounts it by name
        // (`Volume=<name>:<path>`), so the one `cage update` builds
        // finds it — data included — instead of creating an empty
        // one. This cage holds none of them: `--force` stopped the
        // existing one, and the restored one has not started.
        let host = agentcage_cli::cage_podman::CagePodman::Host(
            agentcage_exec::tools::podman::Podman::new(ctx.runner.as_ref()),
        );
        import_volumes(&host, &volumes, &tarball, true);
        println!("Cage state restored. Run: agentcage cage update {target} to build and start.");
    } else {
        let config = ctx
            .paths
            .load_deployment_config(&target, &agentcage_cli::hostenv::RealHost)
            .map_err(|error| {
                eprintln!("error: {error}");
                ExitCode::from(EXIT_FAILURE)
            })?;
        require_known_backend(&config, "cage restore")?;

        if !manifest.secrets_included && !manifest.secret_keys.is_empty() {
            let env = agentcage_cli::secrets::SystemEnv;
            let missing = services::check_secrets(&podman, &ctx.paths, &target, &config, &env);
            if !missing.is_empty() {
                eprintln!(
                    "warning: {} secrets are missing — cage may fail to start",
                    missing.len()
                );
            }
        }

        let config_host_path = ctx.paths.proxy_config_path(&target);
        let backend = ctx.ensure_backend_ready(&config)?;
        // No exclusion, and no pinned octet: the restored cage's own
        // `network_octet` came out of the archived `metadata.json` and
        // may belong to a cage that already exists on *this* host.
        // `cli.py:3640` collects every used octet — including the
        // target's own, which is why the allocator has to be free to
        // move it.
        let used = services::collect_used_octets(&ctx.paths, "");
        services::build_and_deploy(
            &backend,
            &ctx.paths,
            &services::DeployPlan {
                config: &config,
                config_host_path: &config_host_path.display().to_string(),
                deploy_name: &target,
                used_octets: Some(&used),
                network_octet: None,
                quiet: false,
                no_cache: false,
                pull: false,
            },
        )
        .map_err(|error| {
            eprintln!("error: {error}");
            ExitCode::from(EXIT_FAILURE)
        })?;

        // ── Import named volumes ────────────────────────
        //
        // After the deploy and with the cage stopped again. podman does
        // not refuse to import into a volume a running container holds
        // (it merges into it), but the agent must not be writing to the
        // volume mid-import, and it should start on the restored data.
        // The deploy started the cage, which created the volumes, so
        // there is nothing to create here.
        //
        // On `vm` the volumes are in the guest, so only the cage's unit
        // is stopped: `backend.stop` powers the guest off, and its
        // podman with it. Creating a missing one there is cheap
        // insurance, since the import is the only copy of the data.
        if let (false, Some(vm)) = (volumes.is_empty(), backend.as_vm()) {
            if let Err(error) = vm.stop_cage_unit(&target) {
                eprintln!(
                    "warning: {error}; not importing the named volumes. Their data \
                     is in {} under {ROOT}/volumes/",
                    tarball.display()
                );
            } else {
                let guest = agentcage_cli::cage_podman::CagePodman::Guest(
                    agentcage_exec::tools::limactl::VmPodman::new(ctx.runner.as_ref(), &target),
                );
                import_volumes(&guest, &volumes, &tarball, true);
                if let Err(error) = vm.start_cage_unit(&target) {
                    eprintln!("error: {error}");
                    return Err(ExitCode::from(EXIT_FAILURE));
                }
            }
        } else if !volumes.is_empty() {
            let host = agentcage_cli::cage_podman::CagePodman::Host(
                agentcage_exec::tools::podman::Podman::new(ctx.runner.as_ref()),
            );
            backend.stop(&target);
            import_volumes(&host, &volumes, &tarball, false);
            if let Err(error) = backend.start(&config.name, false) {
                eprintln!("error: {error}");
                return Err(ExitCode::from(EXIT_FAILURE));
            }
        }
    }

    restore_capture(ctx, &target, &backup_dir);

    println!("Cage '{target}' restored from {}", tarball.display());
    Ok(())
}

/// `cage restore` on the apple-container backend —
/// `_cage_restore_apple_container`, `cli.py:3505`.
///
/// The mirror of [`backup_apple`], and the mirror is what makes it
/// short: every host-podman step the container path takes is one this
/// backend does not have. There is no secret store to write into — the
/// archive carries no values, so the operator is handed the `export`
/// lines instead — and no volume to import. What is *extra* is the
/// pair of log files, which go back before `start` rather than after,
/// because this backend's `start` creates the logs dir and chmods it
/// to 1777 while leaving whatever is already in it alone. On the
/// container path the capture is restored last, since `build_and_deploy`
/// never touches it.
///
/// Called with extraction and the build-context preflight already
/// done; see the dispatch in [`restore_inner`] for why they are not
/// repeated here.
#[expect(
    clippy::too_many_arguments,
    reason = "the three flags and the three names `cage restore` was \
              invoked with, which is what `_cage_restore_apple_container` \
              takes too (`tarball`, `manifest`, `new_name`, `force`, \
              `no_start`) plus the two things the shared prefix in \
              `restore_inner` has already computed from them — the \
              validated target name and the extracted archive's root. \
              Re-deriving either here would be a second copy of a \
              decision the caller has made."
)]
fn restore_apple(
    ctx: &Ctx,
    tarball: &Path,
    manifest: &Manifest,
    target: &str,
    backup_dir: &Path,
    new_name: Option<&str>,
    force: bool,
    no_start: bool,
) -> Result<(), ExitCode> {
    // ── Handle an existing cage ─────────────────────────
    if ctx.paths.deployment_exists(target) {
        if !force {
            eprintln!("error: cage '{target}' already exists (use --force to overwrite)");
            return Err(ExitCode::from(EXIT_FAILURE));
        }
        println!("Destroying existing cage '{target}'...");
        // The backend of the cage that is *here*, not of the tarball:
        // restoring an apple-container backup over a cage that is
        // currently a container one has to stop and destroy it with
        // podman, or its units and network outlive it. The stored config
        // is loaded for exactly that, falling back to the **apple**
        // backend when it cannot be loaded — not to the container one
        // `Ctx::backend_of` defaults to, because in this branch the
        // tarball is the only evidence of what the cage is.
        //
        // A failed destroy is a warning and the restore continues, which
        // is what the container path above does and what `cage destroy`
        // itself does — a second attempt through a backend that was
        // already ruled out cannot succeed where the first failed, and
        // the state dir is removed either way on the next line.
        let isolation = ctx
            .paths
            .load_deployment_config(target, &agentcage_cli::hostenv::RealHost)
            .map_or_else(|_| APPLE_CONTAINER.to_owned(), |config| config.isolation);
        let backend = ctx.backend_for(&isolation);
        backend.stop(target);
        if let Err(error) = backend.destroy_resources(target, false) {
            eprintln!("warning: {error}");
        }
        if ctx.paths.deployment_exists(target)
            && let Err(error) = ctx.paths.remove_deployment(target)
        {
            eprintln!("warning: {error}");
        }
    }

    // As on the container path: no CA survives into the restored cage.
    if let Err(message) = ctx.purge_stale_ca(APPLE_CONTAINER, target) {
        eprintln!("error: {message}");
        return Err(ExitCode::from(EXIT_FAILURE));
    }

    // ── Secrets, which are the operator's to re-set ─────
    //
    // The whole of this backend's secret restore. There is no store to
    // check a key against, so unlike [`restore_secrets`] this cannot
    // narrow the list to the ones that are actually missing — every
    // recorded name is printed, because from the host's side they are
    // all equally unknowable.
    if !manifest.secret_keys.is_empty() {
        eprintln!(
            "Secrets are env-passed at start on apple-container — set \
             these on the host environment before `cage start`:"
        );
        for key in &manifest.secret_keys {
            eprintln!("  export {key}=<value>");
        }
    }

    restore_config(ctx, target, backup_dir, new_name)?;

    // ── capture.jsonl / audit.jsonl ─────────────────────
    //
    // Into the logs dir the egress microVM bind-mounts, and before the
    // `start` below for the reason in this function's docs. A failure
    // is a warning: the config is already installed, and losing a
    // *log* must not turn a successful restore into a failed one.
    let logs_dir = ctx.paths.apple_logs_dir(target);
    if let Err(error) = std::fs::create_dir_all(&logs_dir) {
        eprintln!("warning: could not create {}: {error}", logs_dir.display());
    }
    for sub in ["capture", "audit"] {
        let source = backup_dir.join(format!("{sub}/{sub}.jsonl"));
        if is_staged_file(&source)
            && let Err(error) = std::fs::copy(&source, logs_dir.join(format!("{sub}.jsonl")))
        {
            eprintln!("warning: could not restore {sub}.jsonl: {error}");
        }
    }

    if no_start {
        println!("Cage state restored. Run: agentcage cage update {target} to build and start.");
        // No volumes to import, with or without `--no-start`: this
        // backend has none, the manifest's list is empty by
        // construction, and [`importable_volumes`] has already warned
        // about any a hand-made one listed.
        return Ok(());
    }

    let config = ctx
        .paths
        .load_deployment_config(target, &agentcage_cli::hostenv::RealHost)
        .map_err(|error| {
            eprintln!("error: {error}");
            ExitCode::from(EXIT_FAILURE)
        })?;

    // Not `build_and_deploy`: that is the container/vm path, with host
    // podman, quadlets and an octet allocator. This drives the apple
    // backend's own build and start directly.
    //
    // The backend is the archive's, unconditionally — not
    // `backend_for(&config.isolation)`.
    // A hand-edited tarball whose manifest says `apple-container` and
    // whose `cage.yaml` says something else would otherwise dispatch
    // on the document and land on a backend that cannot have produced
    // this archive's shape.
    let backend = ctx.backend_for(APPLE_CONTAINER);
    let Some(apple) = backend.as_apple() else {
        eprintln!("error: internal: apple isolation resolved to another backend");
        return Err(ExitCode::from(EXIT_FAILURE));
    };
    apple
        .build_artifacts(&config, target, false, false, false)
        .map_err(|error| report_backend_error(&error))?;
    // Called once, so the `container.volumes` warnings the renderer
    // emits are printed once. (Earlier releases called it twice and
    // printed them twice.)
    let units = apple
        .generate_units(&config, target)
        .map_err(|error| report_backend_error(&error))?;
    apple
        .install_units(&units, false)
        .map_err(|error| report_backend_error(&error))?;
    apple
        .start(target, false)
        .map_err(|error| report_backend_error(&error))?;
    // The archive carried the source cage's metadata, including any
    // `stopped_at`. The restored cage is running now, so that timestamp
    // is stale and `prune --older-than` must not age it by it.
    services::clear_stopped_at(&ctx.paths, target);

    println!("Cage '{target}' restored from {}", tarball.display());
    Ok(())
}

/// A backend failure, reported the way every other command body
/// reports one: the message the backend already phrased for the
/// operator, and click's exit status.
fn report_backend_error(error: &BackendError) -> ExitCode {
    eprintln!("error: {error}");
    ExitCode::from(EXIT_FAILURE)
}

/// Is `path` a regular file — itself, not what a link at `path`
/// reaches?
///
/// What every reader of an extracted backup asks instead of
/// `Path::is_file`, which follows links. `archive::extract_into` keeps
/// an archive's links inside the staging directory and
/// [`check_staged_links`] keeps them inside `config/`, so this is the
/// third check rather than the only one: a reader that copies a staged
/// file into a cage's state, or into a secret, should not depend on
/// either of those to know it is reading the archive's own bytes.
fn is_staged_file(path: &Path) -> bool {
    std::fs::symlink_metadata(path).is_ok_and(|meta| meta.is_file())
}

/// As [`is_staged_file`], for a directory.
fn is_staged_dir(path: &Path) -> bool {
    std::fs::symlink_metadata(path).is_ok_and(|meta| meta.is_dir())
}

/// Refuse an extracted backup holding a symbolic link `cage backup`
/// would not have written.
///
/// `cage backup` writes links in one place, the build context under
/// `config/`, and only ones that stay inside the cage's config dir
/// ([`collect_backup_entry`]). `archive::extract_into` is looser: it
/// judges a link against the whole staging directory, so
/// `secrets/KEY -> ../config/cage.yaml` and `config/x -> ../secrets`
/// both pass it. The first would be read as a secret; the second would
/// be copied into the restored cage's state dir by
/// [`restore_build_context`], where the same text points somewhere
/// else. So, after extraction and before anything reads the tree:
///
/// * a link anywhere but under `config/` is refused, `backup_dir`
///   itself included, and
/// * a link under `config/` must satisfy
///   [`archive::link_stays_inside`] against `config/`, the question
///   `cage backup` asked when it carried it.
///
/// Nothing is followed: the walk descends real directories only.
///
/// # Errors
///
/// The refusal, naming the link, phrased to follow `invalid backup — `.
fn check_staged_links(backup_dir: &Path) -> Result<(), String> {
    fn walk(path: &Path, relative: &Path) -> Result<(), String> {
        let Ok(meta) = std::fs::symlink_metadata(path) else {
            return Ok(());
        };
        if meta.is_symlink() {
            let target = std::fs::read_link(path)
                .map_or_default(|target| target.to_string_lossy().into_owned());
            let inside_config = relative
                .strip_prefix("config")
                .ok()
                .filter(|rest| !rest.as_os_str().is_empty())
                .is_some_and(|rest| archive::link_stays_inside(rest, &target));
            if inside_config {
                return Ok(());
            }
            return Err(format!(
                "{} is a symbolic link to {target:?}. `cage backup` writes \
                 links only under config/, pointing inside it, so this archive \
                 was altered; refusing to restore it",
                Path::new(ROOT).join(relative).display()
            ));
        }
        if meta.is_dir() {
            for (name, child) in read_sorted(path) {
                walk(&child, &relative.join(&name))?;
            }
        }
        Ok(())
    }
    walk(backup_dir, Path::new(""))
}

/// The at-rest store a container cage's archived values are restored
/// into: what [`agentcage_cli::secrets::resolve_store`] needs to make
/// the choice `secret set` and `cage create -s` make.
struct RestoreStore<'a> {
    config: &'a Config,
    host: &'a agentcage_cli::secrets::SecretHost<'a>,
    state_dir: &'a Path,
    platform: agentcage_cli::secrets::Platform,
}

impl RestoreStore<'_> {
    /// Store one value, fail-closed: encrypted with systemd-creds where
    /// the host can, in the podman store only under
    /// `secrets.allow_plaintext` (or `backend: plaintext`), and refused
    /// otherwise. The message never carries the value.
    fn set(
        &self,
        podman: &agentcage_exec::tools::podman::Podman<'_>,
        target: &str,
        key: &str,
        value: &str,
    ) -> Result<(), String> {
        use agentcage_cli::secrets::{plaintext_store_for, resolve_store};
        let mut store = resolve_store(self.config, self.host, Some(podman), "", self.platform)
            .map_err(|error| {
                format!(
                    "refusing to store it: {} (set it with 'agentcage secret set {target} \
                     {key}' once an encrypting backend is available, or set \
                     secrets.allow_plaintext)",
                    error.message()
                )
            })?;
        if let Err(error) = store.set(target, key, value, self.state_dir) {
            if !self.config.secrets.allow_plaintext || store.name() == "plaintext" {
                return Err(error.message());
            }
            eprintln!(
                "warning: {} storage failed: {}",
                store.name(),
                error.message()
            );
            store = plaintext_store_for(self.config, Some(podman));
            store
                .set(target, key, value, self.state_dir)
                .map_err(|error| error.message())?;
        }
        if store.name() == "plaintext" {
            eprintln!("warning: secret '{target}.{key}' stored UNENCRYPTED at rest.");
        }
        Ok(())
    }
}

/// Put the archived secret values back into the cage's secret store, or
/// tell the operator which ones they have to set by hand.
///
/// With `at_rest` (a container cage) each value goes through the store
/// the cage's `secrets:` block selects, as `secret set` would put it.
/// Without it (a vm cage, whose host podman store is only a staging
/// area for the guest) it goes to the podman store, as it always has.
/// A restore used to write every value to the podman store, which keeps
/// it unencrypted on disk, whatever `secrets.allow_plaintext` said.
///
/// Best-effort: a store that cannot be written, or refuses, is a
/// warning, because the config has already been extracted and the
/// operator can set the secrets afterwards. A `return Err` here would
/// leave the cage half-restored with nothing said about it.
///
/// Only a regular file in a real `secrets/` directory is a secret
/// ([`is_staged_file`]). A `secrets/KEY` that is a link would be read
/// through, and whatever host file it reached would be stored as the
/// cage's secret and handed to the agent; it is skipped with a warning.
fn restore_secrets(
    podman: &agentcage_exec::tools::podman::Podman<'_>,
    manifest: &Manifest,
    target: &str,
    backup_dir: &Path,
    at_rest: Option<&RestoreStore<'_>>,
) {
    let secrets_dir = backup_dir.join("secrets");
    if is_staged_dir(&secrets_dir) && manifest.secrets_included {
        let mut files: Vec<PathBuf> = std::fs::read_dir(&secrets_dir)
            .into_iter()
            .flatten()
            .flatten()
            .map(|entry| entry.path())
            .collect();
        files.sort();
        let mut restored = 0usize;
        for file in files {
            let key = file.file_name().map(|n| n.to_string_lossy().into_owned());
            if !is_staged_file(&file) {
                // A directory was always skipped, silently. A link or
                // a device is said out loud: `cage backup` writes
                // neither.
                if !is_staged_dir(&file) {
                    eprintln!(
                        "warning: not restoring secret '{}': the backup's entry \
                         for it is not a regular file",
                        key.unwrap_or_default()
                    );
                }
                continue;
            }
            let (Some(key), Ok(value)) = (key, std::fs::read_to_string(&file)) else {
                continue;
            };
            let outcome = if let Some(store) = at_rest {
                store.set(podman, target, &key, &value)
            } else {
                let full = format!("{target}.{key}");
                if podman.secret_exists(&full).unwrap_or(false) {
                    let _ = podman.secret_remove(&full);
                }
                podman
                    .secret_create(&full, &value)
                    .map_err(|error| error.to_string())
            };
            match outcome {
                Ok(()) => restored += 1,
                Err(error) => eprintln!("warning: could not restore secret '{key}': {error}"),
            }
        }
        println!("Restored {restored} secrets.");
        return;
    }

    if manifest.secrets_included || manifest.secret_keys.is_empty() {
        return;
    }
    let missing: Vec<&String> = manifest
        .secret_keys
        .iter()
        .filter(|key| {
            // A `.cred` blob is the value, for a cage that encrypts.
            let encrypted = at_rest.is_some_and(|store| {
                store
                    .state_dir
                    .join("creds")
                    .join(format!("{key}.cred"))
                    .is_file()
            });
            !encrypted
                && !podman
                    .secret_exists(&format!("{target}.{key}"))
                    .unwrap_or(false)
        })
        .collect();
    if missing.is_empty() {
        return;
    }
    eprintln!("Secrets were not included in this backup. Set them with:");
    for key in missing {
        eprintln!("  agentcage secret set {target} {key}");
    }
}

/// Install the archived `cage.yaml` and `metadata.json`, then
/// regenerate everything derived from them.
///
/// `new_name` is `Some` only for a clone: the `name:` field inside the
/// document has to agree with the directory it is stored under, or
/// every later command addresses the wrong cage. The rewrite goes
/// through the YAML loader and emitter, as it always has, which means
/// it **drops comments** — the one place a restore is not
/// byte-faithful.
fn restore_config(
    ctx: &Ctx,
    target: &str,
    backup_dir: &Path,
    new_name: Option<&str>,
) -> Result<(), ExitCode> {
    let config_src = backup_dir.join("config");
    let cage_yaml = config_src.join("cage.yaml");
    if !is_staged_file(&cage_yaml) {
        eprintln!("error: invalid backup — missing config/cage.yaml");
        return Err(ExitCode::from(EXIT_FAILURE));
    }

    if let Some(new_name) = new_name {
        let text = std::fs::read_to_string(&cage_yaml).map_err(|error| {
            eprintln!("error: {}: {error}", cage_yaml.display());
            ExitCode::from(EXIT_FAILURE)
        })?;
        let mut raw = agentcage_core::yaml::load(&text).map_err(|error| {
            eprintln!("error: invalid backup — config/cage.yaml: {error}");
            ExitCode::from(EXIT_FAILURE)
        })?;
        let Some(mapping) = raw.as_mapping_mut() else {
            eprintln!("error: invalid backup — config/cage.yaml is not a mapping");
            return Err(ExitCode::from(EXIT_FAILURE));
        };
        mapping.insert(
            agentcage_core::yaml::Value::String("name".to_owned()),
            agentcage_core::yaml::Value::String(new_name.to_owned()),
        );
        let dumped = agentcage_core::yaml::dump(&raw).map_err(|error| {
            eprintln!("error: could not rewrite config/cage.yaml: {error}");
            ExitCode::from(EXIT_FAILURE)
        })?;
        std::fs::write(&cage_yaml, dumped).map_err(|error| {
            eprintln!("error: {}: {error}", cage_yaml.display());
            ExitCode::from(EXIT_FAILURE)
        })?;
    }

    // `save_deployment` validates the document before it copies it, so
    // an archive carrying a `cage.yaml` no other command would accept
    // is refused here rather than three steps later in the renderer.
    ctx.paths
        .save_deployment(target, &cage_yaml)
        .map_err(|error| {
            eprintln!("error: {error}");
            ExitCode::from(EXIT_FAILURE)
        })?;

    let metadata_src = config_src.join("metadata.json");
    if is_staged_file(&metadata_src) {
        let dest = ctx.paths.metadata_path(target);
        if let Err(error) = std::fs::copy(&metadata_src, &dest) {
            eprintln!("warning: could not restore metadata.json: {error}");
        }
    }

    // Reinstall the build context. `--force` cleared the state dir via
    // `remove_deployment`, so anything an operator staged there by hand
    // is already gone; the tarball is the only source.
    restore_build_context(&config_src, &ctx.paths.deployment_dir(target));

    // Regenerated, not restored. See the module docs.
    ctx.paths
        .save_proxy_config(target, &ctx.version)
        .map_err(|error| {
            eprintln!("error: {error}");
            ExitCode::from(EXIT_FAILURE)
        })?;
    ctx.paths
        .save_dns_allowlist(target, &agentcage_cli::hostenv::RealHost)
        .map_err(|error| {
            eprintln!("error: {error}");
            ExitCode::from(EXIT_FAILURE)
        })?;
    Ok(())
}

/// Refuse, before anything destructive or expensive happens, a backup
/// that cannot rebuild the cage. `cli.py:662`.
///
/// A `cage.yaml` whose `container.build.containerfile` names a file the
/// archive does not carry cannot be rebuilt on a clean host. Without
/// this the failure surfaces much later as an opaque "local-only image
/// is not present in the local image store" from the backend — and,
/// with `--force`, only *after* the existing cage has been destroyed.
fn check_restore_build_context(manifest: &Manifest, config_src: &Path) -> Result<(), ExitCode> {
    let containerfile = backup_containerfile(config_src);
    if containerfile.is_empty() {
        // No build step: nothing to rebuild and nothing to carry.
        return Ok(());
    }
    if carried_containerfile(config_src, &containerfile).is_some() {
        return Ok(());
    }
    if Path::new(&containerfile).is_absolute() {
        // An absolute containerfile lives outside the cage's state dir,
        // so a backup never carries it; the build reads it straight off
        // the host. Check the path the build will actually use rather
        // than joining it onto `config_src`, which `Path::join` would
        // silently discard.
        if Path::new(&containerfile).is_file() {
            return Ok(());
        }
        eprintln!(
            "error: this backup cannot rebuild the cage — its cage.yaml builds \
             from the absolute path '{containerfile}', which is outside the \
             backup and does not exist on this host.\n  \
             Restore with --no-start, stage the build context into the cage's \
             config dir, point container.build.containerfile at it, and run \
             'agentcage cage update <name>'."
        );
        return Err(ExitCode::from(EXIT_FAILURE));
    }
    // `True`/`False`, the spelling this message has had since earlier
    // releases. (`manifest.json` itself holds JSON `true`/`false`.)
    let flag = if manifest.build_context_included {
        "True"
    } else {
        "False"
    };
    eprintln!(
        "error: this backup cannot rebuild the cage — its cage.yaml builds from \
         '{containerfile}', which the tarball does not contain \
         (build_context_included={flag}).\n  \
         Backups taken before the build context was included omit it. Either \
         re-take the backup with a newer agentcage, or restore with --no-start, \
         stage the build context into the cage's config dir, and run \
         'agentcage cage update <name>'."
    );
    Err(ExitCode::from(EXIT_FAILURE))
}

/// Reinstall a backup's build context into a cage's state dir.
/// `cli.py:653`.
///
/// [`BACKUP_MANAGED_CONFIG`] is skipped because restore installs those
/// three by name — through `save_deployment`, which validates. And
/// [`BACKUP_EXCLUDE`] is skipped *again* here, on the way out: the
/// archive this reads may not be one agentcage wrote, and a hand-made
/// tarball carrying `secret_keys.json` must not be able to plant the
/// keychain index in a restored cage. That is the whole reason the
/// exclusion is applied in both directions rather than only at backup.
fn restore_build_context(config_src: &Path, deploy_dir: &Path) {
    for (name, path) in read_sorted(config_src) {
        if BACKUP_MANAGED_CONFIG.contains(&name.as_str()) || BACKUP_EXCLUDE.contains(&name.as_str())
        {
            continue;
        }
        copy_restored_entry(&path, &deploy_dir.join(&name));
    }
}

/// Copy one extracted entry into the state dir, links as links.
///
/// Best-effort per entry, as the rest of restore is: a build context
/// that is missing a file fails the rebuild with a message about that
/// file, which is better than a restore that refuses at the last step.
fn copy_restored_entry(source: &Path, dest: &Path) {
    let Ok(meta) = std::fs::symlink_metadata(source) else {
        return;
    };

    if meta.is_symlink() {
        let Ok(target) = std::fs::read_link(source) else {
            return;
        };
        // Whatever is in the way, including a directory.
        if std::fs::symlink_metadata(dest).is_ok() {
            let removed = if dest.is_dir() && !dest.is_symlink() {
                std::fs::remove_dir_all(dest)
            } else {
                std::fs::remove_file(dest)
            };
            if removed.is_err() {
                return;
            }
        }
        if let Err(error) = std::os::unix::fs::symlink(&target, dest) {
            eprintln!(
                "warning: could not restore symlink {}: {error}",
                dest.display()
            );
        }
        return;
    }

    if meta.is_dir() {
        if let Err(error) = std::fs::create_dir_all(dest) {
            eprintln!("warning: could not restore {}: {error}", dest.display());
            return;
        }
        for (name, child) in read_sorted(source) {
            copy_restored_entry(&child, &dest.join(&name));
        }
        return;
    }

    if meta.is_file()
        && let Err(error) = std::fs::copy(source, dest)
    {
        eprintln!("warning: could not restore {}: {error}", dest.display());
    }
}

/// The named volumes a restore imports, as `(volume, tar)` pairs, in
/// name order.
///
/// A volume is imported when the manifest lists it **and** the archive
/// carries its `volumes/<name>.tar`, which is exactly what `cage
/// backup` writes: one tar per listed volume. Restore used to import
/// every `*.tar` it found instead, so an archive was a way to write
/// into any podman volume on the host — and the volumes are imported
/// *after* the deploy, so a hand-made `agentcage-certs-<name>.tar`
/// would have replaced the CA the restored cage's egress had just
/// generated with one the archive's author chose
/// (`docs/history/egress-port-plan.md` D11).
///
/// * A manifest entry that is not a name podman accepts
///   ([`is_valid_volume_name`]) refuses the restore. podman would
///   refuse it too, but a name starting with `-` would reach podman's
///   argv first and be parsed as a flag; `cage backup` only ever lists
///   volumes podman created, so such an entry was written by hand.
/// * A name in agentcage's own namespace
///   ([`agentcage_core::quadlets::reserved_volume`]), as a tar or as a
///   manifest entry, refuses the restore. `cage backup` never writes
///   one — `named_volumes` cannot name one — so the archive was
///   altered, and nothing in it is to be trusted.
/// * A tar the manifest does not list is not imported, with a warning.
///   It is not part of the backup, and ignoring it costs nothing.
/// * A listed volume with no tar is skipped with a warning.
///
/// Called in the preflight, so a refusal comes before `--force`
/// destroys anything.
///
/// # Errors
///
/// The refusal, naming the invalid or reserved volume, phrased to
/// follow `invalid backup — `.
fn volumes_to_import(
    manifest: &Manifest,
    backup_dir: &Path,
) -> Result<Vec<(String, PathBuf)>, String> {
    let refusal = |what: String, reason: &str| {
        format!(
            "{what}, a volume reserved for agentcage ({reason}). `cage backup` \
             never writes one, so this archive was altered; refusing to restore it"
        )
    };
    for volume in &manifest.named_volumes {
        if !is_valid_volume_name(volume) {
            return Err(format!(
                "manifest.json lists volume {volume:?}, which is not a podman \
                 volume name (names must match [a-zA-Z0-9][a-zA-Z0-9_.-]*); \
                 refusing to restore it"
            ));
        }
        if let Some(reason) = reserved_volume(volume) {
            return Err(refusal(format!("manifest.json lists '{volume}'"), reason));
        }
    }
    let mut carried: Vec<(String, PathBuf)> = std::fs::read_dir(backup_dir.join("volumes"))
        .into_iter()
        .flatten()
        .flatten()
        .map(|entry| entry.path())
        .filter(|path| path.extension().is_some_and(|ext| ext == "tar"))
        // A `<name>.tar` that is a link would have podman import
        // whatever host file it reaches into the volume.
        .filter(|path| is_staged_file(path))
        .map(|path| {
            let volume = path
                .file_stem()
                .map_or_default(|stem| stem.to_string_lossy().into_owned());
            (volume, path)
        })
        .collect();
    carried.sort();
    let mut import = Vec::new();
    for (volume, path) in carried {
        if let Some(reason) = reserved_volume(&volume) {
            return Err(refusal(format!("it carries volumes/{volume}.tar"), reason));
        }
        if manifest.named_volumes.contains(&volume) {
            import.push((volume, path));
        } else {
            eprintln!(
                "warning: volumes/{volume}.tar is not listed in the backup's \
                 manifest.json; not importing it"
            );
        }
    }
    for volume in &manifest.named_volumes {
        if !import.iter().any(|(name, _)| name == volume) {
            eprintln!(
                "warning: the backup's manifest.json lists volume '{volume}' \
                 but the archive has no volumes/{volume}.tar; skipping it"
            );
        }
    }
    Ok(import)
}

/// The part of `volumes` the archive's backend can import, warning,
/// per volume, about the rest.
///
/// * **`container`**: all of it, into the host's podman, whether or not
///   the restore starts the cage.
/// * **`vm`**: all of it when the restore starts the cage, into its Lima
///   guest once the deploy has created it. With `--no-start` none: the
///   guest does not exist yet, and importing into the *host* store
///   would put the data where the guest's cage never sees it.
/// * **`apple-container`**: none. There are no named volumes;
///   `container.named_volumes` is one of the knobs the backend drops,
///   and its manifest's list is empty by construction.
///
/// The warning says where a skipped volume's data still is: in the
/// archive, which a restore never changes.
fn importable_volumes(
    isolation: &str,
    volumes: Vec<(String, PathBuf)>,
    tarball: &Path,
    no_start: bool,
) -> Vec<(String, PathBuf)> {
    if isolation == "container" || (isolation == "vm" && !no_start) {
        return volumes;
    }
    let reason = match isolation {
        "vm" => {
            "a vm cage's named volumes live in its Lima VM, which `--no-start` \
             does not create. Restore without --no-start to import them"
        }
        APPLE_CONTAINER => "apple-container has no named volumes",
        _ => "only the container backend's named volumes can be imported",
    };
    for (volume, _) in &volumes {
        eprintln!(
            "warning: not importing volume '{volume}': {reason}. Its data stays in \
             {} as {ROOT}/volumes/{volume}.tar",
            tarball.display()
        );
    }
    Vec::new()
}

/// Refuse a clone that would mount a named volume it does not own.
///
/// `--name` rewrites the restored cage's `name:` and nothing else, so a
/// clone keeps the volume names written in the archived `cage.yaml` —
/// which the scaffolds name after the cage (`openclaw` mounts
/// `<name>-workspace` and `<name>-state`). On a host where the original
/// still existed, the restore imported the archive into the original's
/// volumes, and the two cages then mounted the same data: one cage
/// reading and writing another's, across the boundary a cage exists to
/// keep.
///
/// The rule applies to a restore under a name other than the archive's
/// (a clone), on `container`, the one backend whose named volumes are
/// in the host's podman: a `vm` cage's are in its own Lima guest, and
/// apple-container has none. Every volume the clone would import or
/// mount — the manifest's importable list, plus whatever the archived
/// config mounts ([`host_volumes`]) — collides when
///
/// * another deployed cage mounts it, whether or not podman has created
///   it yet (both cages would create, then share, the one volume), or
/// * podman already has it, unless the restore replaces a cage of the
///   target name (`--force`) that mounts it and no other cage does:
///   restoring the archive again over an earlier clone of it.
///
/// "Already has it" rather than "another cage mounts it", because a
/// volume with no cage naming it is still somebody's data: `cage
/// destroy` keeps a cage's named volumes on purpose, so a leftover
/// `<original>-workspace` is the original's data, waiting for it to be
/// restored. Importing a clone's archive into it would not even replace
/// it — `podman volume import` merges into what is there.
///
/// A restore under the archive's own name is not checked: those
/// volumes are that cage's own, and `--force` replacing it imports into
/// them as it always did.
///
/// # Errors
///
/// The refusal, naming each colliding volume and what holds it, and
/// how to go ahead; or that podman or the state dir could not be asked.
fn clone_volume_collisions(
    ctx: &Ctx,
    manifest: &Manifest,
    target: &str,
    config_src: &Path,
    volumes: &[(String, PathBuf)],
) -> Result<(), String> {
    if manifest.isolation != "container" || target == manifest.cage_name {
        return Ok(());
    }
    let archived = std::fs::read_to_string(config_src.join("cage.yaml"))
        .map_err(|error| format!("invalid backup — config/cage.yaml: {error}"))?;
    let mut wanted = host_volumes(&archived);
    wanted.extend(volumes.iter().map(|(volume, _)| volume.clone()));
    if wanted.is_empty() {
        return Ok(());
    }

    let mounted_by = |name: &str| {
        std::fs::read_to_string(ctx.paths.stored_config_path(name))
            .map_or_default(|text| host_volumes(&text))
    };
    let deployed = ctx
        .paths
        .list_deployments()
        .map_err(|error| format!("could not list the deployed cages: {error}"))?;
    let own = if deployed.iter().any(|name| name == target) {
        mounted_by(target)
    } else {
        BTreeSet::new()
    };
    let others: Vec<(String, BTreeSet<String>)> = deployed
        .into_iter()
        .filter(|name| name != target)
        .map(|name| {
            let mounts = mounted_by(&name);
            (name, mounts)
        })
        .collect();

    let podman = agentcage_exec::tools::podman::Podman::new(ctx.runner.as_ref());
    let mut collisions = Vec::new();
    for volume in &wanted {
        let users: Vec<String> = others
            .iter()
            .filter(|(_, mounts)| mounts.contains(volume))
            .map(|(name, _)| format!("'{name}'"))
            .collect();
        let exists = podman.volume_exists(volume).map_err(|error| {
            format!("could not ask podman whether volume '{volume}' exists: {error}")
        })?;
        if !users.is_empty() {
            collisions.push(format!("  {volume} (mounted by cage {})", users.join(", ")));
        } else if exists && !own.contains(volume) {
            collisions.push(format!("  {volume} (already exists)"));
        }
    }
    if collisions.is_empty() {
        return Ok(());
    }
    let original = &manifest.cage_name;
    Err(format!(
        "restoring '{original}' as '{target}' would give the clone volumes it does \
         not own:\n{}\n\
         --name renames the cage, not its volumes: the clone would mount these, \
         and share their data with whatever holds them. Nothing was changed. To go \
         ahead, either:\n  \
         - restore under the archive's own name, '{original}' (with --force if that \
         cage exists: it is replaced), or\n  \
         - give the clone volumes of its own: in the archive, rename each one in \
         config/cage.yaml (container.named_volumes, container.volumes) and, for one \
         the archive carries, in manifest.json's named_volumes and as \
         volumes/<name>.tar, then restore the edited archive, or\n  \
         - if no cage needs a volume that \"already exists\", remove it: podman \
         volume rm <name>",
        collisions.join("\n")
    ))
}

/// The host podman volumes a `cage.yaml` mounts, by name, sorted: the
/// `container.named_volumes` keys, and each `container.volumes` source
/// that is a bare volume name, which podman mounts the same way.
///
/// From the raw document rather than a loaded [`Config`], because
/// loading expands `~` against this host and resolves secrets, and a
/// refusal here should not depend on either. `$VAR` is the exception:
/// a source is expanded first, so `${VOL}:/data` is seen as the volume
/// named by `VOL` — podman mounts the expanded name, and that is the
/// name a clone would share. The substitution is
/// [`agentcage_state::path_expand`]'s CPython-compatible one, against
/// the environment config validation's `env_var_is_set` reads
/// ([`agentcage_cli::hostenv::env_var`]), so an unset variable is left
/// in place, as validation and the renderer leave it, and the literal
/// `$` makes it no volume name at all. A name podman would not accept
/// ([`is_valid_volume_name`]) is skipped: it is not a volume, and it
/// must not reach podman's argv.
///
/// Empty for a config whose `isolation` is not `container`, since a vm
/// cage's volumes are in its Lima guest and apple-container has none;
/// a config with no `isolation:` counts as `container`. Empty, too, for
/// a document that does not parse, which `save_deployment` refuses.
fn host_volumes(cage_yaml: &str) -> BTreeSet<String> {
    use agentcage_core::yaml::Value;

    let Ok(document) = agentcage_core::yaml::load(cage_yaml) else {
        return BTreeSet::new();
    };
    let isolation = document.get("isolation").and_then(Value::as_str);
    if isolation.is_some_and(|isolation| isolation != "container") {
        return BTreeSet::new();
    }
    let Some(container) = document.get("container") else {
        return BTreeSet::new();
    };
    let keys = container
        .get("named_volumes")
        .and_then(Value::as_mapping)
        .into_iter()
        .flat_map(|mapping| mapping.keys())
        .filter_map(Value::as_str)
        .map(str::to_owned);
    let sources = container
        .get("volumes")
        .and_then(Value::as_sequence)
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .map(|spec| {
            // Split first, then expand the source: the renderer does
            // the same, so a value containing `:` cannot move the
            // target or the options.
            let (source, _target, _options) =
                agentcage_core::volume_mounts::split_volume_spec(spec);
            agentcage_state::path_expand::expandvars_with(source, &agentcage_cli::hostenv::env_var)
        });
    keys.chain(sources)
        .filter(|name| is_valid_volume_name(name))
        .collect()
}

/// Import each of `volumes` into the cage's podman, creating it first
/// when `create_missing` and it does not exist.
///
/// podman will not import into a volume it does not know, so
/// `--no-start`, which runs before anything has created the volumes,
/// asks for them to be created; after a deploy the started cage has
/// created them already. A volume that fails is a warning, as it
/// always was — the config is installed by now — and the warning says
/// where the data still is.
fn import_volumes(
    podman: &agentcage_cli::cage_podman::CagePodman<'_>,
    volumes: &[(String, PathBuf)],
    tarball: &Path,
    create_missing: bool,
) {
    if volumes.is_empty() {
        return;
    }
    println!("Importing volumes...");
    for (volume, archive_path) in volumes {
        let created = if create_missing && !podman.volume_exists(volume).unwrap_or(false) {
            podman.volume_create(volume)
        } else {
            Ok(())
        };
        let imported = created
            .and_then(|()| podman.volume_import(volume, &archive_path.display().to_string()));
        match imported {
            Ok(()) => println!("  Imported volume '{volume}'"),
            Err(error) => eprintln!(
                "warning: could not import volume '{volume}': {error}. Its data \
                 is in {} as {ROOT}/volumes/{volume}.tar",
                tarball.display()
            ),
        }
    }
}

/// Copy the archived `capture.jsonl` back into the cage's data dir.
///
/// Last, and best-effort: the cage is already running by the time this
/// happens, and a failure to restore a *log* must not turn a successful
/// restore into a failed one.
fn restore_capture(ctx: &Ctx, target: &str, backup_dir: &Path) {
    let source = backup_dir.join("capture/capture.jsonl");
    if !is_staged_file(&source) {
        return;
    }
    let dest = ctx.paths.capture_file(target);
    // `state.capture_dir` creates the directory on the way past; the
    // Rust `Paths` accessor is pure, so the mkdir is explicit.
    if let Some(parent) = dest.parent()
        && let Err(error) = std::fs::create_dir_all(parent)
    {
        eprintln!("warning: could not restore capture.jsonl: {error}");
        return;
    }
    if let Err(error) = std::fs::copy(&source, &dest) {
        eprintln!("warning: could not restore capture.jsonl: {error}");
    }
}

// ─────────────────────────────────────────────────────────
// shared
// ─────────────────────────────────────────────────────────

/// `^[a-z0-9][a-z0-9-]{0,62}$`, spelled out.
///
/// A restore is the one path that takes a cage name from a *file*
/// rather than from argv, and that name becomes a directory under
/// `~/.config/agentcage/cages/` and a podman secret prefix. `cli.py:3509`
/// checks it for exactly that reason and this is the same check.
fn is_valid_cage_name(name: &str) -> bool {
    let mut chars = name.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    if !first.is_ascii_lowercase() && !first.is_ascii_digit() {
        return false;
    }
    name.len() <= 63 && chars.all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
}

/// `[a-zA-Z0-9][a-zA-Z0-9_.-]*`, podman's own rule for a volume name
/// (`podman volume create` refuses anything else with exactly that
/// pattern), spelled out.
///
/// A restore takes volume names from the archive's `manifest.json` and
/// hands them to `podman volume create` / `import`. Both get them after
/// a `--`, but a name podman would refuse anyway is refused here first,
/// in the preflight, by name — before `--force` has destroyed anything.
fn is_valid_volume_name(name: &str) -> bool {
    let mut chars = name.chars();
    chars.next().is_some_and(|c| c.is_ascii_alphanumeric())
        && chars.all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '-'))
}

/// Add the at-rest store's keys to the runtime store's list, in place.
///
/// A union, and the direction matters in both halves. A key the
/// *runtime* store has but the at-rest store does not is still archived
/// — that is a secret written straight into podman, which is what
/// `secrets.backend: plaintext` does. A key the *at-rest* store has but
/// the runtime store does not used to be dropped from the backup
/// entirely, silently: a secret set on a cage that has not been
/// deployed since has no runtime copy at all, and the key count the
/// command prints came from the same list that was missing it.
///
/// Order is the runtime store's first, then the at-rest store's, so a
/// `container` cage — where the two lists are always equal — keeps the
/// archive member order it has always had.
fn merge_at_rest_keys(stored: &mut Vec<String>, at_rest: &[String]) {
    for key in at_rest {
        if !stored.contains(key) {
            stored.push(key.clone());
        }
    }
}

/// The refusal for an isolation nobody implemented, in the wording
/// every other ported command uses.
///
/// `apple-container` never reaches here — both halves branch to their
/// own body before this — and `vm` stopped being refused in PR E6.
/// What is left is a `cage.yaml` naming a backend that does not exist,
/// which is the same thing
/// [`agentcage_cli::backends::AnyBackend::refusal`] refuses everywhere
/// else.
fn require_known_backend(config: &Config, command: &str) -> Result<(), ExitCode> {
    if config.isolation == "container" || config.isolation == "vm" {
        return Ok(());
    }
    eprintln!(
        "error: `{command}` on the '{}' backend is not ported yet \
         (docs/history/rust-port-plan.md Track E)",
        config.isolation
    );
    Err(ExitCode::from(EXIT_FAILURE))
}

/// The current time as `%Y%m%d-%H%M%S`, in UTC.
///
/// UTC rather than local time (which earlier releases used), and the
/// difference is confined to a *default filename*: there is no
/// timezone database in this binary — `agentcage-core`'s `DateTime` is
/// forty lines of civil-calendar arithmetic written for `--since`, not
/// a date library, and adding one for a filename would be a poor trade.
/// Nothing parses this string; `cage restore` takes the path it is
/// given, and the e2e suite passes `-o`.
fn file_timestamp() -> String {
    let iso = DateTime::now_utc().isoformat();
    // `YYYY-MM-DDTHH:MM:SS…` → `YYYYMMDD-HHMMSS`.
    let (date, rest) = iso.split_at(10);
    let time: String = rest
        .chars()
        .skip(1)
        .take(8)
        .filter(char::is_ascii_digit)
        .collect();
    format!("{}-{time}", date.replace('-', ""))
}

#[cfg(test)]
mod tests {
    use super::{
        Manifest, ROOT, backup_inner, build_context_included, carried_containerfile,
        check_restore_build_context, check_staged_links, clone_volume_collisions, file_timestamp,
        host_volumes, importable_volumes, is_valid_cage_name, is_valid_volume_name,
        merge_at_rest_keys, restore_build_context, restore_capture, restore_config, restore_inner,
        restore_secrets, stage_backup_config, volumes_to_import,
    };
    use crate::cli::context::Ctx;
    use agentcage_cli::archive::{self, Member};
    use agentcage_core::yaml;
    use agentcage_exec::{FakeRunner, Reply};
    use agentcage_state::{Paths, TestDir};
    use std::fs;
    use std::path::{Path, PathBuf};

    const GENERATION: &str = "0.40.1";
    const RICH: &str = "acme-agent";

    fn fixture_root() -> PathBuf {
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../tests/fixtures/state-compat")
            .join(GENERATION)
    }

    fn ctx(dir: &TestDir, fake: FakeRunner) -> Ctx {
        Ctx {
            paths: Paths::under(dir.join("home")),
            runner: Box::new(fake),
            version: GENERATION.to_owned(),
        }
    }

    /// The relay CA the fixture's `cage.yaml` names as
    /// `upstream.ca_file: ~/fixture-ca.pem`. `save_proxy_config`
    /// resolves it for real, so it has to exist under the sandbox home
    /// — the same thing `state_compat.rs` does rather than stubbing the
    /// resolver out.
    fn plant_ca(dir: &TestDir) {
        let home = dir.join("home");
        fs::create_dir_all(&home).unwrap();
        fs::write(
            home.join("fixture-ca.pem"),
            "-----BEGIN CERTIFICATE-----\n\
             TEST-NOT-A-REAL-CERTIFICATE-0001\n\
             -----END CERTIFICATE-----\n",
        )
        .unwrap();
    }

    fn fixture_state(relative: &str) -> String {
        fs::read_to_string(fixture_root().join(relative)).unwrap()
    }

    /// **The compatibility check.** The fixture's
    /// `backup/acme-agent-backup.tar.gz` was produced by an earlier
    /// release's `cage backup --include-secrets`, and
    /// `state_compat.rs` pins its member list and manifest. Restore
    /// that exact archive and assert the tree it leaves behind against
    /// the state fixtures the same release produced.
    ///
    /// The deploy half is not exercised — it needs podman, a kernel and
    /// a network, which is what **e2e phase 5** is for. What is
    /// exercised is everything that decides what lands on disk.
    #[test]
    fn an_earlier_release_backup_restores_onto_the_state_fixtures() {
        let dir = TestDir::new("restore-fixture");
        plant_ca(&dir);
        let fake = FakeRunner::new();
        fake.assume_installed();
        // Three `secret inspect` probes (none exist yet) and three
        // `secret create`s.
        for _ in 0..3 {
            fake.push(Reply::status(1));
            fake.push(Reply::success());
        }
        let ctx = ctx(&dir, fake.clone());

        let tarball = fixture_root().join(format!("backup/{RICH}-backup.tar.gz"));
        let staging = dir.join("staging");
        archive::extract_into(&tarball, &staging).unwrap();
        let backup_dir = staging.join("agentcage-backup");

        let manifest =
            Manifest::parse(&fs::read_to_string(backup_dir.join("manifest.json")).unwrap())
                .expect("the fixture manifest parses");
        assert_eq!(manifest.format_version, 1);
        assert_eq!(manifest.cage_name, RICH);
        assert_eq!(manifest.isolation, "container");
        assert!(manifest.secrets_included);
        assert_eq!(
            manifest.secret_keys,
            [
                "ANTHROPIC_API_KEY",
                "GITHUB_TOKEN",
                "IMAP_PASSWORD",
                "OPENROUTER_API_KEY"
            ]
        );

        let podman = agentcage_exec::tools::podman::Podman::new(ctx.runner.as_ref());
        restore_secrets(&podman, &manifest, RICH, &backup_dir, None);
        restore_config(&ctx, RICH, &backup_dir, None).unwrap();
        restore_capture(&ctx, RICH, &backup_dir);

        // ── The stored config is the fixture's, by parsed value and
        //    key order. `eq_with_key_order` is the same comparison D2
        //    used on the archived copy.
        let stored =
            yaml::load(&fs::read_to_string(ctx.paths.stored_config_path(RICH)).unwrap()).unwrap();
        let expected = yaml::load(&fixture_state(&format!(
            "xdg-config/agentcage/cages/{RICH}/cage.yaml"
        )))
        .unwrap();
        assert!(yaml::eq_with_key_order(&stored, &expected));

        // ── metadata.json comes through byte-for-byte: it is copied,
        //    not regenerated, and `network_octet` has to survive.
        assert_eq!(
            fs::read_to_string(ctx.paths.metadata_path(RICH)).unwrap(),
            fixture_state(&format!("xdg-config/agentcage/cages/{RICH}/metadata.json"))
        );

        // ── The derived files are *regenerated*, and they come out
        //    equal to what the earlier release's generator wrote.
        assert!(yaml::eq_with_key_order(
            &yaml::load(&fs::read_to_string(ctx.paths.proxy_config_path(RICH)).unwrap()).unwrap(),
            &yaml::load(&fixture_state(&format!(
                "xdg-config/agentcage/cages/{RICH}/proxy-config.yaml"
            )))
            .unwrap()
        ));
        assert_eq!(
            fs::read_to_string(ctx.paths.dns_allowlist_path(RICH)).unwrap(),
            fixture_state(&format!(
                "xdg-config/agentcage/cages/{RICH}/dns-allowlist.conf"
            ))
        );

        // ── capture.jsonl is restored verbatim into the data root.
        assert_eq!(
            fs::read_to_string(ctx.paths.capture_file(RICH)).unwrap(),
            fixture_state(&format!("xdg-data/agentcage/{RICH}/capture/capture.jsonl"))
        );

        // ── And the three secrets the archive carried went into the
        //    store with their bare values, on stdin rather than in argv.
        let calls = fake.calls();
        let creates: Vec<_> = calls
            .iter()
            .filter(|call| call.argv().get(1).is_some_and(|arg| arg == "secret"))
            .filter(|call| call.argv().get(2).is_some_and(|arg| arg == "create"))
            .collect();
        assert_eq!(creates.len(), 3);
        assert_eq!(
            creates[0].argv(),
            [
                "podman",
                "secret",
                "create",
                "acme-agent.ANTHROPIC_API_KEY",
                "-"
            ]
        );
        assert_eq!(
            creates[0].stdin_text().as_deref(),
            Some("TEST-NOT-A-REAL-SECRET-0001")
        );
        assert_eq!(creates[1].argv()[3], "acme-agent.GITHUB_TOKEN".to_owned());
        assert_eq!(creates[2].argv()[3], "acme-agent.IMAP_PASSWORD".to_owned());
    }

    /// A clone lands under the new name *and* the document's own `name:`
    /// field is rewritten, because everything downstream reads the
    /// field rather than the directory.
    #[test]
    fn a_renamed_restore_rewrites_the_name_inside_the_document() {
        let dir = TestDir::new("restore-rename");
        plant_ca(&dir);
        let fake = FakeRunner::new();
        fake.assume_installed();
        let ctx = ctx(&dir, fake);

        let tarball = fixture_root().join(format!("backup/{RICH}-backup.tar.gz"));
        let staging = dir.join("staging");
        archive::extract_into(&tarball, &staging).unwrap();
        let backup_dir = staging.join("agentcage-backup");

        restore_config(&ctx, "acme-clone", &backup_dir, Some("acme-clone")).unwrap();

        let stored =
            yaml::load(&fs::read_to_string(ctx.paths.stored_config_path("acme-clone")).unwrap())
                .unwrap();
        assert_eq!(
            stored.get("name").and_then(yaml::Value::as_str),
            Some("acme-clone")
        );
        assert!(!ctx.paths.deployment_exists(RICH));
    }

    /// A backup with no `config/cage.yaml` is refused before anything
    /// is written, which is the difference between an invalid archive
    /// and a half-created cage.
    #[test]
    fn a_backup_without_a_config_is_refused() {
        let dir = TestDir::new("restore-noconfig");
        let fake = FakeRunner::new();
        fake.assume_installed();
        let ctx = ctx(&dir, fake);
        let empty = dir.join("empty");
        fs::create_dir_all(&empty).unwrap();
        assert!(restore_config(&ctx, "x", &empty, None).is_err());
        assert!(!ctx.paths.deployment_exists("x"));
    }

    /// Round-trip: back a cage up with the Rust writer, and the archive
    /// it produces is one the Rust reader restores onto an equal tree.
    /// The member list is asserted against the twelve names PR D2
    /// pinned, minus the three the fake store does not hold.
    #[test]
    fn a_rust_made_backup_round_trips() {
        let dir = TestDir::new("backup-roundtrip");
        plant_ca(&dir);
        let fake = FakeRunner::new();
        fake.assume_installed();
        let ctx = ctx(&dir, fake);

        // A cage on disk: the fixture's own config and metadata.
        let source = dir.join("cage.yaml");
        fs::write(
            &source,
            fixture_state(&format!("xdg-config/agentcage/cages/{RICH}/cage.yaml")),
        )
        .unwrap();
        ctx.paths.save_deployment(RICH, &source).unwrap();
        fs::write(
            ctx.paths.metadata_path(RICH),
            fixture_state(&format!("xdg-config/agentcage/cages/{RICH}/metadata.json")),
        )
        .unwrap();
        ctx.paths.save_proxy_config(RICH, GENERATION).unwrap();
        fs::create_dir_all(ctx.paths.capture_dir(RICH)).unwrap();
        fs::write(
            ctx.paths.capture_file(RICH),
            fixture_state(&format!("xdg-data/agentcage/{RICH}/capture/capture.jsonl")),
        )
        .unwrap();

        let out = dir.join("out.tar.gz");
        let fake = FakeRunner::new();
        fake.assume_installed();
        // `podman secret ls` — an empty store — then `volume exists`
        // for the cage's one named volume, which says no.
        fake.push(Reply::ok(""));
        fake.push(Reply::status(1));
        let ctx = Ctx {
            paths: ctx.paths,
            runner: Box::new(fake),
            version: GENERATION.to_owned(),
        };

        let matches = crate::cli::command(false)
            .try_get_matches_from([
                "agentcage",
                "cage",
                "backup",
                RICH,
                "-o",
                &out.display().to_string(),
            ])
            .unwrap();
        let leaf = matches
            .subcommand()
            .and_then(|(_, sub)| sub.subcommand())
            .map(|(_, leaf)| leaf)
            .unwrap();
        assert!(backup_inner(&ctx, leaf).is_ok());

        assert_eq!(
            archive::member_names(&out).unwrap(),
            [
                "agentcage-backup/capture",
                "agentcage-backup/capture/capture.jsonl",
                "agentcage-backup/config",
                "agentcage-backup/config/cage.yaml",
                "agentcage-backup/config/metadata.json",
                "agentcage-backup/config/proxy-config.yaml",
                "agentcage-backup/manifest.json",
                "agentcage-backup/volumes",
            ]
        );

        // And two backups of an unchanged cage are the same bytes.
        let again = dir.join("again.tar.gz");
        let fake = FakeRunner::new();
        fake.assume_installed();
        fake.push(Reply::ok(""));
        fake.push(Reply::status(1));
        let ctx = Ctx {
            paths: ctx.paths,
            runner: Box::new(fake),
            version: GENERATION.to_owned(),
        };
        let matches = crate::cli::command(false)
            .try_get_matches_from([
                "agentcage",
                "cage",
                "backup",
                RICH,
                "-o",
                &again.display().to_string(),
            ])
            .unwrap();
        let leaf = matches
            .subcommand()
            .and_then(|(_, sub)| sub.subcommand())
            .map(|(_, leaf)| leaf)
            .unwrap();
        assert!(backup_inner(&ctx, leaf).is_ok());
        // The manifest's timestamp is the one field that moves, so the
        // comparison is member-wise with it excluded — the same thing
        // `gen-state-fixtures.py:1019` does when it diffs a tarball.
        for name in ["config/cage.yaml", "config/proxy-config.yaml"] {
            let full = format!("agentcage-backup/{name}");
            assert_eq!(
                archive::read_member(&out, &full).unwrap(),
                archive::read_member(&again, &full).unwrap(),
                "{name}"
            );
        }
    }

    // ─────────────────────────────────────────────────────
    // the build context
    // ─────────────────────────────────────────────────────

    /// A cage that builds from a Containerfile staged in its state dir.
    const CAGE_YAML_BUILD: &str = "\
name: acme-agent
container:
  image: docker.io/library/node:22-slim
  build:
    containerfile: Containerfile
";

    /// The same cage with no build step, which is the common case and
    /// the one whose `build_context_included` must be false.
    const CAGE_YAML_NO_BUILD: &str = "\
name: acme-agent
container:
  image: docker.io/library/node:22-slim
";

    /// A cage's state dir as it looks on disk, generated siblings and
    /// all. The two that matter are `fingerprint.json` and
    /// `secret_keys.json`: every real state dir has them, so every test
    /// here starts with the two entries that must not travel.
    fn fake_state_dir(root: &Path, cage_yaml: &str, containerfile: bool) -> PathBuf {
        fs::create_dir_all(root).unwrap();
        fs::write(root.join("cage.yaml"), cage_yaml).unwrap();
        fs::write(root.join("metadata.json"), "{\"network_octet\": 42}\n").unwrap();
        fs::write(root.join("proxy-config.yaml"), "listen: 8080\n").unwrap();
        fs::write(
            root.join("dns-allowlist.conf"),
            "server=/example.com/1.1.1.1\n",
        )
        .unwrap();
        fs::write(root.join("fingerprint.json"), "{\"fingerprint\": \"x\"}").unwrap();
        fs::write(root.join("secret_keys.json"), "[\"API_KEY\"]").unwrap();
        if containerfile {
            fs::write(
                root.join("Containerfile"),
                "FROM scratch\nCOPY skills /skills\n",
            )
            .unwrap();
            fs::create_dir_all(root.join("skills")).unwrap();
            fs::write(root.join("skills/tool.py"), "print('hi')\n").unwrap();
        }
        root.to_owned()
    }

    /// The member names [`stage_backup_config`] produces, with the
    /// `agentcage-backup/config/` prefix stripped for legibility.
    fn staged_names(state_dir: &Path) -> Vec<String> {
        stage_backup_config(state_dir)
            .iter()
            .filter_map(|member| {
                member
                    .name()
                    .strip_prefix(&format!("{ROOT}/config/"))
                    .map(ToOwned::to_owned)
            })
            .collect()
    }

    /// **The security-critical one.** `secret_keys.json` is the keychain
    /// store's *name index*, and the values it names live in the host
    /// keychain and never travel. Restoring the index onto a clean host
    /// would advertise every key as stored while none is, which makes
    /// `cage update`'s fail-closed missing-secrets check pass vacuously
    /// and starts the cage with no secrets at all.
    ///
    /// `fingerprint.json` is the same shape of bug one step down: it
    /// describes the *source* host's build, so a restored cage looks
    /// already up to date and skips the rebuild it needs.
    #[test]
    fn the_secret_index_and_the_fingerprint_never_travel() {
        let dir = TestDir::new("backup-exclude");
        let state = fake_state_dir(&dir.join("state"), CAGE_YAML_BUILD, true);
        let names = staged_names(&state);

        assert!(!names.iter().any(|n| n == "secret_keys.json"), "{names:?}");
        assert!(!names.iter().any(|n| n == "fingerprint.json"), "{names:?}");
        // ... while the build context itself is carried, which is the
        // whole reason the allowlist became an exclusion list.
        assert!(names.iter().any(|n| n == "Containerfile"), "{names:?}");
        assert!(names.iter().any(|n| n == "skills/tool.py"), "{names:?}");
        // ... and so are the generated siblings a restore wants.
        assert!(names.iter().any(|n| n == "dns-allowlist.conf"), "{names:?}");
    }

    /// Credential material, in a backup taken without
    /// `--include-secrets` and in one taken with it: `creds/` and the
    /// plaintext hand-off are excluded unconditionally, because the
    /// `secrets/` member is the only sanctioned way a value travels.
    #[test]
    fn credential_material_never_travels() {
        let dir = TestDir::new("backup-creds");
        let state = fake_state_dir(&dir.join("state"), CAGE_YAML_BUILD, true);
        fs::create_dir_all(state.join("creds")).unwrap();
        fs::write(state.join("creds/token"), "sekrit").unwrap();
        fs::write(
            state.join("pending_secrets.json"),
            "{\"API_KEY\": \"sk-1\"}",
        )
        .unwrap();
        fs::create_dir_all(state.join("cage-env")).unwrap();
        fs::write(state.join("cage-env/placeholders.env"), "A=1\n").unwrap();

        let names = staged_names(&state);
        assert!(!names.iter().any(|n| n.contains("creds")), "{names:?}");
        assert!(
            !names.iter().any(|n| n.contains("pending_secrets")),
            "{names:?}"
        );
        assert!(!names.iter().any(|n| n.contains("cage-env")), "{names:?}");
    }

    /// Outcome one of three: the cage builds, and the Containerfile it
    /// builds from is in the archive.
    #[test]
    fn build_context_included_is_true_when_the_containerfile_is_carried() {
        let dir = TestDir::new("backup-ctx-true");
        let state = fake_state_dir(&dir.join("state"), CAGE_YAML_BUILD, true);
        assert!(build_context_included(&state, &stage_backup_config(&state)));
    }

    /// Outcome two: no build step, so there is no context to carry.
    ///
    /// This is the case that makes the flag worth having. It is
    /// deliberately *not* "the state dir held entries beyond the three
    /// managed config files" — every state dir has generated siblings,
    /// so that test could never be false and the flag would be a
    /// constant.
    #[test]
    fn build_context_included_is_false_without_a_build_step() {
        let dir = TestDir::new("backup-ctx-nobuild");
        let state = fake_state_dir(&dir.join("state"), CAGE_YAML_NO_BUILD, false);
        fs::write(state.join("AGENTS.md"), "# agents\n").unwrap();

        let members = stage_backup_config(&state);
        assert!(!build_context_included(&state, &members));
        // The extra files still travel; only the flag is about the build.
        assert!(staged_names(&state).iter().any(|n| n == "AGENTS.md"));
    }

    /// Outcome three: the cage builds, but the Containerfile is not
    /// there. This is the old contextless tarball, and reporting it as
    /// true is what sends a restore into an opaque backend failure.
    #[test]
    fn build_context_included_is_false_when_the_containerfile_is_missing() {
        let dir = TestDir::new("backup-ctx-missing");
        let state = fake_state_dir(&dir.join("state"), CAGE_YAML_BUILD, false);
        assert!(!build_context_included(
            &state,
            &stage_backup_config(&state)
        ));
    }

    /// The ignore list applies to the *top level* of the state dir too,
    /// not only inside the directories a recursive copy walks — which
    /// is where a `__pycache__/` or a soft-deleted
    /// `Containerfile.deleted.<ts>` actually lives.
    #[test]
    fn top_level_build_noise_is_ignored() {
        let dir = TestDir::new("backup-noise");
        let state = fake_state_dir(&dir.join("state"), CAGE_YAML_BUILD, true);
        fs::create_dir_all(state.join("__pycache__")).unwrap();
        fs::write(state.join("__pycache__/junk.pyc"), "x").unwrap();
        fs::write(state.join("Containerfile.deleted.20260101-000000"), "old").unwrap();
        // ... and inside a directory, which is the case that already
        // worked and must keep working.
        fs::create_dir_all(state.join("skills/__pycache__")).unwrap();
        fs::write(state.join("skills/__pycache__/t.pyc"), "x").unwrap();

        let names = staged_names(&state);
        assert!(
            !names.iter().any(|n| n.contains("__pycache__")),
            "{names:?}"
        );
        assert!(!names.iter().any(|n| n.contains(".deleted.")), "{names:?}");
        assert!(names.iter().any(|n| n == "Containerfile"), "{names:?}");
    }

    /// A link that stays inside the config dir is carried as a link; one
    /// that points out of it is dropped with a warning.
    ///
    /// Neither alternative is acceptable. Carrying the escaping link
    /// makes the *whole* tarball unrestorable — `extract_into` refuses
    /// it and so does `tarfile`'s `data` filter — and dereferencing it
    /// copies whatever it points at, which here is a private key, into
    /// the backup.
    #[test]
    fn escaping_symlinks_are_pruned_and_in_tree_ones_are_kept() {
        let dir = TestDir::new("backup-symlinks");
        fs::write(dir.join("id_rsa"), "PRIVATE KEY").unwrap();
        let state = fake_state_dir(&dir.join("state"), CAGE_YAML_BUILD, true);
        std::os::unix::fs::symlink("tool.py", state.join("skills/alias.py")).unwrap();
        std::os::unix::fs::symlink("nowhere.txt", state.join("dangling")).unwrap();
        std::os::unix::fs::symlink(dir.join("id_rsa"), state.join("host-link")).unwrap();
        std::os::unix::fs::symlink("../../id_rsa", state.join("skills/escape")).unwrap();

        let members = stage_backup_config(&state);
        let names = staged_names(&state);

        assert!(names.iter().any(|n| n == "skills/alias.py"), "{names:?}");
        // Dangling is fine: nothing is ever followed.
        assert!(names.iter().any(|n| n == "dangling"), "{names:?}");
        assert!(!names.iter().any(|n| n == "host-link"), "{names:?}");
        assert!(!names.iter().any(|n| n == "skills/escape"), "{names:?}");

        // The kept ones are links, not copies — a dereferenced
        // `alias.py` would be a `FileFrom` holding `tool.py`'s bytes.
        assert!(members.iter().any(|m| matches!(
            m,
            Member::Symlink(name, target)
                if name.ends_with("config/skills/alias.py") && target == "tool.py"
        )));

        // And the archive they produce is one the reader accepts, with
        // no trace of the file the escaping links pointed at.
        let out = dir.join("out.tar.gz");
        archive::write_targz(&out, &members).unwrap();
        let extracted = dir.join("extracted");
        archive::extract_into(&out, &extracted).unwrap();
        let config = extracted.join("agentcage-backup/config");
        assert!(
            fs::symlink_metadata(config.join("skills/alias.py"))
                .unwrap()
                .is_symlink()
        );
        assert!(!config.join("host-link").exists());
        for name in archive::member_names(&out).unwrap() {
            if let Ok(Some(bytes)) = archive::read_member(&out, &name) {
                assert!(
                    !bytes.windows(11).any(|w| w == b"PRIVATE KEY"),
                    "{name} carries host content"
                );
            }
        }
    }

    /// `Path::join` silently discards its left side when the right side
    /// is absolute, and `..` segments climb out of it — so a naive join
    /// reports a file that exists only on the host as one the backup
    /// carries. Both shapes are refused.
    #[test]
    fn carried_containerfile_rejects_absolute_and_escaping_paths() {
        let dir = TestDir::new("backup-cf-paths");
        let config = dir.join("config");
        fs::create_dir_all(&config).unwrap();
        fs::write(config.join("Containerfile"), "FROM scratch\n").unwrap();
        let outside = dir.join("Containerfile");
        fs::write(&outside, "FROM scratch\n").unwrap();

        assert_eq!(
            carried_containerfile(&config, "Containerfile"),
            Some(PathBuf::from("Containerfile"))
        );
        assert_eq!(
            carried_containerfile(&config, "./Containerfile"),
            Some(PathBuf::from("Containerfile"))
        );
        // Climbs out and lands on a file that really exists — which is
        // exactly the case a join would have reported as carried.
        assert_eq!(carried_containerfile(&config, "../Containerfile"), None);
        assert_eq!(
            carried_containerfile(&config, &outside.display().to_string()),
            None
        );
        assert_eq!(carried_containerfile(&config, "/etc/passwd"), None);
        assert_eq!(carried_containerfile(&config, ""), None);
        assert_eq!(carried_containerfile(&config, "nope"), None);
    }

    /// The preflight's three answers, on the extracted `config/` a
    /// restore actually sees.
    #[test]
    fn the_preflight_refuses_only_a_tarball_that_cannot_rebuild() {
        let dir = TestDir::new("restore-preflight");

        let carried = fake_state_dir(&dir.join("carried"), CAGE_YAML_BUILD, true);
        assert!(check_restore_build_context(&manifest_with(false), &carried).is_ok());

        let no_build = fake_state_dir(&dir.join("nobuild"), CAGE_YAML_NO_BUILD, false);
        assert!(check_restore_build_context(&manifest_with(false), &no_build).is_ok());

        let contextless = fake_state_dir(&dir.join("contextless"), CAGE_YAML_BUILD, false);
        assert!(check_restore_build_context(&manifest_with(false), &contextless).is_err());

        // An absolute containerfile is resolved against the *host*, not
        // joined onto the backup dir: present it passes, missing it is
        // refused with a different message.
        let host_cf = dir.join("elsewhere/Containerfile");
        fs::create_dir_all(host_cf.parent().unwrap()).unwrap();
        fs::write(&host_cf, "FROM scratch\n").unwrap();
        let absolute = fake_state_dir(
            &dir.join("absolute"),
            &format!(
                "name: acme-agent\ncontainer:\n  build:\n    containerfile: {}\n",
                host_cf.display()
            ),
            false,
        );
        assert!(check_restore_build_context(&manifest_with(false), &absolute).is_ok());

        let gone = fake_state_dir(
            &dir.join("gone"),
            &format!(
                "name: acme-agent\ncontainer:\n  build:\n    containerfile: {}\n",
                dir.join("missing/Containerfile").display()
            ),
            false,
        );
        assert!(check_restore_build_context(&manifest_with(false), &gone).is_err());
    }

    /// A manifest carrying nothing but the fields the preflight reports.
    fn manifest_with(build_context_included: bool) -> Manifest {
        Manifest {
            format_version: 1,
            cage_name: RICH.to_owned(),
            isolation: "container".to_owned(),
            secret_keys: Vec::new(),
            secrets_included: false,
            named_volumes: Vec::new(),
            build_context_included,
        }
    }

    /// The exclusion is applied on the way *out* as well as on the way
    /// in, so a hand-crafted tarball cannot plant the keychain name
    /// index or a foreign fingerprint in a restored cage. A tarball is
    /// the one artifact in this program that arrives from outside it.
    #[test]
    fn a_hand_crafted_tarball_cannot_reinstall_the_excluded_entries() {
        let dir = TestDir::new("restore-smuggle");
        let config_src = fake_state_dir(&dir.join("config"), CAGE_YAML_NO_BUILD, false);
        fs::create_dir_all(config_src.join("creds")).unwrap();
        fs::write(config_src.join("creds/token"), "sekrit").unwrap();

        let deploy = dir.join("deploy");
        fs::create_dir_all(&deploy).unwrap();
        restore_build_context(&config_src, &deploy);

        assert!(!deploy.join("secret_keys.json").exists());
        assert!(!deploy.join("fingerprint.json").exists());
        assert!(!deploy.join("creds").exists());
        // The three managed config files are installed by name, through
        // `save_deployment`, not by this.
        assert!(!deploy.join("cage.yaml").exists());
        assert!(!deploy.join("metadata.json").exists());
        assert!(!deploy.join("proxy-config.yaml").exists());
        // Everything else does come through.
        assert!(deploy.join("dns-allowlist.conf").is_file());
    }

    /// A build context survives the round trip: backed up from a state
    /// dir, restored into one, with its directory tree and its in-tree
    /// links intact and none of the excluded state along for the ride.
    #[test]
    fn a_build_context_round_trips() {
        let dir = TestDir::new("backup-ctx-roundtrip");
        let state = fake_state_dir(&dir.join("state"), CAGE_YAML_BUILD, true);
        std::os::unix::fs::symlink("tool.py", state.join("skills/alias.py")).unwrap();

        let out = dir.join("out.tar.gz");
        archive::write_targz(&out, &stage_backup_config(&state)).unwrap();

        let staging = dir.join("staging");
        archive::extract_into(&out, &staging).unwrap();
        let config_src = staging.join("agentcage-backup/config");
        let deploy = dir.join("deploy");
        fs::create_dir_all(&deploy).unwrap();
        restore_build_context(&config_src, &deploy);

        assert_eq!(
            fs::read_to_string(deploy.join("Containerfile")).unwrap(),
            "FROM scratch\nCOPY skills /skills\n"
        );
        assert_eq!(
            fs::read_to_string(deploy.join("skills/tool.py")).unwrap(),
            "print('hi')\n"
        );
        assert!(
            fs::symlink_metadata(deploy.join("skills/alias.py"))
                .unwrap()
                .is_symlink()
        );
        assert!(!deploy.join("secret_keys.json").exists());
        assert!(!deploy.join("fingerprint.json").exists());
    }

    /// **The ordering fix.** `--force` destroys the existing cage and
    /// clears its state dir; the preflight refuses a tarball that
    /// cannot rebuild. Run in the wrong order that leaves the host with
    /// neither the old cage nor a restored one — and with orphaned
    /// `<target>.KEY` podman secrets. So extraction and the preflight
    /// come first, and a refusal costs nothing.
    #[test]
    fn a_forced_restore_of_a_contextless_tarball_keeps_the_existing_cage() {
        let dir = TestDir::new("restore-force-contextless");
        plant_ca(&dir);
        let fake = FakeRunner::new();
        fake.assume_installed();
        let ctx = ctx(&dir, fake.clone());

        // An existing cage, which must still be here afterwards.
        let source = dir.join("cage.yaml");
        fs::write(
            &source,
            fixture_state(&format!("xdg-config/agentcage/cages/{RICH}/cage.yaml")),
        )
        .unwrap();
        ctx.paths.save_deployment(RICH, &source).unwrap();
        let before = fs::read_to_string(ctx.paths.stored_config_path(RICH)).unwrap();

        // A backup from before build contexts were carried: its
        // cage.yaml builds from a Containerfile the tarball omits.
        let tarball = dir.join("old.tar.gz");
        archive::write_targz(
            &tarball,
            &[
                Member::Dir(format!("{ROOT}/config")),
                Member::File(
                    format!("{ROOT}/config/cage.yaml"),
                    CAGE_YAML_BUILD.as_bytes().to_vec(),
                ),
                Member::File(
                    format!("{ROOT}/manifest.json"),
                    format!(
                        "{{\"format_version\": 1, \"cage_name\": \"{RICH}\", \
                          \"isolation\": \"container\", \
                          \"secret_keys\": [\"API_KEY\"], \
                          \"secrets_included\": true}}\n"
                    )
                    .into_bytes(),
                ),
            ],
        )
        .unwrap();

        let matches = crate::cli::command(false)
            .try_get_matches_from([
                "agentcage",
                "cage",
                "restore",
                &tarball.display().to_string(),
                "--force",
            ])
            .unwrap();
        let leaf = matches
            .subcommand()
            .and_then(|(_, sub)| sub.subcommand())
            .map(|(_, leaf)| leaf)
            .unwrap();
        assert!(restore_inner(&ctx, leaf).is_err());

        // The cage is untouched: still deployed, same document.
        assert!(ctx.paths.deployment_exists(RICH));
        assert_eq!(
            fs::read_to_string(ctx.paths.stored_config_path(RICH)).unwrap(),
            before
        );
        // Nothing was stopped, destroyed, or written to the secret
        // store — the refusal happened before any of it could run.
        let calls = fake.calls();
        let verbs: Vec<String> = calls
            .iter()
            .map(|call| call.argv().join(" "))
            .filter(|argv| {
                argv.contains("secret create") || argv.contains("stop") || argv.contains("rm")
            })
            .collect();
        assert!(verbs.is_empty(), "{verbs:?}");
    }

    /// A container backup of a cage with no build step, its manifest
    /// listing `listed` and its `volumes/` holding one (empty) tar per
    /// entry of `tars`.
    fn backup_with_volumes(tarball: &Path, listed: &[&str], tars: &[&str]) {
        backup_with_volumes_on(tarball, "container", listed, tars);
    }

    /// [`backup_with_volumes`], for the backend `isolation` (in the
    /// manifest and in the archived `cage.yaml` alike).
    fn backup_with_volumes_on(tarball: &Path, isolation: &str, listed: &[&str], tars: &[&str]) {
        backup_with_config(
            tarball,
            isolation,
            &format!("{CAGE_YAML_NO_BUILD}isolation: {isolation}\n"),
            listed,
            tars,
        );
    }

    /// [`backup_with_volumes_on`], archiving `cage_yaml` as the cage's
    /// config.
    fn backup_with_config(
        tarball: &Path,
        isolation: &str,
        cage_yaml: &str,
        listed: &[&str],
        tars: &[&str],
    ) {
        let listed: Vec<String> = listed.iter().map(|name| format!("\"{name}\"")).collect();
        let mut members = vec![
            Member::Dir(format!("{ROOT}/config")),
            Member::File(
                format!("{ROOT}/config/cage.yaml"),
                cage_yaml.as_bytes().to_vec(),
            ),
            Member::File(
                format!("{ROOT}/manifest.json"),
                format!(
                    "{{\"format_version\": 1, \"cage_name\": \"{RICH}\", \
                      \"isolation\": \"{isolation}\", \"named_volumes\": [{}]}}\n",
                    listed.join(", ")
                )
                .into_bytes(),
            ),
            Member::Dir(format!("{ROOT}/volumes")),
        ];
        for tar in tars {
            members.push(Member::File(
                format!("{ROOT}/volumes/{tar}.tar"),
                Vec::new(),
            ));
        }
        archive::write_targz(tarball, &members).unwrap();
    }

    /// **A restore never seeds a cage with a CA from an archive**
    /// (`docs/history/egress-port-plan.md` D11). `cage backup` never writes a volume
    /// in agentcage's own namespace, so an archive that carries one —
    /// as a tar, or as a manifest entry — was made by hand, and an
    /// `agentcage-certs-<name>.tar` in it would replace the CA the
    /// restored cage's egress generated with one of the archive
    /// author's choosing. The whole restore is refused, in the
    /// preflight: before `--force` destroys the existing cage and
    /// before anything is asked of podman.
    #[test]
    fn a_restore_refuses_an_archive_carrying_a_reserved_volume() {
        let cases: [(&str, &[&str], &[&str]); 4] = [
            ("unlisted-ca-tar", &[], &["agentcage-certs-acme-agent"]),
            (
                "listed-ca-tar",
                &["agentcage-certs-acme-agent"],
                &["agentcage-certs-acme-agent"],
            ),
            ("listed-only", &["agentcage-public-certs-acme-agent"], &[]),
            ("unit-reference", &[], &["acme-agent-certs.volume"]),
        ];
        for (label, listed, tars) in cases {
            let dir = TestDir::new(&format!("restore-reserved-{label}"));
            plant_ca(&dir);
            let fake = FakeRunner::new();
            fake.assume_installed();
            fake.default_reply(Reply::status(1));
            let ctx = ctx(&dir, fake.clone());

            // An existing cage, which `--force` must not get to destroy.
            let source = dir.join("cage.yaml");
            fs::write(
                &source,
                fixture_state(&format!("xdg-config/agentcage/cages/{RICH}/cage.yaml")),
            )
            .unwrap();
            ctx.paths.save_deployment(RICH, &source).unwrap();
            let before = fs::read_to_string(ctx.paths.stored_config_path(RICH)).unwrap();

            let tarball = dir.join("tampered.tar.gz");
            backup_with_volumes(&tarball, listed, tars);
            let matches = leaf_matches(&[
                "agentcage",
                "cage",
                "restore",
                &tarball.display().to_string(),
                "--force",
                "--no-start",
            ]);
            assert!(restore_inner(&ctx, &matches).is_err(), "{label}");

            assert_eq!(
                fs::read_to_string(ctx.paths.stored_config_path(RICH)).unwrap(),
                before,
                "{label}"
            );
            assert!(
                fake.calls().is_empty(),
                "{label}: {:?}",
                fake.argv_sequence()
            );
        }
    }

    /// Which tars a restore imports: the ones the manifest lists, and
    /// nothing else. A tar the manifest does not list is not imported
    /// (a warning names it) — `cage backup` lists every volume it
    /// writes, so an unlisted one is not part of the backup — and a
    /// listed volume the archive does not carry is skipped with a
    /// warning, as a missing volume always was. A reserved name in
    /// either place is a refusal, naming it.
    #[test]
    fn a_restore_imports_only_the_volumes_the_manifest_lists() {
        let dir = TestDir::new("restore-volume-plan");
        let tarball = dir.join("backup.tar.gz");
        backup_with_volumes(
            &tarball,
            &[
                "acme-agent-workspace",
                "acme-agent-state",
                "acme-agent-gone",
            ],
            &["acme-agent-workspace", "acme-agent-state", "stray-volume"],
        );
        let staging = dir.join("staging");
        archive::extract_into(&tarball, &staging).unwrap();
        let backup_dir = staging.join(ROOT);
        let manifest =
            Manifest::parse(&fs::read_to_string(backup_dir.join("manifest.json")).unwrap())
                .unwrap();

        let plan = volumes_to_import(&manifest, &backup_dir).expect("nothing reserved");
        assert_eq!(
            plan,
            [
                (
                    "acme-agent-state".to_owned(),
                    backup_dir.join("volumes/acme-agent-state.tar")
                ),
                (
                    "acme-agent-workspace".to_owned(),
                    backup_dir.join("volumes/acme-agent-workspace.tar")
                ),
            ]
        );

        // And a reserved name, listed or not, is refused by name.
        backup_with_volumes(&tarball, &[], &["agentcage-podman-acme-agent"]);
        let staging = dir.join("staging-reserved");
        archive::extract_into(&tarball, &staging).unwrap();
        let backup_dir = staging.join(ROOT);
        let manifest =
            Manifest::parse(&fs::read_to_string(backup_dir.join("manifest.json")).unwrap())
                .unwrap();
        let error = volumes_to_import(&manifest, &backup_dir).expect_err("reserved");
        assert!(
            error.contains("volumes/agentcage-podman-acme-agent.tar"),
            "{error}"
        );
        assert!(error.contains("reserved for agentcage"), "{error}");
    }

    /// The podman calls a restore made on the cage's named volumes —
    /// not the certs-volume probes of the CA purge — in order.
    fn named_volume_calls(fake: &FakeRunner) -> Vec<Vec<String>> {
        fake.argv_sequence()
            .into_iter()
            .filter(|argv| argv.get(1).is_some_and(|arg| arg == "volume"))
            .filter(|argv| !argv.iter().any(|arg| arg.starts_with("agentcage-")))
            .collect()
    }

    /// **`--no-start` keeps the named volumes.** It used to print that
    /// they "will be imported when the cage is started for the first
    /// time", and then delete the staging dir holding the extracted
    /// tars: nothing imports at first start, so the data was gone. Now
    /// they are imported during the restore itself — created first,
    /// since podman refuses to import into a volume that does not
    /// exist, and left alone if one already does — and the cage is not
    /// started. The cage's unit mounts them by name, so the `cage
    /// update` that builds it finds them full.
    #[test]
    fn a_no_start_restore_imports_the_named_volumes() {
        let dir = TestDir::new("restore-no-start-volumes");
        let fake = FakeRunner::new();
        fake.assume_installed();
        // `state` survived an earlier cage; `workspace` does not exist.
        fake.on(
            ["podman", "volume", "exists", "acme-agent-state"],
            Reply::success(),
        );
        fake.on(["podman", "volume", "create"], Reply::success());
        fake.on(["podman", "volume", "import"], Reply::success());
        fake.default_reply(Reply::status(1));
        let ctx = ctx(&dir, fake.clone());

        let tarball = dir.join("backup.tar.gz");
        backup_with_volumes(
            &tarball,
            &["acme-agent-workspace", "acme-agent-state"],
            &["acme-agent-workspace", "acme-agent-state"],
        );
        let matches = leaf_matches(&[
            "agentcage",
            "cage",
            "restore",
            &tarball.display().to_string(),
            "--no-start",
        ]);
        assert!(restore_inner(&ctx, &matches).is_ok());
        assert!(ctx.paths.deployment_exists(RICH));

        assert_eq!(
            named_volume_calls(&fake),
            [
                vec!["podman", "volume", "exists", "acme-agent-state"],
                vec!["podman", "volume", "import", "--", "acme-agent-state", "-"],
                vec!["podman", "volume", "exists", "acme-agent-workspace"],
                vec!["podman", "volume", "create", "--", "acme-agent-workspace"],
                vec![
                    "podman",
                    "volume",
                    "import",
                    "--",
                    "acme-agent-workspace",
                    "-"
                ],
            ]
        );
        // Each import is fed its own tar from the extracted archive.
        let fed: Vec<PathBuf> = fake
            .calls()
            .iter()
            .filter(|call| call.argv().get(2).is_some_and(|arg| arg == "import"))
            .map(|call| match call.command.stdin_spec() {
                agentcage_exec::Stdin::File(path) => path.clone(),
                other => panic!("import not fed from a file: {other:?}"),
            })
            .collect();
        assert_eq!(fed.len(), 2);
        assert!(
            fed[0].ends_with(format!("{ROOT}/volumes/acme-agent-state.tar")),
            "{fed:?}"
        );
        assert!(
            fed[1].ends_with(format!("{ROOT}/volumes/acme-agent-workspace.tar")),
            "{fed:?}"
        );
        // And the cage was not started: nothing but podman ran, and
        // podman neither built nor started anything.
        let others: Vec<Vec<String>> = fake
            .argv_sequence()
            .into_iter()
            .filter(|argv| {
                argv.first().is_none_or(|program| program != "podman")
                    || argv.iter().any(|arg| arg == "build" || arg == "start")
            })
            .collect();
        assert!(others.is_empty(), "{others:?}");
    }

    /// `container` imports into the host's podman, started or not. A vm
    /// cage's volumes live in its Lima guest, so they are imported only
    /// by a restore that starts it: `--no-start` has not created the
    /// guest, and the host store is where the cage would never see
    /// them. apple-container has none. The warning points at the
    /// archive, which still holds the data.
    #[test]
    fn named_volumes_are_imported_where_the_backend_can_reach_them() {
        let volumes = vec![(
            "acme-agent-workspace".to_owned(),
            PathBuf::from("/staging/agentcage-backup/volumes/acme-agent-workspace.tar"),
        )];
        let tarball = Path::new("/backups/acme.tar.gz");
        for no_start in [false, true] {
            assert_eq!(
                importable_volumes("container", volumes.clone(), tarball, no_start),
                volumes
            );
        }
        assert_eq!(
            importable_volumes("vm", volumes.clone(), tarball, false),
            volumes
        );
        assert!(importable_volumes("vm", volumes.clone(), tarball, true).is_empty());
        for isolation in ["apple-container", "no-such-backend"] {
            for no_start in [false, true] {
                assert!(
                    importable_volumes(isolation, volumes.clone(), tarball, no_start).is_empty(),
                    "{isolation}"
                );
            }
        }

        // Through the command: a vm `--no-start` restore asks podman
        // nothing about the volume at all.
        let dir = TestDir::new("restore-vm-no-start-volumes");
        let fake = FakeRunner::new();
        fake.assume_installed();
        fake.default_reply(Reply::status(1));
        let ctx = ctx(&dir, fake.clone());
        let tarball = dir.join("backup.tar.gz");
        backup_with_volumes_on(
            &tarball,
            "vm",
            &["acme-agent-workspace"],
            &["acme-agent-workspace"],
        );
        let matches = leaf_matches(&[
            "agentcage",
            "cage",
            "restore",
            &tarball.display().to_string(),
            "--no-start",
        ]);
        assert!(restore_inner(&ctx, &matches).is_ok());
        assert!(ctx.paths.deployment_exists(RICH));
        assert!(
            named_volume_calls(&fake).is_empty(),
            "{:?}",
            fake.argv_sequence()
        );
    }

    /// A restore that starts the cage imports as it always did: after
    /// the deploy, which started the cage and so created its volumes,
    /// with the cage stopped again (so the agent is not writing to a
    /// volume while it is imported), and started once more after.
    /// No existence probe and no create — and nothing imported before
    /// the deploy.
    #[test]
    fn a_started_restore_imports_after_the_deploy_with_the_cage_stopped() {
        // The deploy builds the egress image, which needs a binary to
        // stage; a development build embeds none.
        agentcage_cli::egress_image::provide_binary_for_tests(b"stub egress");
        let dir = TestDir::new("restore-started-volumes");
        let fake = FakeRunner::new();
        fake.assume_installed();
        fake.on(["podman", "info"], Reply::ok("{}"));
        fake.default_reply(Reply::success());
        let ctx = ctx(&dir, fake.clone());
        let tarball = dir.join("backup.tar.gz");
        backup_with_volumes(
            &tarball,
            &["acme-agent-workspace", "acme-agent-state"],
            &["acme-agent-workspace", "acme-agent-state"],
        );
        let matches = leaf_matches(&[
            "agentcage",
            "cage",
            "restore",
            &tarball.display().to_string(),
        ]);
        assert!(restore_inner(&ctx, &matches).is_ok());

        let calls: Vec<String> = fake
            .argv_sequence()
            .iter()
            .map(|argv| argv.join(" "))
            .collect();
        let position = |wanted: &str| {
            calls
                .iter()
                .position(|call| call == wanted)
                .unwrap_or_else(|| panic!("no `{wanted}` in {calls:#?}"))
        };
        let start = "systemctl --user start acme-agent-cage.service";
        let deployed = position(start);
        let stopped = position("systemctl --user stop acme-agent-cage.service");
        let state = position("podman volume import -- acme-agent-state -");
        let workspace = position("podman volume import -- acme-agent-workspace -");
        let restarted = calls
            .iter()
            .rposition(|call| call == start)
            .expect("started");
        assert!(
            deployed < stopped && stopped < state && state < workspace && workspace < restarted,
            "{calls:#?}"
        );
        assert_eq!(
            named_volume_calls(&fake),
            [
                vec!["podman", "volume", "import", "--", "acme-agent-state", "-"],
                vec![
                    "podman",
                    "volume",
                    "import",
                    "--",
                    "acme-agent-workspace",
                    "-"
                ],
            ]
        );
    }

    /// **A volume name from an archive never reaches podman as a
    /// flag.** The manifest's names go to `podman volume create` and
    /// `import`, and `-rf` there is not a volume. Both now get `--`
    /// before the name, and a name podman would not accept
    /// (`[a-zA-Z0-9][a-zA-Z0-9_.-]*`) is refused by name in the
    /// preflight: before `--force` destroys the existing cage, and
    /// before anything is asked of podman.
    #[test]
    fn a_restore_refuses_a_volume_name_podman_would_not_accept() {
        for (label, bad) in [("flag", "-rf"), ("dot", ".hidden"), ("slash", "a/b")] {
            let dir = TestDir::new(&format!("restore-bad-volume-{label}"));
            plant_ca(&dir);
            let fake = FakeRunner::new();
            fake.assume_installed();
            fake.default_reply(Reply::status(1));
            let ctx = ctx(&dir, fake.clone());

            let source = dir.join("cage.yaml");
            fs::write(
                &source,
                fixture_state(&format!("xdg-config/agentcage/cages/{RICH}/cage.yaml")),
            )
            .unwrap();
            ctx.paths.save_deployment(RICH, &source).unwrap();
            let before = fs::read_to_string(ctx.paths.stored_config_path(RICH)).unwrap();

            let tarball = dir.join("tampered.tar.gz");
            // The tar too where it can be one; `a/b` cannot.
            let tars: &[&str] = if bad.contains('/') { &[] } else { &[bad] };
            backup_with_volumes(&tarball, &[bad], tars);
            let matches = leaf_matches(&[
                "agentcage",
                "cage",
                "restore",
                &tarball.display().to_string(),
                "--force",
                "--no-start",
            ]);
            assert!(restore_inner(&ctx, &matches).is_err(), "{label}");
            assert_eq!(
                fs::read_to_string(ctx.paths.stored_config_path(RICH)).unwrap(),
                before,
                "{label}"
            );
            assert!(
                fake.calls().is_empty(),
                "{label}: {:?}",
                fake.argv_sequence()
            );

            let staging = dir.join("staging");
            archive::extract_into(&tarball, &staging).unwrap();
            let backup_dir = staging.join(ROOT);
            let manifest =
                Manifest::parse(&fs::read_to_string(backup_dir.join("manifest.json")).unwrap())
                    .unwrap();
            let error = volumes_to_import(&manifest, &backup_dir).expect_err(label);
            assert!(error.contains(&format!("{bad:?}")), "{error}");
            assert!(error.contains("not a podman volume name"), "{error}");
        }
    }

    /// podman's rule, `[a-zA-Z0-9][a-zA-Z0-9_.-]*`, at its edges.
    #[test]
    fn volume_names_follow_podman_s_rule() {
        for good in ["a", "0", "acme-agent-workspace", "Acme_agent.state-1"] {
            assert!(is_valid_volume_name(good), "{good}");
        }
        for bad in [
            "",
            "-rf",
            "--help",
            ".x",
            "_x",
            "a/b",
            "a b",
            "a:b",
            "a\nb",
            "caf\u{e9}",
        ] {
            assert!(!is_valid_volume_name(bad), "{bad:?}");
        }
    }

    /// The `cage.yaml` of a cage named `name` that mounts the openclaw
    /// scaffold's two volumes, named the way the scaffold names them:
    /// after `owner`, the cage it was written for.
    fn cage_yaml_mounting(name: &str, owner: &str) -> String {
        format!(
            "name: {name}\n\
             container:\n\
             \x20 image: docker.io/library/node:22-slim\n\
             \x20 named_volumes:\n\
             \x20   {owner}-workspace: /workspace\n\
             \x20   {owner}-state: /state\n\
             isolation: container\n"
        )
    }

    /// Install `cage_yaml` as the deployed cage `name`.
    fn deploy(ctx: &Ctx, dir: &TestDir, name: &str, cage_yaml: &str) {
        let source = dir.join(format!("{name}.yaml"));
        fs::write(&source, cage_yaml).unwrap();
        ctx.paths.save_deployment(name, &source).unwrap();
    }

    /// A backup of `acme-agent` mounting its two scaffold volumes, both
    /// listed and carried.
    fn scaffold_backup(tarball: &Path) {
        backup_with_config(
            tarball,
            "container",
            &cage_yaml_mounting(RICH, RICH),
            &["acme-agent-workspace", "acme-agent-state"],
            &["acme-agent-workspace", "acme-agent-state"],
        );
    }

    /// `cage restore <tarball> <extra…>`, parsed.
    fn restore_matches(tarball: &Path, extra: &[&str]) -> clap::ArgMatches {
        let tarball = tarball.display().to_string();
        let mut argv = vec!["agentcage", "cage", "restore", &tarball];
        argv.extend_from_slice(extra);
        leaf_matches(&argv)
    }

    /// Every call that is not a `podman volume exists` probe: what a
    /// refused restore must not have made.
    fn non_probe_calls(fake: &FakeRunner) -> Vec<Vec<String>> {
        fake.argv_sequence()
            .into_iter()
            .filter(|argv| {
                argv.get(..3)
                    .is_none_or(|head| head != ["podman", "volume", "exists"])
            })
            .collect()
    }

    /// **A clone never shares the original's volumes.** `--name` only
    /// rewrites the cage's `name:`; the volume names in the archived
    /// `cage.yaml` stay the original's (`acme-agent-workspace`), so
    /// where the original still exists the restore used to import the
    /// archive into *its* volumes and leave the two cages mounting the
    /// same data. Now it is refused in the preflight: before `--force`
    /// destroys the cage it would replace, and before podman is asked
    /// to write anything.
    #[test]
    fn a_clone_refuses_named_volumes_that_already_exist() {
        for force in [false, true] {
            let dir = TestDir::new(&format!("restore-clone-collision-{force}"));
            let fake = FakeRunner::new();
            fake.assume_installed();
            fake.default_reply(Reply::success());
            let ctx = ctx(&dir, fake.clone());
            deploy(&ctx, &dir, RICH, &cage_yaml_mounting(RICH, RICH));
            if force {
                // A cage of the clone's name, which `--force` would
                // replace: it must not get to destroy it.
                deploy(
                    &ctx,
                    &dir,
                    "acme-clone",
                    &cage_yaml_mounting("acme-clone", "acme-clone"),
                );
            }
            let stored = |name: &str| fs::read_to_string(ctx.paths.stored_config_path(name)).ok();
            let (original, replaced) = (stored(RICH), stored("acme-clone"));

            let tarball = dir.join("backup.tar.gz");
            scaffold_backup(&tarball);
            let mut extra = vec!["--name", "acme-clone", "--no-start"];
            if force {
                extra.push("--force");
            }
            assert!(
                restore_inner(&ctx, &restore_matches(&tarball, &extra)).is_err(),
                "{force}"
            );

            assert_eq!(stored(RICH), original, "{force}");
            assert_eq!(stored("acme-clone"), replaced, "{force}");
            assert!(
                non_probe_calls(&fake).is_empty(),
                "{force}: {:?}",
                fake.argv_sequence()
            );
        }
    }

    /// What else is a collision for a clone: a volume another cage
    /// mounts, even one podman has not created yet (both cages would
    /// create and then share it), and a bare volume name as the source
    /// of a `container.volumes` entry, which podman mounts exactly as
    /// it does a `named_volumes` key.
    #[test]
    fn a_clone_refuses_a_volume_another_cage_mounts_or_a_bare_volume_source() {
        // The original is deployed, and podman has none of its volumes.
        let dir = TestDir::new("restore-clone-collision-mounted");
        let fake = FakeRunner::new();
        fake.assume_installed();
        fake.default_reply(Reply::status(1));
        let ctx = ctx(&dir, fake.clone());
        deploy(&ctx, &dir, RICH, &cage_yaml_mounting(RICH, RICH));
        let tarball = dir.join("backup.tar.gz");
        scaffold_backup(&tarball);
        let matches = restore_matches(&tarball, &["--name", "acme-clone", "--no-start"]);
        assert!(restore_inner(&ctx, &matches).is_err());
        assert!(!ctx.paths.deployment_exists("acme-clone"));
        assert!(
            non_probe_calls(&fake).is_empty(),
            "{:?}",
            fake.argv_sequence()
        );

        // No other cage, but `shared-cache` exists and the archived
        // config mounts it through `container.volumes`.
        let dir = TestDir::new("restore-clone-collision-bare");
        let fake = FakeRunner::new();
        fake.assume_installed();
        fake.on(
            ["podman", "volume", "exists", "shared-cache"],
            Reply::success(),
        );
        fake.default_reply(Reply::status(1));
        let ctx = self::ctx(&dir, fake.clone());
        let tarball = dir.join("backup.tar.gz");
        backup_with_config(
            &tarball,
            "container",
            &format!(
                "{CAGE_YAML_NO_BUILD}  volumes:\n  - shared-cache:/cache\nisolation: container\n"
            ),
            &[],
            &[],
        );
        let matches = restore_matches(&tarball, &["--name", "acme-clone", "--no-start"]);
        assert!(restore_inner(&ctx, &matches).is_err());
        assert!(!ctx.paths.deployment_exists("acme-clone"));
        assert!(
            non_probe_calls(&fake).is_empty(),
            "{:?}",
            fake.argv_sequence()
        );
    }

    /// A `container.volumes` source that becomes a volume name only
    /// after `$VAR` expansion collides too: podman mounts the expanded
    /// name, so that is the volume the clone would share with the cage
    /// that mounts it. The archived config says
    /// `${AGENTCAGE_TEST_RESTORE_VOL}:/cache`, and another cage mounts
    /// the name it expands to. Before the check expanded the declared
    /// environment, the source had no valid volume name and was
    /// invisible, so the restore went ahead.
    #[test]
    fn a_clone_refuses_an_expanded_volume_source() {
        agentcage_cli::hostenv::publish_env("AGENTCAGE_TEST_RESTORE_VOL", "expanded-cache");
        let dir = TestDir::new("restore-clone-collision-expanded");
        let fake = FakeRunner::new();
        fake.assume_installed();
        fake.default_reply(Reply::status(1));
        let ctx = ctx(&dir, fake.clone());
        deploy(
            &ctx,
            &dir,
            "other-cage",
            "name: other-cage\ncontainer:\n  image: docker.io/library/node:22-slim\n  \
             named_volumes:\n    expanded-cache: /cache\nisolation: container\n",
        );
        let tarball = dir.join("backup.tar.gz");
        backup_with_config(
            &tarball,
            "container",
            &format!(
                "{CAGE_YAML_NO_BUILD}  volumes:\n  - ${{AGENTCAGE_TEST_RESTORE_VOL}}:/cache\n\
                 isolation: container\n"
            ),
            &[],
            &[],
        );
        let matches = restore_matches(&tarball, &["--name", "acme-clone", "--no-start"]);
        assert!(restore_inner(&ctx, &matches).is_err());
        assert!(!ctx.paths.deployment_exists("acme-clone"));
        assert!(
            non_probe_calls(&fake).is_empty(),
            "{:?}",
            fake.argv_sequence()
        );
    }

    /// A clone onto a host where nothing has the volumes (the original
    /// is gone, and so are its volumes) goes ahead, creating and filling
    /// them as any `--no-start` restore does. So does a vm clone,
    /// whatever the host's podman holds: its volumes live in its own
    /// Lima guest, so podman is not asked.
    #[test]
    fn a_clone_whose_volumes_are_free_proceeds() {
        let dir = TestDir::new("restore-clone-free");
        let fake = FakeRunner::new();
        fake.assume_installed();
        fake.on(["podman", "volume", "create"], Reply::success());
        fake.on(["podman", "volume", "import"], Reply::success());
        fake.default_reply(Reply::status(1));
        let ctx = ctx(&dir, fake.clone());
        let tarball = dir.join("backup.tar.gz");
        scaffold_backup(&tarball);
        let matches = restore_matches(&tarball, &["--name", "acme-clone", "--no-start"]);
        assert!(restore_inner(&ctx, &matches).is_ok());
        assert!(ctx.paths.deployment_exists("acme-clone"));
        let writes: Vec<String> = named_volume_calls(&fake)
            .iter()
            .map(|argv| argv.join(" "))
            .filter(|argv| !argv.starts_with("podman volume exists"))
            .collect();
        assert_eq!(
            writes,
            [
                "podman volume create -- acme-agent-state",
                "podman volume import -- acme-agent-state -",
                "podman volume create -- acme-agent-workspace",
                "podman volume import -- acme-agent-workspace -",
            ]
        );

        let dir = TestDir::new("restore-clone-vm");
        let fake = FakeRunner::new();
        fake.assume_installed();
        fake.on(["podman", "volume", "exists"], Reply::success());
        fake.default_reply(Reply::status(1));
        let ctx = self::ctx(&dir, fake.clone());
        let tarball = dir.join("backup.tar.gz");
        backup_with_config(
            &tarball,
            "vm",
            &cage_yaml_mounting(RICH, RICH).replace("isolation: container", "isolation: vm"),
            &[],
            &[],
        );
        let matches = restore_matches(&tarball, &["--name", "acme-clone", "--no-start"]);
        assert!(restore_inner(&ctx, &matches).is_ok());
        assert!(
            named_volume_calls(&fake).is_empty(),
            "{:?}",
            fake.argv_sequence()
        );
    }

    /// A restore under the archive's own name is not a clone: the
    /// volumes are that cage's own, and `--force` replacing it imports
    /// into them exactly as before, with no probe in the preflight.
    #[test]
    fn a_same_name_force_restore_still_imports_into_the_cage_s_own_volumes() {
        let dir = TestDir::new("restore-same-name-volumes");
        let fake = FakeRunner::new();
        fake.assume_installed();
        fake.default_reply(Reply::success());
        let ctx = ctx(&dir, fake.clone());
        deploy(&ctx, &dir, RICH, &cage_yaml_mounting(RICH, RICH));
        let tarball = dir.join("backup.tar.gz");
        scaffold_backup(&tarball);
        let matches = restore_matches(&tarball, &["--force", "--no-start"]);
        assert!(restore_inner(&ctx, &matches).is_ok());
        assert_eq!(
            named_volume_calls(&fake)
                .iter()
                .map(|argv| argv.join(" "))
                .collect::<Vec<_>>(),
            [
                "podman volume exists acme-agent-state",
                "podman volume import -- acme-agent-state -",
                "podman volume exists acme-agent-workspace",
                "podman volume import -- acme-agent-workspace -",
            ]
        );
    }

    /// The refusal names every colliding volume and what holds it, so
    /// the operator knows which to rename or remove.
    #[test]
    fn a_clone_refusal_names_each_volume_and_what_holds_it() {
        let dir = TestDir::new("restore-clone-refusal-message");
        let fake = FakeRunner::new();
        fake.assume_installed();
        fake.on(
            ["podman", "volume", "exists", "acme-agent-state"],
            Reply::success(),
        );
        fake.default_reply(Reply::status(1));
        let ctx = ctx(&dir, fake.clone());
        deploy(
            &ctx,
            &dir,
            "other-cage",
            "name: other-cage\ncontainer:\n  image: docker.io/library/node:22-slim\n  \
             named_volumes:\n    acme-agent-workspace: /workspace\n",
        );

        let tarball = dir.join("backup.tar.gz");
        scaffold_backup(&tarball);
        let staging = dir.join("staging");
        archive::extract_into(&tarball, &staging).unwrap();
        let backup_dir = staging.join(ROOT);
        let manifest =
            Manifest::parse(&fs::read_to_string(backup_dir.join("manifest.json")).unwrap())
                .unwrap();
        let volumes = volumes_to_import(&manifest, &backup_dir).unwrap();
        let config_src = backup_dir.join("config");

        let error = clone_volume_collisions(&ctx, &manifest, "acme-clone", &config_src, &volumes)
            .expect_err("both collide");
        assert!(
            error.starts_with("restoring 'acme-agent' as 'acme-clone' would give the clone"),
            "{error}"
        );
        assert!(
            error.contains("\n  acme-agent-state (already exists)\n"),
            "{error}"
        );
        assert!(
            error.contains("\n  acme-agent-workspace (mounted by cage 'other-cage')\n"),
            "{error}"
        );
        assert!(error.contains("Nothing was changed"), "{error}");
        assert!(error.contains("podman volume rm"), "{error}");

        // Under the archive's own name there is nothing to check, and
        // podman is not asked.
        let before = fake.call_count();
        assert!(clone_volume_collisions(&ctx, &manifest, RICH, &config_src, &volumes).is_ok());
        assert_eq!(fake.call_count(), before);
    }

    /// What [`host_volumes`] reads off a `cage.yaml`: the
    /// `named_volumes` keys and the bare volume names among the
    /// `container.volumes` sources, `$VAR`-expanded in both spellings
    /// as podman mounts them; not paths, not names podman would refuse,
    /// and not a source whose variable is unset, which is left in place
    /// (validation's rule for an unset reference) and so is no name at
    /// all. And none at all for a cage whose volumes are not the host's.
    #[test]
    fn host_volumes_reads_named_volumes_and_expanded_volume_sources() {
        // Through the overlay, the lookup validation and the renderer
        // use: `std::env::set_var` is `unsafe` in Rust 2024, so a test
        // cannot plant one in the process environment.
        agentcage_cli::hostenv::publish_env("AGENTCAGE_TEST_HOST_VOL", "expanded-cache");
        let cage_yaml = "\
name: acme-agent
container:
  image: docker.io/library/node:22-slim
  named_volumes:
    acme-agent-workspace: /workspace
    -rf: /flag
  volumes:
  - shared-cache:/cache:ro
  - ./src:/src
  - /etc/hosts:/etc/hosts
  - $AGENTCAGE_TEST_HOST_VOL:/data
  - ${AGENTCAGE_TEST_HOST_VOL}:/more
  - ${AGENTCAGE_TEST_HOST_VOL_UNSET}:/unset
  - ~/notes:/notes
";
        let names: Vec<String> = host_volumes(cage_yaml).into_iter().collect();
        assert_eq!(
            names,
            ["acme-agent-workspace", "expanded-cache", "shared-cache"]
        );
        assert_eq!(
            host_volumes(&format!("{cage_yaml}isolation: container\n")).len(),
            3
        );
        for isolation in ["vm", "apple-container"] {
            assert!(
                host_volumes(&format!("{cage_yaml}isolation: {isolation}\n")).is_empty(),
                "{isolation}"
            );
        }
        assert!(host_volumes("{not yaml").is_empty());
        assert!(host_volumes("name: x\n").is_empty());
    }

    /// Restoring the archive again over an earlier clone of it, with
    /// `--force`, replaces that clone, and the volumes it mounts are its
    /// own: allowed. Unless another cage mounts them too, which is the
    /// sharing the refusal exists to stop.
    #[test]
    fn a_clone_may_replace_an_earlier_clone_that_owns_the_volumes() {
        for original_deployed in [false, true] {
            let dir = TestDir::new(&format!("restore-clone-over-clone-{original_deployed}"));
            let fake = FakeRunner::new();
            fake.assume_installed();
            fake.default_reply(Reply::success());
            let ctx = ctx(&dir, fake.clone());
            deploy(
                &ctx,
                &dir,
                "acme-clone",
                &cage_yaml_mounting("acme-clone", RICH),
            );
            if original_deployed {
                deploy(&ctx, &dir, RICH, &cage_yaml_mounting(RICH, RICH));
            }
            let tarball = dir.join("backup.tar.gz");
            scaffold_backup(&tarball);
            let matches =
                restore_matches(&tarball, &["--name", "acme-clone", "--force", "--no-start"]);
            assert_eq!(
                restore_inner(&ctx, &matches).is_ok(),
                !original_deployed,
                "{:?}",
                fake.argv_sequence()
            );
        }
    }

    /// The same ordering, exercised through the whole command: a real
    /// backup of a real cage, restored over itself with `--force`.
    /// Here the preflight passes, so the destroy *does* run — which is
    /// what makes the test above about ordering rather than about the
    /// preflight refusing everything.
    #[test]
    fn a_backup_taken_by_the_command_excludes_the_index_and_the_fingerprint() {
        let dir = TestDir::new("backup-cmd-exclude");
        plant_ca(&dir);
        let fake = FakeRunner::new();
        fake.assume_installed();
        let ctx = ctx(&dir, fake);

        let source = dir.join("cage.yaml");
        fs::write(
            &source,
            fixture_state(&format!("xdg-config/agentcage/cages/{RICH}/cage.yaml")),
        )
        .unwrap();
        ctx.paths.save_deployment(RICH, &source).unwrap();
        // `ensure_v022_cage` reads this; a cage without one is legacy.
        fs::write(
            ctx.paths.metadata_path(RICH),
            fixture_state(&format!("xdg-config/agentcage/cages/{RICH}/metadata.json")),
        )
        .unwrap();
        ctx.paths.save_proxy_config(RICH, GENERATION).unwrap();
        let state = ctx.paths.deployment_dir(RICH);
        fs::write(state.join("secret_keys.json"), "[\"ANTHROPIC_API_KEY\"]").unwrap();
        fs::write(state.join("fingerprint.json"), "{\"fingerprint\": \"x\"}").unwrap();
        fs::create_dir_all(state.join("creds")).unwrap();
        fs::write(state.join("creds/token"), "sekrit").unwrap();
        fs::write(state.join("AGENTS.md"), "# agents\n").unwrap();

        let out = dir.join("out.tar.gz");
        let fake = FakeRunner::new();
        fake.assume_installed();
        // `podman secret ls`, then `volume exists` for the cage's one
        // named volume.
        fake.push(Reply::ok(""));
        fake.push(Reply::status(1));
        let ctx = Ctx {
            paths: ctx.paths,
            runner: Box::new(fake),
            version: GENERATION.to_owned(),
        };
        let matches = crate::cli::command(false)
            .try_get_matches_from([
                "agentcage",
                "cage",
                "backup",
                RICH,
                "-o",
                &out.display().to_string(),
            ])
            .unwrap();
        let leaf = matches
            .subcommand()
            .and_then(|(_, sub)| sub.subcommand())
            .map(|(_, leaf)| leaf)
            .unwrap();
        assert!(backup_inner(&ctx, leaf).is_ok());

        let names = archive::member_names(&out).unwrap();
        for forbidden in [
            "agentcage-backup/config/secret_keys.json",
            "agentcage-backup/config/fingerprint.json",
            "agentcage-backup/config/creds",
            "agentcage-backup/config/creds/token",
        ] {
            assert!(!names.iter().any(|n| n == forbidden), "{forbidden}");
        }
        // The rest of the state dir is there, which is the change.
        assert!(
            names
                .iter()
                .any(|n| n == "agentcage-backup/config/AGENTS.md")
        );
        assert!(
            names
                .iter()
                .any(|n| n == "agentcage-backup/config/cage.yaml")
        );

        // The fixture cage has no build step, so the flag is false —
        // and it is present, which older manifests have no key for.
        let manifest = String::from_utf8(
            archive::read_member(&out, "agentcage-backup/manifest.json")
                .unwrap()
                .unwrap(),
        )
        .unwrap();
        assert!(
            manifest.contains("\"build_context_included\": false"),
            "{manifest}"
        );
    }

    /// A systemd-creds value has no copy in the podman store, so the
    /// backup decrypts the blob, with the scope and the name it was
    /// encrypted with.
    #[test]
    fn a_backup_with_secrets_decrypts_the_cred_files() {
        let dir = TestDir::new("backup-cmd-creds");
        let paths = Paths::under(dir.join("home"));
        let source = dir.join("cage.yaml");
        fs::write(
            &source,
            "name: sealed\ncontainer:\n  image: docker.io/library/alpine:3\n\
             secrets:\n  scope: user\n",
        )
        .unwrap();
        paths.save_deployment("sealed", &source).unwrap();
        fs::write(
            paths.metadata_path("sealed"),
            fixture_state(&format!("xdg-config/agentcage/cages/{RICH}/metadata.json")),
        )
        .unwrap();
        let cred = paths.cred_path("sealed", "API_KEY");
        fs::create_dir_all(cred.parent().unwrap()).unwrap();
        fs::write(&cred, "blob").unwrap();

        // Only the exact command answers with the value.
        let fake = FakeRunner::new();
        fake.assume_installed();
        fake.on(
            [
                "systemd-creds",
                "--user",
                "decrypt",
                "--name",
                "API_KEY",
                &cred.display().to_string(),
                "-",
            ],
            Reply::ok("the-value"),
        );
        fake.on(["systemd-creds"], Reply::status(1));
        fake.default_reply(Reply::success());
        let ctx = Ctx {
            paths,
            runner: Box::new(fake),
            version: GENERATION.to_owned(),
        };
        let out = dir.join("out.tar.gz");
        let matches = crate::cli::command(false)
            .try_get_matches_from([
                "agentcage",
                "cage",
                "backup",
                "sealed",
                "--include-secrets",
                "-o",
                &out.display().to_string(),
            ])
            .unwrap();
        let leaf = matches
            .subcommand()
            .and_then(|(_, sub)| sub.subcommand())
            .map(|(_, leaf)| leaf)
            .unwrap();
        assert!(backup_inner(&ctx, leaf).is_ok());
        assert_eq!(
            archive::read_member(&out, "agentcage-backup/secrets/API_KEY").unwrap(),
            Some(b"the-value".to_vec())
        );
    }

    // ─────────────────────────────────────────────────────
    // apple-container
    // ─────────────────────────────────────────────────────

    const APPLE: &str = "apple-cage";

    /// An apple-container cage, as `cage create` leaves one, with two
    /// injection rules so the manifest's `secret_keys` has something in
    /// it. The shape is the golden corpus's `backend-apple-container`
    /// case plus `secret_injection`, which is the one config section
    /// this backend's backup actually reads.
    const CAGE_YAML_APPLE: &str = "\
name: apple-cage
isolation: apple-container
container:
  image: docker.io/library/node:22-slim
domains:
  allow:
  - api.example.com
secret_injection:
- env: ANTHROPIC_API_KEY
  source: env:HOST_ANTHROPIC_KEY
  placeholder: sk-ant-FAKE-0001
  inject_to:
  - api.example.com
- env: GITHUB_TOKEN
  source: env:HOST_GITHUB_TOKEN
  placeholder: ghp-FAKE-0002
  inject_to:
  - api.example.com
";

    /// An apple-container cage on disk, with whichever of its two log
    /// streams the caller asks for already in the per-cage logs dir.
    ///
    /// `metadata.json` is written because `ensure_v022_cage` reads it:
    /// a cage without one is legacy, and `cage backup` refuses it
    /// before any of this is reached.
    fn apple_cage(dir: &TestDir, fake: FakeRunner, logs: &[(&str, &str)]) -> Ctx {
        let ctx = ctx(dir, fake);
        let source = dir.join("apple.yaml");
        fs::write(&source, CAGE_YAML_APPLE).unwrap();
        ctx.paths.save_deployment(APPLE, &source).unwrap();
        fs::write(
            ctx.paths.metadata_path(APPLE),
            "{\"agentcage_version\": \"0.40.1\", \"network_octet\": 42}\n",
        )
        .unwrap();
        ctx.paths.save_proxy_config(APPLE, GENERATION).unwrap();

        let logs_dir = ctx.paths.apple_logs_dir(APPLE);
        fs::create_dir_all(&logs_dir).unwrap();
        for (sub, body) in logs {
            fs::write(logs_dir.join(format!("{sub}.jsonl")), body).unwrap();
        }
        ctx
    }

    /// The leaf `ArgMatches` for a `cage backup` / `cage restore`
    /// invocation, parsed through the real command tree so the flags
    /// under test are the ones `main` hands over.
    fn leaf_matches(argv: &[&str]) -> clap::ArgMatches {
        crate::cli::command(false)
            .try_get_matches_from(argv)
            .unwrap()
            .subcommand()
            .and_then(|(_, sub)| sub.subcommand())
            .map(|(_, leaf)| leaf.clone())
            .expect("a two-level subcommand")
    }

    fn manifest_text(tarball: &Path) -> String {
        String::from_utf8(
            archive::read_member(tarball, "agentcage-backup/manifest.json")
                .unwrap()
                .expect("every backup has a manifest"),
        )
        .unwrap()
    }

    /// **The refusal.** There is no host secret store on this backend —
    /// values are env-passed at start out of the invoking shell and
    /// agentcage never keeps them — so `--include-secrets` cannot be
    /// honoured. It has to *fail* rather than quietly produce a tarball
    /// with no secrets in it, which is how a restore ends up silently
    /// credential-less.
    #[test]
    fn an_apple_backup_refuses_include_secrets() {
        let dir = TestDir::new("apple-backup-include-secrets");
        let fake = FakeRunner::new();
        fake.assume_installed();
        let ctx = apple_cage(&dir, fake.clone(), &[]);

        let out = dir.join("out.tar.gz");
        let matches = leaf_matches(&[
            "agentcage",
            "cage",
            "backup",
            APPLE,
            "--include-secrets",
            "-o",
            &out.display().to_string(),
        ]);
        assert!(backup_inner(&ctx, &matches).is_err());
        // Nothing was written, and nothing was asked of a store that
        // does not exist.
        assert!(!out.exists());
        assert!(fake.calls().is_empty(), "{:?}", fake.argv_sequence());
    }

    /// The shape, against the three differences from the container
    /// shape: no `secrets/` and no `volumes/` member, an `audit/`
    /// one the container path never emits, and a manifest whose
    /// `named_volumes` is empty and whose `secret_keys` are the
    /// injection rules' env names.
    #[test]
    fn an_apple_backup_carries_both_logs_and_no_secret_store() {
        let dir = TestDir::new("apple-backup-shape");
        let fake = FakeRunner::new();
        fake.assume_installed();
        let ctx = apple_cage(
            &dir,
            fake.clone(),
            &[
                ("capture", "{\"id\": 1}\n"),
                ("audit", "{\"event\": \"allow\"}\n"),
            ],
        );

        let out = dir.join("out.tar.gz");
        let matches = leaf_matches(&[
            "agentcage",
            "cage",
            "backup",
            APPLE,
            "-o",
            &out.display().to_string(),
        ]);
        assert!(backup_inner(&ctx, &matches).is_ok());

        assert_eq!(
            archive::member_names(&out).unwrap(),
            [
                "agentcage-backup/audit",
                "agentcage-backup/audit/audit.jsonl",
                "agentcage-backup/capture",
                "agentcage-backup/capture/capture.jsonl",
                "agentcage-backup/config",
                "agentcage-backup/config/cage.yaml",
                "agentcage-backup/config/metadata.json",
                "agentcage-backup/config/proxy-config.yaml",
                "agentcage-backup/manifest.json",
            ]
        );

        let text = manifest_text(&out);
        let manifest = Manifest::parse(&text).expect("the manifest parses");
        assert_eq!(manifest.isolation, "apple-container");
        assert_eq!(manifest.cage_name, APPLE);
        assert_eq!(manifest.secret_keys, ["ANTHROPIC_API_KEY", "GITHUB_TOKEN"]);
        assert!(!manifest.secrets_included);
        assert!(manifest.named_volumes.is_empty());
        // The keys the container manifest does not have the same way:
        // `has_audit` exists at all, and `named_volumes` is the empty
        // literal rather than a list this backend could ever fill.
        assert!(text.contains("\"has_audit\": true"), "{text}");
        assert!(text.contains("\"has_capture\": true"), "{text}");
        assert!(text.contains("\"has_secrets\": true"), "{text}");
        assert!(text.contains("\"named_volumes\": []"), "{text}");
        assert!(text.contains("\"secrets_included\": false"), "{text}");
        // Key order is the one earlier releases wrote, which puts `has_audit`
        // between `has_capture` and `named_volumes`.
        assert!(
            text.find("\"has_capture\"") < text.find("\"has_audit\""),
            "{text}"
        );
        assert!(
            text.find("\"has_audit\"") < text.find("\"named_volumes\""),
            "{text}"
        );

        // No store was consulted, and there is none to consult:
        // `FakeRunner` panics on an unstubbed call, so a stray
        // `podman secret ls` would fail this test before the assertion
        // below did.
        assert!(fake.calls().is_empty(), "{:?}", fake.argv_sequence());
        assert!(
            !archive::member_names(&out)
                .unwrap()
                .iter()
                .any(|name| name.contains("secrets") || name.contains("volumes"))
        );
    }

    /// Zero length is "no stream yet", not "a stream of nothing":
    /// `start` creates the logs dir and the supervisor opens both files
    /// before writing a line, so an empty one must not become a member
    /// and must not set its manifest flag.
    #[test]
    fn empty_apple_log_streams_are_not_carried() {
        let dir = TestDir::new("apple-backup-empty-logs");
        let fake = FakeRunner::new();
        fake.assume_installed();
        let ctx = apple_cage(&dir, fake, &[("capture", ""), ("audit", "")]);

        let out = dir.join("out.tar.gz");
        let matches = leaf_matches(&[
            "agentcage",
            "cage",
            "backup",
            APPLE,
            "-o",
            &out.display().to_string(),
        ]);
        assert!(backup_inner(&ctx, &matches).is_ok());

        let names = archive::member_names(&out).unwrap();
        assert!(!names.iter().any(|n| n.contains("/capture")), "{names:?}");
        assert!(!names.iter().any(|n| n.contains("/audit")), "{names:?}");
        let text = manifest_text(&out);
        assert!(text.contains("\"has_capture\": false"), "{text}");
        assert!(text.contains("\"has_audit\": false"), "{text}");
    }

    /// A cage with no injection rules records an empty `secret_keys`
    /// and `has_secrets: false`. The field is `cfg.secret_injection`
    /// alone on this backend, not the wider `expected_secrets` the
    /// container manifest records — only an injection rule names an env
    /// var an operator could `export`.
    #[test]
    fn an_apple_backup_of_a_cage_with_no_rules_records_no_secret_keys() {
        let dir = TestDir::new("apple-backup-no-rules");
        let fake = FakeRunner::new();
        fake.assume_installed();
        let ctx = ctx(&dir, fake);
        let source = dir.join("apple.yaml");
        fs::write(
            &source,
            "name: apple-cage\nisolation: apple-container\ncontainer:\n  \
             image: docker.io/library/node:22-slim\n",
        )
        .unwrap();
        ctx.paths.save_deployment(APPLE, &source).unwrap();
        fs::write(
            ctx.paths.metadata_path(APPLE),
            "{\"agentcage_version\": \"0.40.1\", \"network_octet\": 42}\n",
        )
        .unwrap();

        let out = dir.join("out.tar.gz");
        let matches = leaf_matches(&[
            "agentcage",
            "cage",
            "backup",
            APPLE,
            "-o",
            &out.display().to_string(),
        ]);
        assert!(backup_inner(&ctx, &matches).is_ok());
        let text = manifest_text(&out);
        assert!(text.contains("\"secret_keys\": []"), "{text}");
        assert!(text.contains("\"has_secrets\": false"), "{text}");
    }

    /// **The round trip.** An apple backup taken by the command, read
    /// back by the command: the config lands under the new name with
    /// its `name:` field rewritten, the derived files are regenerated,
    /// and both log streams go back into the per-cage logs dir — the
    /// apple one, which expands `~` directly and ignores
    /// `XDG_DATA_HOME`.
    ///
    /// `--no-start` because everything past it is two image builds and
    /// a microVM, which is what the e2e apple phase is for. What is
    /// exercised here is everything that decides what lands on disk.
    #[test]
    fn an_apple_backup_round_trips_through_restore() {
        let dir = TestDir::new("apple-roundtrip");
        let fake = FakeRunner::new();
        fake.assume_installed();
        let ctx = apple_cage(
            &dir,
            fake.clone(),
            &[
                ("capture", "{\"id\": 1}\n"),
                ("audit", "{\"event\": \"allow\"}\n"),
            ],
        );

        let out = dir.join("out.tar.gz");
        let matches = leaf_matches(&[
            "agentcage",
            "cage",
            "backup",
            APPLE,
            "-o",
            &out.display().to_string(),
        ]);
        assert!(backup_inner(&ctx, &matches).is_ok());

        let matches = leaf_matches(&[
            "agentcage",
            "cage",
            "restore",
            &out.display().to_string(),
            "--name",
            "apple-clone",
            "--no-start",
        ]);
        assert!(restore_inner(&ctx, &matches).is_ok());

        // The document is installed under the new name, and its own
        // `name:` agrees with the directory it is stored under.
        let stored =
            yaml::load(&fs::read_to_string(ctx.paths.stored_config_path("apple-clone")).unwrap())
                .unwrap();
        assert_eq!(
            stored.get("name").and_then(yaml::Value::as_str),
            Some("apple-clone")
        );
        assert_eq!(
            stored.get("isolation").and_then(yaml::Value::as_str),
            Some("apple-container")
        );

        // Regenerated, not restored.
        assert!(ctx.paths.proxy_config_path("apple-clone").is_file());
        assert!(ctx.paths.dns_allowlist_path("apple-clone").is_file());

        // Both streams went back into the apple logs dir, which is the
        // part of the state layout no other backend uses.
        let logs = ctx.paths.apple_logs_dir("apple-clone");
        assert_eq!(
            fs::read_to_string(logs.join("capture.jsonl")).unwrap(),
            "{\"id\": 1}\n"
        );
        assert_eq!(
            fs::read_to_string(logs.join("audit.jsonl")).unwrap(),
            "{\"event\": \"allow\"}\n"
        );
        // ... and not into the container layout's capture file, which
        // is where `restore_capture` would have put the first of them.
        assert!(!ctx.paths.capture_file("apple-clone").exists());

        // A clone leaves the source cage alone, and neither direction
        // touched podman.
        assert!(ctx.paths.deployment_exists(APPLE));
        assert!(fake.calls().is_empty(), "{:?}", fake.argv_sequence());
    }

    /// A backup never carries a CA, and a restore never inherits one: a
    /// certs dir an earlier cage of the target name left behind is gone
    /// before the restored cage is started, so its egress generates a
    /// new CA (`docs/history/egress-port-plan.md` D11).
    #[test]
    fn an_apple_restore_purges_a_leftover_ca() {
        let dir = TestDir::new("apple-restore-stale-ca");
        let fake = FakeRunner::new();
        fake.assume_installed();
        let ctx = apple_cage(&dir, fake.clone(), &[]);

        let out = dir.join("out.tar.gz");
        let matches = leaf_matches(&[
            "agentcage",
            "cage",
            "backup",
            APPLE,
            "-o",
            &out.display().to_string(),
        ]);
        assert!(backup_inner(&ctx, &matches).is_ok());

        // What a destroy that could not finish leaves: no deployment,
        // and a CA store still on disk under the name.
        let certs = ctx.paths.apple_certs_dir("apple-clone");
        let public_certs = ctx.paths.apple_public_certs_dir("apple-clone");
        for dir in [&certs, &public_certs] {
            fs::create_dir_all(dir).unwrap();
            fs::write(dir.join("ca.pem"), "not a real certificate\n").unwrap();
        }

        let matches = leaf_matches(&[
            "agentcage",
            "cage",
            "restore",
            &out.display().to_string(),
            "--name",
            "apple-clone",
            "--no-start",
        ]);
        assert!(restore_inner(&ctx, &matches).is_ok());

        assert!(ctx.paths.deployment_exists("apple-clone"));
        assert!(!certs.exists(), "the leftover CA survived the restore");
        assert!(!public_certs.exists(), "the leftover public cert survived");
    }

    /// Restoring onto a name that already exists is refused without
    /// `--force`, before anything is written — the same contract as the
    /// container path, reached through the apple branch.
    #[test]
    fn an_apple_restore_onto_an_existing_cage_needs_force() {
        let dir = TestDir::new("apple-restore-exists");
        let fake = FakeRunner::new();
        fake.assume_installed();
        let ctx = apple_cage(&dir, fake.clone(), &[("capture", "{\"id\": 1}\n")]);

        let out = dir.join("out.tar.gz");
        let matches = leaf_matches(&[
            "agentcage",
            "cage",
            "backup",
            APPLE,
            "-o",
            &out.display().to_string(),
        ]);
        assert!(backup_inner(&ctx, &matches).is_ok());

        let before = fs::read_to_string(ctx.paths.stored_config_path(APPLE)).unwrap();
        let matches = leaf_matches(&[
            "agentcage",
            "cage",
            "restore",
            &out.display().to_string(),
            "--no-start",
        ]);
        assert!(restore_inner(&ctx, &matches).is_err());
        assert_eq!(
            fs::read_to_string(ctx.paths.stored_config_path(APPLE)).unwrap(),
            before
        );
        assert!(fake.calls().is_empty(), "{:?}", fake.argv_sequence());
    }

    /// **The ordering, on the apple branch.**
    /// `test_force_restore_contextless_apple_keeps_existing_cage` in
    /// `tests/test_backup_restore.py`, ported: a `--force` restore of
    /// an apple tarball that cannot rebuild the cage has to be refused
    /// *before* the destroy, or the host is left with neither the old
    /// cage nor a restored one.
    ///
    /// This is also what pins the dispatch's position. The apple branch
    /// sits after the shared extraction and preflight, so a tarball
    /// that fails the preflight never reaches [`restore_apple`] and
    /// never stops or destroys anything.
    #[test]
    fn a_forced_apple_restore_of_a_contextless_tarball_keeps_the_existing_cage() {
        let dir = TestDir::new("apple-restore-force-contextless");
        let fake = FakeRunner::new();
        fake.assume_installed();
        let ctx = apple_cage(&dir, fake.clone(), &[]);
        let before = fs::read_to_string(ctx.paths.stored_config_path(APPLE)).unwrap();

        // An apple backup whose cage.yaml builds from a Containerfile
        // the tarball omits.
        let tarball = dir.join("old.tar.gz");
        archive::write_targz(
            &tarball,
            &[
                Member::Dir(format!("{ROOT}/config")),
                Member::File(
                    format!("{ROOT}/config/cage.yaml"),
                    "name: apple-cage\nisolation: apple-container\ncontainer:\n  \
                     image: docker.io/library/node:22-slim\n  build:\n    \
                     containerfile: Containerfile\n"
                        .as_bytes()
                        .to_vec(),
                ),
                Member::File(
                    format!("{ROOT}/manifest.json"),
                    format!(
                        "{{\"format_version\": 1, \"cage_name\": \"{APPLE}\", \
                          \"isolation\": \"apple-container\", \
                          \"secret_keys\": [\"ANTHROPIC_API_KEY\"], \
                          \"secrets_included\": false}}\n"
                    )
                    .into_bytes(),
                ),
            ],
        )
        .unwrap();

        let matches = leaf_matches(&[
            "agentcage",
            "cage",
            "restore",
            &tarball.display().to_string(),
            "--force",
        ]);
        assert!(restore_inner(&ctx, &matches).is_err());

        assert!(ctx.paths.deployment_exists(APPLE));
        assert_eq!(
            fs::read_to_string(ctx.paths.stored_config_path(APPLE)).unwrap(),
            before
        );
        // Nothing was stopped or destroyed: no backend was reached at
        // all, which `FakeRunner`'s panic-on-unstubbed-call enforces as
        // firmly as this assertion does.
        assert!(fake.calls().is_empty(), "{:?}", fake.argv_sequence());
    }

    /// A `vm` cage backs up, and its secrets are read from the
    /// **guest** store.
    ///
    /// The routing is the whole assertion. Host podman would answer a
    /// vm cage's `secret ls` with an empty list and no error, so a
    /// `--include-secrets` backup would come out holding nothing and
    /// say nothing about it. The `limactl` prefix on the listing call
    /// is what says the values came from the store the cage actually
    /// reads.
    #[test]
    fn a_vm_cage_backs_up_from_the_guest_store() {
        let dir = TestDir::new("vm-backup");
        let fake = FakeRunner::new();
        fake.assume_installed();
        // The router asks whether the guest is running first.
        fake.on(
            ["limactl", "list", "--json", "agentcage-vm-cage"],
            Reply::ok("{\"status\": \"Running\"}\n"),
        );
        // Then the listing, and one read per stored key, in the guest.
        fake.on(["limactl", "shell"], Reply::ok("vm-cage.API_KEY\n"));
        let ctx = ctx(&dir, fake.clone());

        let source = dir.join("vm.yaml");
        fs::write(
            &source,
            "name: vm-cage\nisolation: vm\ncontainer:\n  \
             image: docker.io/library/node:22-slim\n",
        )
        .unwrap();
        ctx.paths.save_deployment("vm-cage", &source).unwrap();
        fs::write(
            ctx.paths.metadata_path("vm-cage"),
            "{\"agentcage_version\": \"0.40.1\", \"network_octet\": 42}\n",
        )
        .unwrap();

        let out = dir.join("out.tar.gz");
        let matches = leaf_matches(&[
            "agentcage",
            "cage",
            "backup",
            "vm-cage",
            "-o",
            &out.display().to_string(),
        ]);
        assert!(backup_inner(&ctx, &matches).is_ok());
        assert!(out.exists());

        // Every podman verb went through `limactl`, which is the point.
        let calls = fake.argv_sequence();
        assert!(
            calls
                .iter()
                .all(|argv| argv.first().map(String::as_str) == Some("limactl")),
            "a host podman call escaped: {calls:?}"
        );
        assert!(
            calls.iter().any(|argv| argv.contains(&"secret".to_owned())),
            "the guest store was never listed: {calls:?}"
        );
    }

    /// A `vm` cage whose guest is **stopped** falls back to host
    /// podman, as earlier releases did, and that is the honest answer:
    /// the guest's store does not exist while the guest is down, so
    /// there is nothing to ask.
    ///
    /// Pinned because the fallback is silent. A backup taken while the
    /// VM is down records *no* secrets and reports success, and the
    /// only thing distinguishing it from a cage with no secrets is this
    /// test saying so.
    #[test]
    fn a_stopped_vm_cage_backs_up_from_the_host_store() {
        let dir = TestDir::new("vm-backup-stopped");
        let fake = FakeRunner::new();
        fake.assume_installed();
        fake.on(
            ["limactl", "list"],
            Reply::ok("{\"status\": \"Stopped\"}\n"),
        );
        fake.on(["podman", "secret", "ls"], Reply::ok(""));
        let ctx = ctx(&dir, fake.clone());

        let source = dir.join("vm.yaml");
        fs::write(
            &source,
            "name: vm-cage\nisolation: vm\ncontainer:\n  \
             image: docker.io/library/node:22-slim\n",
        )
        .unwrap();
        ctx.paths.save_deployment("vm-cage", &source).unwrap();
        fs::write(
            ctx.paths.metadata_path("vm-cage"),
            "{\"agentcage_version\": \"0.40.1\", \"network_octet\": 42}\n",
        )
        .unwrap();

        let out = dir.join("out.tar.gz");
        let matches = leaf_matches(&[
            "agentcage",
            "cage",
            "backup",
            "vm-cage",
            "-o",
            &out.display().to_string(),
        ]);
        assert!(backup_inner(&ctx, &matches).is_ok());
        assert!(out.exists());
        let calls = fake.argv_sequence();
        assert!(
            calls
                .iter()
                .any(|argv| argv.first().map(String::as_str) == Some("podman")),
            "the host store was never asked: {calls:?}"
        );
    }

    /// The argv prefix of a podman call inside `vm-cage`'s guest.
    fn guest_podman(verb: &[&str]) -> Vec<String> {
        [
            "limactl",
            "shell",
            "--workdir",
            "/",
            "--tty=false",
            "agentcage-vm-cage",
            "--",
            "podman",
        ]
        .iter()
        .chain(verb)
        .map(|part| (*part).to_owned())
        .collect()
    }

    /// Deploys `vm-cage`, an `isolation: vm` cage with one named volume.
    fn deploy_vm_cage_with_a_volume(ctx: &Ctx, dir: &TestDir) {
        let source = dir.join("vm.yaml");
        fs::write(
            &source,
            "name: vm-cage\nisolation: vm\ncontainer:\n  \
             image: docker.io/library/node:22-slim\n  \
             named_volumes:\n    vm-cage-workspace: /workspace\n",
        )
        .unwrap();
        ctx.paths.save_deployment("vm-cage", &source).unwrap();
        fs::write(
            ctx.paths.metadata_path("vm-cage"),
            "{\"agentcage_version\": \"0.40.1\", \"network_octet\": 42}\n",
        )
        .unwrap();
    }

    /// **A vm cage's named volumes are backed up**, from the guest's
    /// podman. They used to be skipped without a word: the export was
    /// host-only, and the tarball came out with no volume in it.
    #[test]
    fn a_vm_cage_backs_up_its_named_volumes_from_the_guest() {
        let dir = TestDir::new("vm-backup-volumes");
        let fake = FakeRunner::new();
        fake.assume_installed();
        fake.on(
            ["limactl", "list", "--json", "agentcage-vm-cage"],
            Reply::ok("{\"status\": \"Running\"}\n"),
        );
        fake.on(guest_podman(&["volume", "exists"]), Reply::success());
        fake.on(
            guest_podman(&["volume", "export"]),
            Reply::ok("workspace tar"),
        );
        fake.on(["limactl", "shell"], Reply::ok(""));
        let ctx = ctx(&dir, fake.clone());
        deploy_vm_cage_with_a_volume(&ctx, &dir);

        let out = dir.join("out.tar.gz");
        let matches = leaf_matches(&[
            "agentcage",
            "cage",
            "backup",
            "vm-cage",
            "-o",
            &out.display().to_string(),
        ]);
        assert!(backup_inner(&ctx, &matches).is_ok());

        assert_eq!(
            archive::read_member(&out, &format!("{ROOT}/volumes/vm-cage-workspace.tar")).unwrap(),
            Some(b"workspace tar".to_vec())
        );
        let manifest = Manifest::parse(
            &String::from_utf8(
                archive::read_member(&out, &format!("{ROOT}/manifest.json"))
                    .unwrap()
                    .unwrap(),
            )
            .unwrap(),
        )
        .unwrap();
        assert_eq!(manifest.named_volumes, ["vm-cage-workspace"]);
        let calls = fake.argv_sequence();
        assert!(
            calls
                .iter()
                .all(|argv| argv.first().map(String::as_str) == Some("limactl")),
            "a host podman call escaped: {calls:?}"
        );
    }

    /// A vm cage with named volumes and a **stopped** guest is refused
    /// rather than archived without them. The router would answer with
    /// host podman, which has never heard of the volumes, and the
    /// backup would report success holding none of the cage's data.
    #[test]
    fn a_stopped_vm_cage_with_named_volumes_is_refused() {
        let dir = TestDir::new("vm-backup-volumes-stopped");
        let fake = FakeRunner::new();
        fake.assume_installed();
        fake.on(
            ["limactl", "list"],
            Reply::ok("{\"status\": \"Stopped\"}\n"),
        );
        fake.on(["podman", "secret", "ls"], Reply::ok(""));
        let ctx = ctx(&dir, fake.clone());
        deploy_vm_cage_with_a_volume(&ctx, &dir);

        let out = dir.join("out.tar.gz");
        let matches = leaf_matches(&[
            "agentcage",
            "cage",
            "backup",
            "vm-cage",
            "-o",
            &out.display().to_string(),
        ]);
        assert!(backup_inner(&ctx, &matches).is_err());
        assert!(!out.exists(), "a backup without the volumes was written");
        assert!(
            named_volume_calls(&fake).is_empty(),
            "{:?}",
            fake.argv_sequence()
        );
    }

    /// **A vm restore writes its secrets to the host store**, which is
    /// the staging area the deploy's secret bridge mirrors into the
    /// guest — not a mistake, but not obvious either.
    ///
    /// `cli.py:3973` builds its podman handle after the `--force`
    /// destroy has removed the deployment, so `_podman_for_cage` sees
    /// no cage and answers host. It has to: the Lima guest is created
    /// by the deploy that runs *after* this, so there is no guest store
    /// to write into yet. [`VmBackend::bridge_secrets`] then copies the
    /// host store into the guest.
    ///
    /// Pinned because the reasoning is invisible in the code and the
    /// obvious "fix" — routing this through
    /// [`agentcage_cli::cage_podman::CagePodman`] like `cage backup`
    /// does — would write into a guest that does not exist. If this
    /// test fails, a router crept in here.
    #[test]
    fn a_vm_restore_uses_the_host_store() {
        let dir = TestDir::new("vm-restore-host-store");
        let fake = FakeRunner::new();
        fake.assume_installed();
        // Host podman answers everything. A `limactl` call would panic
        // on the unstubbed argv, which is the assertion.
        fake.on(["podman", "secret"], Reply::success());
        let ctx = ctx(&dir, fake.clone());

        let backup_dir = dir.join("agentcage-backup");
        fs::create_dir_all(backup_dir.join("secrets")).unwrap();
        fs::write(backup_dir.join("secrets/API_KEY"), "v").unwrap();
        let manifest = Manifest::parse(
            "{\"format_version\": 1, \"cage_name\": \"vm-cage\", \
             \"isolation\": \"vm\", \"secret_keys\": [\"API_KEY\"], \
             \"secrets_included\": true}",
        )
        .unwrap();

        let podman = agentcage_exec::tools::podman::Podman::new(ctx.runner.as_ref());
        restore_secrets(&podman, &manifest, "vm-cage", &backup_dir, None);

        let calls = fake.argv_sequence();
        assert!(!calls.is_empty(), "no secret was restored at all");
        assert!(
            calls
                .iter()
                .all(|argv| argv.first().map(String::as_str) == Some("podman")),
            "a restore reached the guest store: {calls:?}"
        );
    }

    /// A `secrets/KEY` that is a link is not a secret. Read through, it
    /// would store whatever host file it reaches as the cage's secret,
    /// which the agent can then read. The regular file beside it is
    /// still restored.
    #[test]
    fn a_secret_that_is_a_link_is_not_read() {
        let dir = TestDir::new("restore-secret-link");
        let fake = FakeRunner::new();
        fake.assume_installed();
        fake.on(["podman", "secret"], Reply::success());
        let ctx = ctx(&dir, fake.clone());

        fs::write(dir.join("host-file"), "HOST CONTENT").unwrap();
        let backup_dir = dir.join("agentcage-backup");
        fs::create_dir_all(backup_dir.join("secrets")).unwrap();
        fs::write(backup_dir.join("secrets/API_KEY"), "v").unwrap();
        std::os::unix::fs::symlink(dir.join("host-file"), backup_dir.join("secrets/STOLEN"))
            .unwrap();
        let manifest = Manifest::parse(
            "{\"format_version\": 1, \"cage_name\": \"x\", \
             \"isolation\": \"container\", \"secret_keys\": [\"API_KEY\"], \
             \"secrets_included\": true}",
        )
        .unwrap();

        let podman = agentcage_exec::tools::podman::Podman::new(ctx.runner.as_ref());
        restore_secrets(&podman, &manifest, "x", &backup_dir, None);

        let calls = fake.argv_sequence();
        assert!(
            calls.iter().flatten().any(|arg| arg == "x.API_KEY"),
            "the regular secret was not restored: {calls:?}"
        );
        assert!(
            !calls.iter().flatten().any(|arg| arg.contains("STOLEN")),
            "a link was read as a secret: {calls:?}"
        );
    }

    /// The same for a `secrets/` that is itself a link to a directory:
    /// every file in that directory would have become a secret.
    #[test]
    fn a_secrets_dir_that_is_a_link_is_not_read() {
        let dir = TestDir::new("restore-secrets-dir-link");
        let fake = FakeRunner::new();
        fake.assume_installed();
        let ctx = ctx(&dir, fake.clone());

        fs::create_dir_all(dir.join("host-dir")).unwrap();
        fs::write(dir.join("host-dir/id_rsa"), "PRIVATE KEY").unwrap();
        let backup_dir = dir.join("agentcage-backup");
        fs::create_dir_all(&backup_dir).unwrap();
        std::os::unix::fs::symlink(dir.join("host-dir"), backup_dir.join("secrets")).unwrap();
        let manifest = Manifest::parse(
            "{\"format_version\": 1, \"cage_name\": \"x\", \
             \"isolation\": \"container\", \"secrets_included\": true}",
        )
        .unwrap();

        let podman = agentcage_exec::tools::podman::Podman::new(ctx.runner.as_ref());
        restore_secrets(&podman, &manifest, "x", &backup_dir, None);
        assert!(
            fake.argv_sequence().is_empty(),
            "{:?}",
            fake.argv_sequence()
        );
    }

    /// And for the capture log, which is copied into the cage's data
    /// dir: a link there would copy a host file to where the operator
    /// reads it as the cage's traffic.
    #[test]
    fn a_capture_log_that_is_a_link_is_not_copied() {
        let dir = TestDir::new("restore-capture-link");
        let ctx = ctx(&dir, FakeRunner::new());

        fs::write(dir.join("host-file"), "HOST CONTENT").unwrap();
        let backup_dir = dir.join("agentcage-backup");
        fs::create_dir_all(backup_dir.join("capture")).unwrap();
        std::os::unix::fs::symlink(
            dir.join("host-file"),
            backup_dir.join("capture/capture.jsonl"),
        )
        .unwrap();

        restore_capture(&ctx, "x", &backup_dir);
        assert!(!ctx.paths.capture_file("x").exists());
    }

    /// What an extracted backup's links may be: the ones `cage backup`
    /// writes, under `config/` and pointing inside it. Everything else
    /// passes `extract_into`'s looser rule (inside the staging dir) and
    /// is refused here.
    #[test]
    fn staged_links_are_accepted_only_inside_the_config_dir() {
        let plant = |label: &str, link: &str, target: &str| {
            let dir = TestDir::new(&format!("restore-staged-links-{label}"));
            let backup_dir = dir.join("agentcage-backup");
            for sub in ["config/skills", "secrets", "capture", "volumes"] {
                fs::create_dir_all(backup_dir.join(sub)).unwrap();
            }
            fs::write(backup_dir.join("config/cage.yaml"), "name: x\n").unwrap();
            fs::write(backup_dir.join("config/skills/tool.py"), "").unwrap();
            std::os::unix::fs::symlink(target, backup_dir.join(link)).unwrap();
            let verdict = check_staged_links(&backup_dir);
            (dir, verdict)
        };

        for (label, link, target) in [
            ("sibling", "config/skills/alias.py", "tool.py"),
            ("up", "config/skills/up", "../cage.yaml"),
            ("dangling", "config/dangling", "nowhere.txt"),
        ] {
            let (_dir, verdict) = plant(label, link, target);
            assert_eq!(verdict, Ok(()), "{label}");
        }

        for (label, link, target) in [
            // Read as a secret, a capture log, a volume to import.
            ("secret", "secrets/KEY", "../config/cage.yaml"),
            ("capture", "capture/capture.jsonl", "../config/cage.yaml"),
            ("volume", "volumes/data.tar", "../config/cage.yaml"),
            // Inside the staging dir, outside the config dir: copied
            // into the cage's state dir, it points out of that.
            ("config-out", "config/skills/out", "../../secrets"),
            ("config-dir", "config/out", ".."),
            ("top", "extra", "config"),
        ] {
            let (_dir, verdict) = plant(label, link, target);
            let message = verdict.expect_err(label);
            assert!(
                message.contains(&format!("agentcage-backup/{link}")),
                "{label}: {message}"
            );
        }

        // `agentcage-backup` itself, and `config` itself.
        let dir = TestDir::new("restore-staged-links-root");
        fs::create_dir_all(dir.join("elsewhere/config")).unwrap();
        std::os::unix::fs::symlink("elsewhere", dir.join("agentcage-backup")).unwrap();
        assert!(check_staged_links(&dir.join("agentcage-backup")).is_err());
        let dir = TestDir::new("restore-staged-links-config");
        fs::create_dir_all(dir.join("agentcage-backup/other")).unwrap();
        std::os::unix::fs::symlink("other", dir.join("agentcage-backup/config")).unwrap();
        assert!(check_staged_links(&dir.join("agentcage-backup")).is_err());
    }

    /// End to end: an archive whose `secrets/KEY` is a link is refused
    /// in the preflight, before a cage or a secret exists.
    #[test]
    fn a_restore_refuses_an_archive_with_a_link_outside_its_config_dir() {
        let dir = TestDir::new("restore-link-preflight");
        let fake = FakeRunner::new();
        fake.assume_installed();
        let ctx = ctx(&dir, fake.clone());
        let tarball = dir.join("backup.tar.gz");
        archive::write_targz(
            &tarball,
            &[
                Member::Dir(format!("{ROOT}/config")),
                Member::File(
                    format!("{ROOT}/config/cage.yaml"),
                    cage_yaml_mounting(RICH, RICH).into_bytes(),
                ),
                Member::File(
                    format!("{ROOT}/manifest.json"),
                    format!(
                        "{{\"format_version\": 1, \"cage_name\": \"{RICH}\", \
                         \"isolation\": \"container\", \"secrets_included\": true}}\n"
                    )
                    .into_bytes(),
                ),
                Member::Dir(format!("{ROOT}/secrets")),
                Member::Symlink(
                    format!("{ROOT}/secrets/KEY"),
                    "../config/cage.yaml".to_owned(),
                ),
            ],
        )
        .unwrap();

        let matches = restore_matches(&tarball, &["--no-start"]);
        assert!(restore_inner(&ctx, &matches).is_err());
        assert!(!ctx.paths.deployment_exists(RICH));
        assert!(
            fake.argv_sequence().is_empty(),
            "{:?}",
            fake.argv_sequence()
        );
    }

    /// An archive carrying one secret value, and a container cage's
    /// config with the given `secrets.allow_plaintext`.
    fn container_restore(
        dir: &TestDir,
        allow_plaintext: bool,
    ) -> (PathBuf, Manifest, agentcage_core::config::Config) {
        use agentcage_core::config::Config;
        let backup_dir = dir.join("agentcage-backup");
        fs::create_dir_all(backup_dir.join("secrets")).unwrap();
        fs::write(backup_dir.join("secrets/API_KEY"), "sk-not-a-real-key").unwrap();
        let manifest = Manifest::parse(
            "{\"format_version\": 1, \"cage_name\": \"acme\", \
             \"isolation\": \"container\", \"secret_keys\": [\"API_KEY\"], \
             \"secrets_included\": true}",
        )
        .unwrap();
        let mut config = Config {
            name: "acme".to_owned(),
            isolation: "container".to_owned(),
            ..Config::default()
        };
        config.secrets.allow_plaintext = allow_plaintext;
        (backup_dir, manifest, config)
    }

    /// Restore the archive of [`container_restore`] through the cage's
    /// at-rest store and hand back what was run.
    fn restore_container_secrets(
        label: &str,
        allow_plaintext: bool,
        fake: &FakeRunner,
    ) -> Vec<Vec<String>> {
        let dir = TestDir::new(label);
        let (backup_dir, manifest, config) = container_restore(&dir, allow_plaintext);
        let env = agentcage_cli::secrets::MapEnv::new();
        let host = agentcage_cli::secrets::SecretHost::new(fake, &env, true);
        let state_dir = dir.join("state");
        let store = super::RestoreStore {
            config: &config,
            host: &host,
            state_dir: &state_dir,
            platform: agentcage_cli::secrets::Platform::Other,
        };
        let podman = agentcage_exec::tools::podman::Podman::new(fake);
        restore_secrets(&podman, &manifest, "acme", &backup_dir, Some(&store));
        fake.argv_sequence()
    }

    /// **A container restore does not write plaintext the cage never
    /// opted into.** No encrypting backend, no `allow_plaintext`: the
    /// value is refused with a warning and nothing is run. It used to
    /// be a bare `podman secret create`, and that store keeps the value
    /// unencrypted on disk.
    #[test]
    fn a_container_restore_refuses_plaintext_without_the_opt_in() {
        let fake = FakeRunner::new();
        fake.stub_missing("systemd-creds");
        let calls = restore_container_secrets("restore-secret-refused", false, &fake);
        assert!(calls.is_empty(), "{calls:?}");
    }

    /// With a working `systemd-creds` the restored value is encrypted,
    /// on stdin, and never `podman secret create`d.
    #[test]
    fn a_container_restore_encrypts_with_systemd_creds_when_the_host_can() {
        let fake = FakeRunner::new();
        fake.stub_which("systemd-creds", "/usr/bin/systemd-creds");
        fake.on(["systemctl", "--version"], Reply::ok("systemd 256\n"));
        fake.on(["podman", "secret", "inspect"], Reply::status(1));
        fake.default_reply(Reply::success());
        let calls = restore_container_secrets("restore-secret-encrypted", false, &fake);

        assert!(
            calls
                .iter()
                .any(|argv| argv[0] == "systemd-creds" && argv.contains(&"API_KEY".to_owned())),
            "{calls:?}"
        );
        assert!(
            !calls.iter().any(|argv| argv.contains(&"create".to_owned())),
            "{calls:?}"
        );
        for call in fake.calls() {
            assert!(
                !call
                    .raw_argv()
                    .iter()
                    .any(|arg| arg.contains("sk-not-a-real-key")),
                "the value reached argv"
            );
        }
    }

    /// `secrets.allow_plaintext` is the opt-in that still restores into
    /// the podman store.
    #[test]
    fn a_container_restore_uses_the_podman_store_under_allow_plaintext() {
        let fake = FakeRunner::new();
        fake.stub_missing("systemd-creds");
        fake.on(["podman", "secret", "inspect"], Reply::status(1));
        fake.default_reply(Reply::success());
        let calls = restore_container_secrets("restore-secret-plaintext", true, &fake);
        assert_eq!(
            calls.last().map(Vec::as_slice),
            Some(&["podman", "secret", "create", "acme.API_KEY", "-"].map(str::to_owned)[..])
        );
    }

    /// The link refusal holds on the at-rest path too: a container
    /// restore that routes values through the cage's store still does
    /// not read a `secrets/KEY` that is a link, and still restores the
    /// regular file beside it.
    #[test]
    fn a_container_restore_does_not_read_a_secret_that_is_a_link() {
        let fake = FakeRunner::new();
        fake.stub_missing("systemd-creds");
        fake.on(["podman", "secret", "inspect"], Reply::status(1));
        fake.default_reply(Reply::success());

        let dir = TestDir::new("restore-secret-link-at-rest");
        let (backup_dir, manifest, config) = container_restore(&dir, true);
        fs::write(dir.join("host-file"), "HOST CONTENT").unwrap();
        std::os::unix::fs::symlink(dir.join("host-file"), backup_dir.join("secrets/STOLEN"))
            .unwrap();
        let env = agentcage_cli::secrets::MapEnv::new();
        let host = agentcage_cli::secrets::SecretHost::new(&fake, &env, true);
        let state_dir = dir.join("state");
        let store = super::RestoreStore {
            config: &config,
            host: &host,
            state_dir: &state_dir,
            platform: agentcage_cli::secrets::Platform::Other,
        };
        let podman = agentcage_exec::tools::podman::Podman::new(&fake);
        restore_secrets(&podman, &manifest, "acme", &backup_dir, Some(&store));

        let calls = fake.argv_sequence();
        assert!(
            calls.iter().flatten().any(|arg| arg == "acme.API_KEY"),
            "the regular secret was not restored: {calls:?}"
        );
        assert!(
            !calls.iter().flatten().any(|arg| arg.contains("STOLEN")),
            "a link was read as a secret: {calls:?}"
        );
        for call in fake.calls() {
            assert!(
                !call
                    .raw_argv()
                    .iter()
                    .any(|arg| arg.contains("HOST CONTENT")),
                "the link's target reached argv"
            );
        }
    }

    /// **The union rule, which is half of the stale-value bug.**
    ///
    /// The other half — preferring the at-rest *value* over the runtime
    /// copy — is not asserted here, because it needs a store whose
    /// `runtime_decrypts()` is false, and the only non-apple one is the
    /// keychain, whose resolution is platform-dependent.
    #[test]
    fn at_rest_keys_are_added_without_disturbing_the_runtime_order() {
        // The case that used to lose a secret: set, never deployed.
        let mut only_at_rest: Vec<String> = Vec::new();
        merge_at_rest_keys(&mut only_at_rest, &["API_KEY".to_owned()]);
        assert_eq!(only_at_rest, ["API_KEY"]);

        // The container case: the two lists are the same, and the
        // archive member order must not move.
        let mut same = vec!["B".to_owned(), "A".to_owned()];
        merge_at_rest_keys(&mut same, &["A".to_owned(), "B".to_owned()]);
        assert_eq!(same, ["B", "A"], "a container cage's order is unchanged");

        // A key only the runtime store has survives: that is a value
        // written straight into podman, which `backend: plaintext` does.
        let mut both = vec!["RUNTIME_ONLY".to_owned()];
        merge_at_rest_keys(&mut both, &["AT_REST_ONLY".to_owned()]);
        assert_eq!(both, ["RUNTIME_ONLY", "AT_REST_ONLY"]);
    }

    /// An isolation nobody implemented is still refused, and the apple
    /// dispatch must not have become a general "not container" branch
    /// on the way in.
    #[test]
    fn an_unknown_backend_is_still_refused() {
        let dir = TestDir::new("gvisor-backup-refused");
        let fake = FakeRunner::new();
        fake.assume_installed();
        let ctx = ctx(&dir, fake);

        let source = dir.join("gvisor.yaml");
        fs::write(
            &source,
            "name: gv-cage\nisolation: gvisor\ncontainer:\n  \
             image: docker.io/library/node:22-slim\n",
        )
        .unwrap();
        ctx.paths.save_deployment("gv-cage", &source).unwrap();
        fs::write(
            ctx.paths.metadata_path("gv-cage"),
            "{\"agentcage_version\": \"0.40.1\", \"network_octet\": 42}\n",
        )
        .unwrap();

        let out = dir.join("out.tar.gz");
        let matches = leaf_matches(&[
            "agentcage",
            "cage",
            "backup",
            "gv-cage",
            "-o",
            &out.display().to_string(),
        ]);
        assert!(backup_inner(&ctx, &matches).is_err());
        assert!(!out.exists());
    }

    #[test]
    fn cage_names_from_a_manifest_are_checked() {
        assert!(is_valid_cage_name("basic"));
        assert!(is_valid_cage_name("a"));
        assert!(is_valid_cage_name("e2e-second"));
        assert!(is_valid_cage_name("0abc"));
        assert!(!is_valid_cage_name(""));
        assert!(!is_valid_cage_name("-leading"));
        assert!(!is_valid_cage_name("Upper"));
        assert!(!is_valid_cage_name("has/slash"));
        assert!(!is_valid_cage_name("../escape"));
        assert!(!is_valid_cage_name("has_underscore"));
        assert!(!is_valid_cage_name(&"a".repeat(64)));
        assert!(is_valid_cage_name(&"a".repeat(63)));
    }

    #[test]
    fn the_default_filename_timestamp_is_fifteen_characters() {
        let stamp = file_timestamp();
        assert_eq!(stamp.len(), 15, "{stamp}");
        assert_eq!(stamp.as_bytes()[8], b'-');
        assert_eq!(stamp.chars().filter(char::is_ascii_digit).count(), 14);
    }
}
