//! `cage create` — build images, generate quadlets, install, and start.
//!
//! `cli.py:835`, in the order it does things, because the order is the
//! contract: state is saved before the build so a failed build leaves a
//! cage that `cage update` can retry, secrets are stored before the
//! build so they are available to it, and `save_proxy_config` runs
//! before the build so the egress has something to read the moment the
//! quadlet starts it.

use std::path::{Path, PathBuf};
use std::process::ExitCode;

use agentcage_core::config::Config;
use agentcage_core::har::json::Json;
use clap::ArgMatches;

use crate::cli::context::{Ctx, EXIT_FAILURE, load_and_validate};
use agentcage_cli::deploy;
use agentcage_cli::services;

/// The body.
pub(crate) fn main(ctx: &Ctx, matches: &ArgMatches) -> ExitCode {
    match run(ctx, matches) {
        Ok(()) => ExitCode::SUCCESS,
        Err(code) => code,
    }
}

#[expect(
    clippy::too_many_lines,
    reason = "one body, matching `cli.py:835`. Every step reads state \
              the previous one wrote and the order is observable from \
              outside — splitting it would mean threading a dozen \
              intermediates through helpers with no meaning apart from \
              this sequence."
)]
fn run(ctx: &Ctx, matches: &ArgMatches) -> Result<(), ExitCode> {
    agentcage_cli::output::banner(&ctx.version);

    let config_path = resolve_config_argument(matches)?;
    let no_cache = matches.get_flag("no_cache");
    let pull = matches.get_flag("pull");
    let show_timing = matches.get_flag("show_timing");
    if show_timing {
        // Turns on timing output. See `timing::enable_echo` for why this
        // is a flag and not an environment write.
        agentcage_cli::timing::enable_echo();
    }
    let secrets: Vec<String> = matches
        .get_many::<String>("secrets")
        .map_or_default(|values| values.cloned().collect());

    let mut config = load_and_validate(&config_path)?;
    warn_about_rw_host_binds(&config);

    let name = config.name.clone();
    if ctx.paths.deployment_exists(&name) {
        eprintln!("error: cage '{name}' already exists");
        eprintln!("  Use 'agentcage cage update {name}' to update it.");
        return Err(ExitCode::from(EXIT_FAILURE));
    }

    let podman = agentcage_exec::tools::podman::Podman::new(ctx.runner.as_ref());
    let env = agentcage_cli::secrets::SystemEnv;

    // Secrets given with `--set-secret` are about to exist, so they are
    // not missing.
    let being_set: Vec<&str> = secrets
        .iter()
        .map(|spec| spec.split_once('=').map_or(spec.as_str(), |(key, _)| key))
        .collect();
    // Only the container backend keeps secrets on host podman; asking
    // it about a vm or apple-container cage reports every key missing
    // (see `cage update`).
    let missing: Vec<String> = if config.isolation == "container" {
        services::check_secrets(&podman, &ctx.paths, &name, &config, &env)
            .into_iter()
            .filter(|key| !being_set.contains(&key.as_str()))
            .collect()
    } else {
        Vec::new()
    };
    if !missing.is_empty() {
        eprintln!("error: missing secrets for cage '{name}':");
        for key in &missing {
            eprintln!("  {key}");
        }
        eprintln!("Create them with --set-secret or after creation:");
        let flags = missing.iter().fold(String::new(), |mut acc, key| {
            use std::fmt::Write as _;
            let _ = write!(acc, " -s {key}=VALUE");
            acc
        });
        eprintln!(
            "  agentcage cage create -c {}{flags}",
            config_path.display()
        );
        return Err(ExitCode::from(EXIT_FAILURE));
    }

    report_port_conflicts(&config)?;

    // A leftover CA under this name goes before any state is written,
    // so a refusal leaves nothing for `cage update` to deploy over it.
    if let Err(message) = ctx.purge_stale_ca(&config.isolation, &name) {
        eprintln!("error: {message}");
        return Err(ExitCode::from(EXIT_FAILURE));
    }

    // Custom inspector plugins are copied out of the operator's tree
    // now, while it is at hand; a missing file refuses the create before
    // any deployment state exists.
    ctx.paths
        .stage_inspector_plugins(
            &name,
            &config,
            config_path.parent().unwrap_or(Path::new(".")),
        )
        .map_err(|error| state_error(&error))?;

    // ── state ───────────────────────────────────────────
    ctx.paths
        .save_deployment(&name, &config_path)
        .map_err(|error| state_error(&error))?;
    // Rules may omit `placeholder:` — persist generated tokens into the
    // stored config and reload so the quadlets and the proxy see them.
    let filled = ctx
        .paths
        .fill_placeholders(&name, None, &mut agentcage_state::mint_placeholder)
        .map_err(|error| state_error(&error))?;
    if filled {
        config = ctx
            .paths
            .load_deployment_config(&name, &agentcage_cli::hostenv::RealHost)
            .map_err(|error| state_error(&error))?;
    }

    let mut metadata = vec![("agentcage_version".to_owned(), Json::string(&ctx.version))];
    if let Some(scaffold) =
        agentcage_cli::registry::infer_scaffold_from_image(&config.container.image)
    {
        metadata.push(("scaffold".to_owned(), Json::string(&scaffold)));
    }
    ctx.paths
        .save_metadata(&name, &Json::Object(metadata))
        .map_err(|error| state_error(&error))?;

    // Freeze the Containerfile and its sibling build inputs so a later
    // `cage update` can rebuild without the operator's tree.
    stage_context(&config, &config_path, &ctx.paths.deployment_dir(&name));

    // ── secrets ─────────────────────────────────────────
    if !secrets.is_empty() {
        store_secrets(ctx, &config, &name, &secrets)?;
    }

    // `env:` and `cmd:` sources are materialized into the cage's
    // at-rest store now (a `.cred` blob, or the podman store under
    // `allow_plaintext`), so the units rendered below find them.
    if config.isolation == "container" {
        let host = agentcage_cli::secrets::SecretHost::detect(ctx.runner.as_ref(), &env);
        let skip = std::collections::BTreeSet::new();
        match host.resolve_and_populate(
            &podman,
            &config,
            &name,
            &ctx.paths.deployment_dir(&name),
            &skip,
            true,
            agentcage_cli::secrets::Platform::host(),
        ) {
            Ok(populated) => {
                for warning in &populated.warnings {
                    eprintln!("{warning}");
                }
            }
            Err(error) => {
                eprintln!("error: {}", error.message());
                return Err(ExitCode::from(EXIT_FAILURE));
            }
        }
    }

    let config_host_path = ctx
        .paths
        .save_proxy_config(&name, &ctx.version)
        .map_err(|error| state_error(&error))?;
    ctx.paths
        .save_dns_allowlist(&name, &agentcage_cli::hostenv::RealHost)
        .map_err(|error| state_error(&error))?;

    // ── images ──────────────────────────────────────────
    if config.isolation == "container" && !config.container.build.containerfile.is_empty() {
        let phase = agentcage_cli::timing::Phase::start("build.cage", Some(&name));
        let outcome = build_container_image(
            ctx,
            &config,
            agentcage_cli::staging::parent_dir(&config_path),
            no_cache,
            pull,
        );
        drop(phase);
        outcome?;
    }

    // A `localhost/` image only ever exists in the local store (a
    // scaffold or Containerfile build, normally the one just above), so
    // pulling it can only fail, after podman's three registry retries
    // against https://localhost/.
    if config.isolation == "container" && !config.container.image.starts_with("localhost/") {
        println!("Pulling {}...", config.container.image);
        let phase = agentcage_cli::timing::Phase::start("pull.cage", Some(&name));
        let pulled = podman.pull(&config.container.image).unwrap_or(false);
        drop(phase);
        if !pulled {
            eprintln!(
                "warning: pull failed for {} (local image or no network — \
                 continuing with cached image)",
                config.container.image
            );
        }
    }

    let used_octets = services::collect_used_octets(&ctx.paths, "");
    let backend = ctx.ensure_backend_ready(&config)?;

    let deployed = services::build_and_deploy(
        &backend,
        &ctx.paths,
        &services::DeployPlan {
            config: &config,
            config_host_path: &config_host_path.display().to_string(),
            deploy_name: &name,
            used_octets: Some(&used_octets),
            network_octet: None,
            quiet: false,
            no_cache,
            pull,
        },
    );
    let deployed = match deployed {
        Ok(deployed) => deployed,
        Err(error) => {
            // Stop partially-started services but preserve state for
            // debugging: `cage update` is the documented retry.
            //
            // Not on the vm backend, where `stop` powers the Lima guest
            // off. The guest *is* the preserved state: all four recovery
            // commands printed below shell into it, and the units the
            // teardown would stop live inside it and go down with it
            // anyway. Powering it off is the opposite of what this branch
            // says it does.
            if config.isolation != "vm" {
                backend.stop(&name);
            }
            eprintln!("{error}");
            println!();
            eprintln!("Create failed. State preserved for debugging:");
            eprintln!("  Inspect logs:    agentcage cage logs {name}");
            eprintln!(
                "  Inspect quadlets: ls {}/{name}-*",
                backend.unit_dir().display()
            );
            eprintln!("  Retry:           agentcage cage update {name}");
            eprintln!("  Clean up:        agentcage cage destroy {name}");
            if show_timing {
                agentcage_cli::timing::print_summary(&name);
            }
            return Err(ExitCode::from(EXIT_FAILURE));
        }
    };

    // A successful create records the same fingerprint `cage update`
    // would, so the first update has something to compare against and
    // says "already up to date" instead of rebuilding a cage whose
    // inputs have not moved (issue #417). Deliberately the shared
    // `record_fingerprint`, not a second copy of "gather and save".
    //
    // There is no create variant that skips this: every success has
    // built, installed and started, which is exactly the precondition
    // a fingerprint asserts. The failure branch above returns before
    // reaching here, so a failed create preserves no fingerprint and
    // `cage update` still retries in full.
    deploy::record_fingerprint(
        &backend,
        &ctx.paths,
        deploy::FingerprintRequest {
            config: &config,
            name: &name,
            config_host_path: &config_host_path.display().to_string(),
            network_octet: Some(deployed.octet),
            refresh_images: false,
            units: Some(deployed.units),
        },
    )
    .map_err(|error| backend_error(&error))?;

    println!();
    println!("Logs:");
    println!("  agentcage cage logs {name}");

    if !config.help.is_empty() {
        println!();
        println!("{}", config.help.trim_end());
    }

    if show_timing {
        agentcage_cli::timing::print_summary(&name);
    }
    Ok(())
}

/// Reconcile the positional config and `-c/--config`.
///
/// Two parameters for one value, resolved here rather than declared
/// mutually exclusive, because the both-given case has its own pinned
/// error and `create ./x.yaml -c ./x.yaml` is allowed when
/// they are the same string.
fn resolve_config_argument(matches: &ArgMatches) -> Result<PathBuf, ExitCode> {
    let positional = matches.get_one::<String>("config_pos");
    let flag = matches.get_one::<String>("config_path");
    if let (Some(positional), Some(flag)) = (positional, flag)
        && positional != flag
    {
        eprintln!("error: config given both positionally and with -c; specify it once");
        return Err(ExitCode::from(EXIT_FAILURE));
    }
    let Some(path) = flag.or(positional) else {
        eprintln!(
            "error: missing config — pass a path (e.g. `create ./cage.yaml`) \
             or use -c/--config"
        );
        return Err(ExitCode::from(EXIT_FAILURE));
    };
    Ok(PathBuf::from(path))
}

/// CTF F4 — apple-container has an identity `uid_map`, so an rw host bind
/// gives the cage write access to the host at uid 1000.
///
/// Container and vm shift uids through rootless podman's user namespace,
/// so the warning is apple-container's alone.
fn warn_about_rw_host_binds(config: &Config) {
    if config.isolation != "apple-container" || config.container.volumes.is_empty() {
        return;
    }
    let mounts: Vec<&String> = config
        .container
        .volumes
        .iter()
        .filter(|volume| is_rw_host_bind(volume))
        .collect();
    if mounts.is_empty() {
        return;
    }
    eprintln!(
        "warning: apple-container has identity uid_map; rw host bind mounts \
         grant the cage write access to the host filesystem at uid 1000. \
         Affected mounts:"
    );
    for mount in mounts {
        eprintln!("  {mount}");
    }
    eprintln!(
        "  Add ``:ro`` to make these mounts read-only, or run on the \
         ``container`` / ``vm`` backend where rootless podman \
         user-namespace shift isolates the host uid range."
    );
}

/// `cli._is_rw_host_bind`.
///
/// A named volume has no host path — only a `/`- or `~`-rooted source
/// is a bind. The mode suffix exists only for a three-part spec, and
/// anything whose comma-separated options do not include `ro` is
/// writable.
#[must_use]
pub(crate) fn is_rw_host_bind(spec: &str) -> bool {
    let parts: Vec<&str> = spec.split(':').collect();
    if parts.len() < 2 {
        return false;
    }
    let source = parts[0];
    if !source.starts_with('/') && !source.starts_with('~') {
        return false;
    }
    let mode = if parts.len() >= 3 {
        parts[parts.len() - 1]
    } else {
        ""
    };
    !mode.split(',').any(|option| option == "ro")
}

/// The port-conflict refusal, shared with `cage update`.
///
/// # Errors
///
/// [`EXIT_FAILURE`] when any published host port is taken.
pub(crate) fn report_port_conflicts(config: &Config) -> Result<(), ExitCode> {
    let conflicts = services::check_port_availability(config);
    if conflicts.is_empty() {
        return Ok(());
    }
    for conflict in &conflicts {
        let container_port = conflict.spec.rsplit(':').next().unwrap_or_default();
        let suggestion = conflict.host_port.parse::<u16>().map_or_else(
            |_| conflict.host_port.clone(),
            |port| services::suggest_alt_port(port).to_string(),
        );
        eprintln!(
            "error: port {} on {} is already in use\n  \
             Another cage or service may be using this port.\n  \
             Change the host port in your cage config, e.g.:\n    \
             ports:\n      \
             - \"{}:{suggestion}:{container_port}\"",
            conflict.host_port, conflict.host_bind, conflict.host_bind
        );
    }
    Err(ExitCode::from(EXIT_FAILURE))
}

/// Freeze the Containerfile's build context into the cage's state dir.
///
/// Shared with `cage update -c`, which does exactly the same thing for
/// exactly the same reason.
pub(crate) fn stage_context(config: &Config, config_path: &Path, state_dir: &Path) {
    let containerfile = &config.container.build.containerfile;
    if containerfile.is_empty() {
        return;
    }
    let source = agentcage_cli::staging::parent_dir(config_path).join(containerfile);
    if !source.is_file() {
        return;
    }
    let context = agentcage_cli::staging::parent_dir(&source);
    if let Err(error) = agentcage_cli::staging::stage_build_context(context, state_dir, true, &[]) {
        eprintln!("warning: could not stage the build context: {error}");
    }
    // The return value says whether anything was written, which only
    // `cage restore`'s reporting cares about.
    let _ = agentcage_cli::staging::stage_scaffold_assets(&source, state_dir, &config.scaffold);
}

/// `services.build_container_image` plus `cli._build_container_image`'s
/// echo callback.
///
/// `config_dir` is where the `containerfile:` path is resolved from:
/// the config's own directory at create time, the cage's state
/// directory on an update without `-c`.
///
/// # Errors
///
/// [`EXIT_FAILURE`] if the build fails.
pub(crate) fn build_container_image(
    ctx: &Ctx,
    config: &Config,
    config_dir: &Path,
    no_cache: bool,
    pull: bool,
) -> Result<(), ExitCode> {
    let containerfile = agentcage_cli::hostenv::realpath(
        &deploy::resolve_containerfile(&config.container.build.containerfile, config_dir)
            .display()
            .to_string(),
    );
    let context_dir = Path::new(&containerfile)
        .parent()
        .map_or_else(|| ".".to_owned(), |p| p.display().to_string());

    // Point-in-time tag resolution. Scaffold-aware bumping happens
    // earlier in the update path; here only untagged registry refs in a
    // user-provided config are filled in.
    let (resolved_args, changes) = agentcage_cli::registry::resolve_build_args(
        ctx.runner.as_ref(),
        &config.container.build.args,
    );
    for change in &changes {
        println!("Build arg {}: {}", change.key, change.new);
    }

    // The resolved path, not the one they authored: for an existing
    // cage this is the staged copy in the state dir, and editing the
    // original has no effect.
    println!(
        "Building {} from {containerfile}{}...",
        config.container.image,
        if no_cache { " (no-cache)" } else { "" }
    );

    let podman = agentcage_exec::tools::podman::Podman::new(ctx.runner.as_ref());
    podman
        .build_image(
            &config.container.image,
            &context_dir,
            &agentcage_exec::tools::podman::BuildOptions {
                containerfile: Some(containerfile),
                cap_add: services::BUILD_CAPS
                    .iter()
                    .map(|c| (*c).to_owned())
                    .collect(),
                no_cache,
                pull,
                build_args: resolved_args,
                quiet: false,
            },
        )
        .map_err(|error| {
            eprintln!("error: {error}");
            ExitCode::from(EXIT_FAILURE)
        })
}

/// `--set-secret`, for the container backend.
///
/// `KEY=VALUE` or a bare `KEY`, which prompts. The prompt is
/// `click.prompt(..., hide_input=True)`: a terminal read with echo off.
///
/// The storing itself is [`SecretWriter`](crate::cli::secret::set::SecretWriter), shared with `secret set` —
/// it is `cli._store_secret`, and the two call sites have to agree
/// about which backend takes a value and what happens when it refuses.
///
/// The `KEY=VALUE` form puts a credential in agentcage's own argv and
/// in the operator's shell history. That is pre-existing and
/// deliberately reproduced (see [`agentcage_cli::secrets`]); the bare
/// `KEY` form is the one to reach for, and `secret set` has no other.
fn store_secrets(ctx: &Ctx, config: &Config, name: &str, specs: &[String]) -> Result<(), ExitCode> {
    let env = agentcage_cli::secrets::SystemEnv;
    let writer = crate::cli::secret::set::SecretWriter::new(
        ctx.runner.as_ref(),
        &env,
        config,
        name,
        ctx.paths.deployment_dir(name),
    );

    for spec in specs {
        let (key, value) = if let Some((key, value)) = spec.split_once('=') {
            (key.to_owned(), value.to_owned())
        } else {
            let value = agentcage_cli::terminal::prompt_hidden(&format!("Value for {spec}"))
                .map_err(|error| {
                    eprintln!("error: could not read a value for {spec}: {error}");
                    ExitCode::from(EXIT_FAILURE)
                })?;
            (spec.clone(), value)
        };
        writer.set(&key, &value)?;
    }
    Ok(())
}

fn state_error(error: &agentcage_state::StateError) -> ExitCode {
    eprintln!("error: {error}");
    ExitCode::from(EXIT_FAILURE)
}

fn backend_error(error: &agentcage_cli::backend::BackendError) -> ExitCode {
    eprintln!("error: {error}");
    ExitCode::from(EXIT_FAILURE)
}

#[cfg(test)]
mod tests {
    use super::{is_rw_host_bind, run};
    use crate::cli::context::Ctx;
    use agentcage_cli::backend::ContainerBackend;
    use agentcage_cli::backends::AnyBackend;
    use agentcage_cli::deploy;
    use agentcage_core::fingerprint::fingerprint_matches;
    use agentcage_core::har::json::Json;
    use agentcage_exec::{Elevation, FakeRunner, Reply};
    use agentcage_state::{Paths, TestDir};
    use std::fs;

    /// The pinned examples.
    #[test]
    fn rw_host_binds_are_flagged() {
        assert!(is_rw_host_bind("/Users/m1/proj:/workspace"));
        assert!(!is_rw_host_bind("/Users/m1/proj:/workspace:ro"));
        assert!(is_rw_host_bind("/Users/m1/proj:/workspace:rw"));
        assert!(!is_rw_host_bind("agentcage-cache:/cache"));
        assert!(is_rw_host_bind("~/proj:/workspace"));
        assert!(!is_rw_host_bind("/only-one-part"));
        assert!(!is_rw_host_bind("/a:/b:z,ro"));
        assert!(is_rw_host_bind("/a:/b:z,rw"));
    }

    /// `podman info`'s answer, reduced to the one key the renderer reads.
    const PODMAN_INFO: &str = r#"{"host": {"security": {"rootless": true}}}"#;
    /// An inspect with a digest, so the fingerprint has an identity to
    /// carry rather than `unavailable`.
    const IMAGE_INSPECT: &str = r#"[{
        "Id": "sha256:n1",
        "RepoDigests": ["node@sha256:abc"],
        "Os": "linux",
        "Architecture": "amd64"
    }]"#;

    const CONFIG: &str = "name: acme\n\
        container:\n  \
          image: node:22-slim\n\
        domains:\n  \
          allow:\n    \
            - example.com\n";

    /// The leaf `ArgMatches` for a `cage <verb>` invocation, parsed
    /// through the real command tree.
    fn leaf_matches(argv: &[&str]) -> clap::ArgMatches {
        crate::cli::command(false)
            .try_get_matches_from(argv)
            .unwrap()
            .subcommand()
            .and_then(|(_, sub)| sub.subcommand())
            .map(|(_, leaf)| leaf.clone())
            .expect("a two-level subcommand")
    }

    /// Everything the create path shells out to, answered by prefix so
    /// the test is about the fingerprint and not about argv order.
    fn stub_create(fake: &FakeRunner) {
        agentcage_cli::egress_image::provide_binary_for_tests(b"stub egress");
        fake.assume_installed()
            .on(["podman", "volume", "exists"], Reply::status(1))
            .on(["podman", "info"], Reply::ok(PODMAN_INFO))
            .on(["podman", "secret", "ls"], Reply::ok(""))
            .on(["podman", "build"], Reply::success())
            .on(["podman", "pull"], Reply::success())
            .on(["podman", "image", "inspect"], Reply::ok(IMAGE_INSPECT))
            .on(["systemctl", "--user"], Reply::success())
            .default_reply(Reply::success());
    }

    /// **`cage create` writes the fingerprint `cage update` reads.**
    ///
    /// It used to write none, so the first update after a create found
    /// nothing stored, called the cage changed and rebuilt it — a
    /// needless image build for every new cage, and a "this always
    /// rebuilds" lesson for the operator (issue #417).
    ///
    /// The assertion is not merely that a file appeared: the stored
    /// fingerprint is compared with the one `cage update`'s preflight
    /// computes, which is the exact comparison that decides the first
    /// update is a no-op. A create that gathered the inputs even
    /// slightly differently would write a file that never matches and
    /// pass a mere existence check.
    ///
    /// Ignored on macOS, where `cage create` cannot take this path. The
    /// stubs and the update side are the container backend's, and a Mac
    /// cage is never `container`: `validate` refuses it, and the default
    /// isolation is apple-container or vm. Both answers come from the
    /// real host, which `cage create` asks directly, not through the
    /// runner this test fakes.
    #[test]
    #[cfg_attr(
        target_os = "macos",
        ignore = "container isolation is not available on macOS"
    )]
    fn create_records_the_fingerprint_the_first_update_compares_against() {
        let dir = TestDir::new("create-fingerprint");
        let fake = FakeRunner::new();
        stub_create(&fake);
        let ctx = Ctx {
            paths: Paths::under(dir.join("home")),
            runner: Box::new(fake.clone()),
            version: "9.9.9".to_owned(),
        };
        let config_path = dir.join("cage.yaml");
        fs::write(&config_path, CONFIG).unwrap();

        run(
            &ctx,
            &leaf_matches(&[
                "agentcage",
                "cage",
                "create",
                &config_path.display().to_string(),
            ]),
        )
        .expect("create succeeds against the stubs");

        let stored = ctx
            .paths
            .load_fingerprint("acme")
            .expect("create records a fingerprint");
        assert!(
            !matches!(stored, Json::Object(ref pairs) if pairs.is_empty()),
            "{stored:?}"
        );

        // The update-side computation, exactly: nowhere rendered units,
        // and the octet the deploy persisted.
        let config = ctx
            .paths
            .load_deployment_config("acme", &agentcage_cli::hostenv::RealHost)
            .expect("the stored config loads");
        let metadata = ctx
            .paths
            .load_metadata("acme")
            .expect("metadata was written");
        let octet = match metadata.get("network_octet") {
            Some(&Json::Int(octet)) => u32::try_from(octet).ok(),
            _ => None,
        }
        .expect("the deploy recorded its octet");
        let backend = AnyBackend::Container(ContainerBackend::with_elevation(
            &ctx.paths,
            ctx.runner.as_ref(),
            &ctx.version,
            Elevation::none(),
        ));
        // `cage update` passes the path `save_proxy_config` returns, not
        // the stored cage.yaml, so the test has to as well.
        let config_host_path = ctx
            .paths
            .save_proxy_config("acme", &ctx.version)
            .expect("the proxy config is rewritten");
        let preflight = deploy::update_fingerprint(
            &backend,
            &ctx.paths,
            deploy::FingerprintRequest {
                config: &config,
                name: "acme",
                config_host_path: &config_host_path.display().to_string(),
                network_octet: Some(octet),
                refresh_images: false,
                units: None,
            },
        )
        .expect("the preflight fingerprint gathers");
        assert!(
            fingerprint_matches(&stored, &preflight.fingerprint),
            "the first update would rebuild: stored {stored:?}, computed {:?}",
            preflight.fingerprint.to_json()
        );
    }
}
