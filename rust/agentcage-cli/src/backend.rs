//! The `container` backend — rootless podman plus quadlet units.
//!
//! The `vm` and `apple-container` backends live elsewhere; everything
//! here that they would share — unit installation, quadlet removal — lives
//! in `agentcage-state`, so this file is the podman-and-systemd half
//! only.
//!
//! # Where the build context comes from
//!
//! A single binary has no package `data/` directory on disk to point
//! `podman build` at, so the context comes from
//! [`agentcage_assets::extract::build_context`], which materializes the
//! embedded tree into a cache dir keyed on the binary's version and
//! content hash (§2.1 of docs/history/rust-port-plan.md).

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use agentcage_core::config::{Config, ConfigError};
use agentcage_core::quadlets::{
    GenerateOptions, Quadlets, certs_volume, generate_quadlets, podman_storage_volume,
    public_certs_volume,
};
use agentcage_exec::tools::podman::{BuildOptions, Podman, secret_env_names};
use agentcage_exec::{CommandRunner, ExecError};
use agentcage_state::{Paths, Units};

use crate::hostenv::RealQuadletHost;

/// The capability set the egress image's build needs.
///
/// `setfcap` for dnsmasq's `NET_BIND_SERVICE` file capability; the rest
/// mirror the legacy proxy build's user creation and `apt-get install`
/// steps. The order is fixed, because it is the order that reaches
/// argv and the order the argv test pins.
pub const EGRESS_BUILD_CAPS: [&str; 6] = [
    "CAP_CHOWN",
    "CAP_FOWNER",
    "CAP_SETUID",
    "CAP_SETGID",
    "CAP_DAC_OVERRIDE",
    "CAP_SETFCAP",
];

/// The two services a v0.22 cage runs.
///
/// `ContainerBackend.service_names`. Not a function of the cage: the
/// shape is fixed, and `cage list` / `cage show` / `verify` all count
/// against it.
pub const SERVICE_NAMES: [&str; 2] = ["cage", "egress"];

/// The two podman volumes that hold a cage's CA.
///
/// `agentcage-certs-<name>` is the egress's private CA store — the key
/// and certificate it generated on its first start — and
/// `agentcage-public-certs-<name>` the public certificate the cage
/// mounts. Both belong to one cage and neither outlives it
/// (`docs/history/egress-port-plan.md` D11: a new CA per cage).
#[must_use]
pub fn ca_volumes(name: &str) -> [String; 2] {
    [certs_volume(name), public_certs_volume(name)]
}

/// What went wrong deploying.
#[derive(Debug)]
pub enum BackendError {
    /// podman or systemctl could not be run, or exited non-zero where
    /// that is fatal.
    Exec(ExecError),
    /// The renderer refused the config.
    Config(ConfigError),
    /// A state read or write failed.
    State(agentcage_state::StateError),
    /// The embedded asset tree could not be materialized.
    Assets(std::io::Error),
    /// A deploy step failed and said why itself.
    ///
    /// The vm backend's `RuntimeError`s — an egress that never became
    /// active, a cage service that would not start, an in-guest build
    /// that exited non-zero. Each has already printed its diagnostic
    /// (`systemctl status`, the unit's journal, podman's own build
    /// output); this carries the one-line summary the CLI turns into
    /// `error: …`.
    Failed(String),
}

impl std::fmt::Display for BackendError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Exec(e) => write!(f, "{e}"),
            Self::Config(e) => write!(f, "{e}"),
            Self::State(e) => write!(f, "{e}"),
            Self::Assets(e) => write!(f, "could not materialize the build context: {e}"),
            Self::Failed(message) => f.write_str(message),
        }
    }
}

impl std::error::Error for BackendError {}

/// The egress binary could not be staged, as the one-line deploy failure
/// it is.
impl From<crate::egress_image::StageError> for BackendError {
    fn from(error: crate::egress_image::StageError) -> Self {
        Self::Failed(error.to_string())
    }
}

impl From<ExecError> for BackendError {
    fn from(error: ExecError) -> Self {
        Self::Exec(error)
    }
}

impl From<ConfigError> for BackendError {
    fn from(error: ConfigError) -> Self {
        Self::Config(error)
    }
}

impl From<agentcage_state::StateError> for BackendError {
    fn from(error: agentcage_state::StateError) -> Self {
        Self::State(error)
    }
}

/// `ContainerBackend`.
#[derive(Debug)]
pub struct ContainerBackend<'a> {
    podman: Podman<'a>,
    units: Units<'a>,
    paths: &'a Paths,
    version: &'a str,
}

impl<'a> ContainerBackend<'a> {
    /// A backend bound to these paths, this runner and this version.
    ///
    /// `version` is the agentcage release: it tags the egress image, it
    /// is stamped into the cage
    /// quadlet, and it is written into `metadata.json`. One value, so
    /// the three cannot drift.
    #[must_use]
    pub fn new(paths: &'a Paths, runner: &'a dyn CommandRunner, version: &'a str) -> Self {
        Self::with_elevation(paths, runner, version, agentcage_exec::Elevation::detect())
    }

    /// The same, with the `runuser` prefix decided by the caller.
    ///
    /// What the argv tests use, so the recorded sequence does not depend
    /// on whether the suite happens to run under `sudo`.
    #[must_use]
    pub fn with_elevation(
        paths: &'a Paths,
        runner: &'a dyn CommandRunner,
        version: &'a str,
        elevation: agentcage_exec::Elevation,
    ) -> Self {
        Self {
            podman: Podman::with_elevation(runner, elevation.clone()),
            units: Units::with_elevation(paths, runner, elevation),
            paths,
            version,
        }
    }

    /// The podman wrapper, for callers that need one more verb.
    #[must_use]
    pub fn podman(&self) -> &Podman<'a> {
        &self.podman
    }

    /// The unit lifecycle.
    #[must_use]
    pub fn units(&self) -> &Units<'a> {
        &self.units
    }

    /// `check_prerequisites` — one issue string per unmet requirement.
    ///
    /// Only ever "Podman is not available" for this backend, and it is
    /// a list rather than a bool because the caller prints every issue
    /// under one header and the other two backends have several.
    #[must_use]
    pub fn check_prerequisites(&self) -> Vec<String> {
        if self.podman.info().is_err() {
            vec!["Podman is not available".to_owned()]
        } else {
            Vec::new()
        }
    }

    /// `ensure_ready` — nothing to recover.
    ///
    /// Rootless podman's systemd socket activation brings the service
    /// up on demand when the quadlets start. Kept as a method so the
    /// create/update path reads the same on every backend.
    pub const fn ensure_ready(&self) {}

    /// The egress image, `agentcage-egress:<version>-<hash>`.
    #[must_use]
    pub fn egress_image(&self) -> String {
        format!(
            "agentcage-egress:{}",
            crate::egress_image::tag(self.version)
        )
    }

    /// `build_artifacts` — build the static egress image.
    ///
    /// The user's own image is built and pulled by the create/update
    /// path, not here; this is the sidecar that agentcage-egress and
    /// dnsmasq run in, and it is shared by every cage on the host.
    ///
    /// # Errors
    ///
    /// [`BackendError::Assets`] if the embedded tree cannot be
    /// extracted, [`BackendError::Failed`] if this host carries no egress
    /// binary, [`BackendError::Exec`] if the build fails.
    pub fn build_artifacts(
        &self,
        no_cache: bool,
        pull: bool,
        quiet: bool,
    ) -> Result<(), BackendError> {
        let tag = self.egress_image();
        let context = agentcage_assets::extract::build_context().map_err(BackendError::Assets)?;
        crate::egress_image::stage(&context)?;
        let containerfile = context.join(agentcage_assets::egress::CONTAINERFILE_REL);
        if !quiet {
            println!("Building egress image ({tag})...");
        }
        self.podman.build_image(
            &tag,
            &context.display().to_string(),
            &BuildOptions {
                containerfile: Some(containerfile.display().to_string()),
                cap_add: EGRESS_BUILD_CAPS.iter().map(|c| (*c).to_owned()).collect(),
                no_cache,
                pull,
                build_args: Vec::new(),
                quiet,
            },
        )?;
        Ok(())
    }

    /// `generate_units` — render this cage's quadlets.
    ///
    /// Two probes happen before the render:
    /// `podman info` decides `rootless=`, and the secret store's env
    /// names make `Secret=` emission store-aware (issue #262). A failed
    /// store query falls back to `None`, which is the legacy
    /// emit-everything behaviour.
    ///
    /// # Errors
    ///
    /// [`BackendError::Exec`] if `podman info` fails, since a host
    /// without podman cannot deploy a
    /// container cage. [`BackendError::Config`] on a refusal from the
    /// renderer.
    pub fn generate_units(
        &self,
        config: &Config,
        config_host_path: &str,
        patches_host_dir: &str,
        deploy_name: &str,
        used_octets: Option<&BTreeSet<u32>>,
        network_octet: Option<u32>,
    ) -> Result<Quadlets, BackendError> {
        let info = self.podman.info()?;
        // `.get("host", {}).get("security", {}).get("rootless", True)`
        // — the default is True, which matters: a podman whose info
        // omits the key is assumed rootless.
        let rootless = info
            .get("host")
            .and_then(|h| h.get("security"))
            .and_then(|s| s.get("rootless"))
            .and_then(serde_json::Value::as_bool)
            .unwrap_or(true);
        let store_secrets: Option<BTreeSet<String>> = secret_env_names(&self.podman, deploy_name)
            .ok()
            .map(|names| names.into_iter().collect());
        let state = self.paths.quadlet_state_paths();
        let host = RealQuadletHost::new(self.paths.data_root());
        let egress_tag = crate::egress_image::tag(self.version);
        let quadlets = generate_quadlets(
            config,
            &GenerateOptions {
                config_host_path,
                patches_host_dir,
                deploy_name,
                rootless,
                used_octets,
                network_octet,
                store_secrets: store_secrets.as_ref(),
                state: &state,
                version: self.version,
                egress_tag: &egress_tag,
            },
            &host,
        )?;
        Ok(quadlets)
    }

    /// `install_units` — write each unit where its extension says and
    /// `daemon-reload`.
    ///
    /// # Errors
    ///
    /// [`BackendError::State`] on a failed write or reload.
    pub fn install_units(&self, quadlets: &Quadlets, quiet: bool) -> Result<(), BackendError> {
        self.units.install(
            quadlets
                .files
                .iter()
                .map(|(name, body)| (name.as_str(), body.as_str())),
        )?;
        if !quiet {
            println!(
                "Installed quadlet files to {}/",
                self.paths.quadlet_dir().display()
            );
        }
        Ok(())
    }

    /// `start` — restart the network and volume units, then start the
    /// cage.
    ///
    /// The restarts come first and their failures are *warnings*, which
    /// is deliberate: systemd may still consider a
    /// network or volume unit active from a previous run whose podman
    /// resources `cage destroy` already removed, and restarting is how
    /// they get recreated. A genuine failure surfaces on the cage unit
    /// below.
    ///
    /// # Errors
    ///
    /// [`BackendError::State`] only from `start`ing the cage service —
    /// the warnings above never fail the deploy.
    pub fn start(&self, name: &str, quiet: bool) -> Result<(), BackendError> {
        self.retire_dns_enabled_network(name, quiet);
        for unit in [
            format!("{name}-net-network.service"),
            format!("{name}-certs-volume.service"),
            format!("{name}-public-certs-volume.service"),
        ] {
            if let Err(error) = self.units.restart(&unit)
                && !quiet
            {
                let what = if unit.ends_with("-net-network.service") {
                    "network service"
                } else {
                    "volume service"
                };
                eprintln!("warning: failed to restart {what}: {error}");
            }
        }
        if self.units.has_podman_storage_volume(name) {
            // Swallowed without a warning, as it always has been.
            let _ = self
                .units
                .restart(&format!("{name}-podman-storage-volume.service"));
        }
        self.units.start(&format!("{name}-cage.service"))?;
        if !quiet {
            println!("Started {name}-cage");
        }
        Ok(())
    }

    /// Remove a cage network that still has Podman's DNS, so the restart
    /// in [`Self::start`] recreates it without.
    ///
    /// The network unit runs `podman network create --ignore`, which
    /// leaves an existing network exactly as it is: a cage created
    /// before the unit said `DisableDNS=true` would keep aardvark-dns on
    /// its bridge for ever. Nothing is asked of podman unless the
    /// installed unit says so, and nothing is removed unless podman
    /// answers that DNS is on. The subnet survives, because the unit
    /// carries it.
    ///
    /// Best-effort: podman refuses to remove a network a container is
    /// still attached to, and that is a warning, not a failed start.
    fn retire_dns_enabled_network(&self, name: &str, quiet: bool) {
        let unit = self.paths.quadlet_dir().join(format!("{name}-net.network"));
        let disables_dns = std::fs::read_to_string(unit)
            .is_ok_and(|body| body.lines().any(|line| line.trim() == "DisableDNS=true"));
        if !disables_dns {
            return;
        }
        let network = format!("{name}-net");
        if self.podman.network_dns_enabled(&network).ok().flatten() != Some(true) {
            return;
        }
        if self.podman.network_remove(&network).unwrap_or(false) {
            if !quiet {
                println!("Recreating network {network} without Podman DNS");
            }
        } else {
            eprintln!(
                "warning: network {network} still has Podman DNS enabled and could not be \
                 removed; stop the cage and run 'agentcage cage update {name}' again"
            );
        }
    }

    /// `stop` — stop both services, warning on each failure.
    pub fn stop(&self, name: &str) {
        for service in SERVICE_NAMES {
            if let Err(error) = self.units.stop(&format!("{name}-{service}.service")) {
                eprintln!("warning: failed to stop {name}-{service}: {error}");
            }
        }
    }

    /// `restart` — restart both services, warning on each failure.
    pub fn restart(&self, name: &str) {
        for service in SERVICE_NAMES {
            if let Err(error) = self.units.restart(&format!("{name}-{service}.service")) {
                eprintln!("warning: failed to restart {name}-{service}: {error}");
            }
        }
    }

    /// `is_running` — whether `<name>-<service>` is a running container.
    ///
    /// A podman that cannot be reached answers `false`.
    #[must_use]
    pub fn is_running(&self, name: &str, service: &str) -> bool {
        self.podman
            .container_running(&format!("{name}-{service}"))
            .unwrap_or(false)
    }

    /// How many of this cage's services are up, out of how many.
    #[must_use]
    pub fn running_count(&self, name: &str) -> (usize, usize) {
        let running = SERVICE_NAMES
            .iter()
            .filter(|service| self.is_running(name, service))
            .count();
        (running, SERVICE_NAMES.len())
    }

    /// `has_resources` — whether any of this cage's quadlet files exist.
    #[must_use]
    pub fn has_resources(&self, name: &str) -> bool {
        agentcage_state::QUADLET_SUFFIXES.iter().any(|suffix| {
            self.paths
                .quadlet_dir()
                .join(format!("{name}{suffix}"))
                .exists()
        })
    }

    /// `destroy_resources` — quadlets, podman network, volumes, and
    /// (unless kept) the cage's scoped secrets.
    ///
    /// Returns the removal descriptions `cage destroy` prints, in this
    /// order: quadlet filenames, then `network:`, then the
    /// three `volume:`s, then each `secret:`.
    ///
    /// # Errors
    ///
    /// [`BackendError::State`] if a quadlet file cannot be unlinked or
    /// the reload fails. Podman removals are best-effort and report
    /// only what actually went away; a volume that is still there
    /// afterwards is a warning (see [`Self::remove_volume`]).
    pub fn destroy_resources(
        &self,
        name: &str,
        keep_secrets: bool,
    ) -> Result<Vec<String>, BackendError> {
        let mut removed = self.units.remove_quadlets(name)?;

        if self
            .podman
            .network_remove(&format!("{name}-net"))
            .unwrap_or(false)
        {
            removed.push(format!("network:{name}-net"));
        }
        let [certs, public_certs] = ca_volumes(name);
        for volume in [certs, public_certs, podman_storage_volume(name)] {
            match self.remove_volume(&volume) {
                Ok(true) => removed.push(format!("volume:{volume}")),
                Ok(false) => {}
                Err(warning) => eprintln!("warning: {warning}"),
            }
        }

        // `keep_secrets` keeps the value, not every copy of it. A podman
        // secret whose key also has a `.cred` blob is a cleartext
        // leftover of a value that is kept encrypted: units rendered by
        // earlier releases piped every decrypted systemd-creds value
        // into `podman secret create` and never removed it. It goes
        // either way; the blob is what `--keep-secrets` preserves.
        let prefix = format!("{name}.");
        for secret in self.podman.secret_list(&prefix).unwrap_or_default() {
            let shadows_cred = secret
                .strip_prefix(&prefix)
                .is_some_and(|key| self.paths.cred_path(name, key).is_file());
            if keep_secrets && !shadows_cred {
                continue;
            }
            if self.podman.secret_remove(&secret).unwrap_or(false) {
                removed.push(format!("secret:{secret}"));
            }
        }
        Ok(removed)
    }

    /// `podman volume rm`, telling "already gone" apart from "still
    /// there".
    ///
    /// `volume rm` exits non-zero for both, and `destroy_resources`
    /// used to read both as "nothing to remove". For the certs volumes
    /// that is the one answer that must not be silent: they hold the
    /// cage's CA, private key included (D11), and a failed removal — a
    /// container still holding the volume, a podman error — left it
    /// behind while `cage destroy` reported success. So a failed `rm`
    /// is followed by `volume exists`, and a volume that is still there
    /// is reported.
    ///
    /// A podman that cannot be run answers `Ok(false)`: there is no
    /// telling what is left, which is the same best-effort every other
    /// podman removal here has.
    ///
    /// # Errors
    ///
    /// A warning naming the volume and the command that removes it by
    /// hand, when the volume survived the `rm`.
    pub fn remove_volume(&self, volume: &str) -> Result<bool, String> {
        if self.podman.volume_remove(volume).unwrap_or(false) {
            return Ok(true);
        }
        if self.podman.volume_exists(volume).unwrap_or(false) {
            return Err(format!(
                "could not remove volume {volume}; remove it by hand: podman volume rm {volume}"
            ));
        }
        Ok(false)
    }

    /// Remove a CA left behind by an earlier cage of this name (D11).
    ///
    /// For `cage create`, `run` and `cage restore`, on a name that has
    /// no deployment, before anything of the new cage exists. A certs
    /// volume found then is a leftover — from a `cage destroy` that
    /// could not remove it, or a failed `run`, which discards its state
    /// but not its podman resources — and podman would hand it, CA and
    /// all, to the new cage's egress, which generates a CA only into an
    /// *empty* store. A cage never inherits another cage's CA, so the
    /// leftover goes first.
    ///
    /// Returns what was removed, for the caller's notice.
    ///
    /// # Errors
    ///
    /// [`BackendError::Failed`] when a leftover volume could not be
    /// removed — the create must not go ahead on top of it — and
    /// [`BackendError::Exec`] when podman could not be asked.
    pub fn purge_stale_ca(&self, name: &str) -> Result<Vec<String>, BackendError> {
        let mut removed = Vec::new();
        for volume in ca_volumes(name) {
            if !self.podman.volume_exists(&volume)? {
                continue;
            }
            if !self.podman.volume_remove(&volume)? {
                return Err(BackendError::Failed(format!(
                    "volume {volume} is left over from an earlier cage named \
                     '{name}' and could not be removed, and a new cage must \
                     not inherit its CA. Remove it with `agentcage cage \
                     destroy {name}` or `podman volume rm {volume}`, then retry"
                )));
            }
            removed.push(format!("volume:{volume}"));
        }
        Ok(removed)
    }

    /// `exec_argv` — `podman exec [-it] -u <uid:gid> [--env …] <name>-<service> <cmd>`.
    ///
    /// `-u` is passed explicitly because the cage Quadlet's `User=` may
    /// be empty — the ubuntu scaffold sets `user: ""`, since a default
    /// of 1000:1000 does not resolve to a real user in a minimal base
    /// image — and without `-u`, `podman exec` inherits the image's
    /// `USER`, typically root on `ubuntu:latest`. That put
    /// `agentcage run ubuntu` at uid 0 on podman while the
    /// apple-container path correctly dropped to uid 1000.
    ///
    /// Both halves of the spec are pinned. `-u 1000` alone leaves the
    /// gid at the container default, which for an image with no uid
    /// 1000 in `/etc/passwd` (busybox, scratch-based) is gid 0 — the
    /// root group, and group-readable root files with it.
    ///
    /// `as_root` is the operator debug path: uid 0 re-acquires the
    /// container's cap set. `NoNewPrivileges=1` and the dropped
    /// `CapBnd` from the cage's Quadlet are inherited by the exec
    /// session, so no `capsh` wrap is needed here — unlike
    /// apple-container, whose wrapper image runs as root.
    ///
    /// A **cage** session also gets the current secret-injection
    /// placeholders from the stored config (decoy tokens, never
    /// sensitive), so a secret declared after the container started is
    /// usable in a new session without a restart.
    #[must_use]
    pub fn exec_argv(
        &self,
        name: &str,
        service: &str,
        command: &[String],
        interactive: bool,
        as_root: bool,
    ) -> Vec<String> {
        let mut argv = vec![
            "podman".to_owned(),
            "exec".to_owned(),
            "-u".to_owned(),
            uid_spec(as_root).to_owned(),
        ];
        if interactive {
            argv.push("-it".to_owned());
        }
        if service == "cage" {
            for (env, placeholder) in crate::services::current_placeholders(self.paths, name) {
                argv.push("--env".to_owned());
                argv.push(format!("{env}={placeholder}"));
            }
        }
        argv.push(format!("{name}-{service}"));
        argv.extend(command.iter().cloned());
        argv
    }

    /// `container_log_driver` — the driver podman actually picked.
    ///
    /// Read back rather than derived: podman selects `journald` only
    /// when conmon can write there and falls back to `k8s-file`
    /// silently otherwise, per container, at run time.
    #[must_use]
    pub fn container_log_driver(&self, container: &str) -> String {
        self.podman
            .container_inspect(container)
            .ok()
            .and_then(|info| {
                info.get("HostConfig")?
                    .get("LogConfig")?
                    .get("Type")?
                    .as_str()
                    .map(str::to_lowercase)
            })
            .unwrap_or_default()
    }

    /// `_FILE_LOG_DRIVERS` — whether this container's output bypasses
    /// the journal entirely.
    ///
    /// Under either file driver conmon writes to a podman-owned file and
    /// nothing reaches `journalctl`, so a journal reader comes back
    /// empty and exits 0. Both `cage logs` (which warns) and
    /// [`Self::audit_reads_journal`] (which picks another reader) have
    /// to ask before they read.
    #[must_use]
    pub fn logs_to_file(&self, container: &str) -> bool {
        matches!(
            self.container_log_driver(container).as_str(),
            "k8s-file" | "json-file"
        )
    }

    /// `audit_reads_journal` — whether this cage's audit stream is in
    /// the journal.
    ///
    /// An unreadable container answers `true`: the journal is then the
    /// only place history could still live.
    #[must_use]
    pub fn audit_reads_journal(&self, name: &str) -> bool {
        !self.logs_to_file(&format!("{name}-egress"))
    }

    /// `audit_argv` — the command that prints this cage's audit stream.
    ///
    /// Reading the wrong source is silent — the proxy looks healthy and
    /// `cage audit` simply prints nothing — so the source is chosen to
    /// match the driver rather than assumed.
    #[must_use]
    pub fn audit_argv(&self, name: &str, since: Option<&str>, follow: bool) -> Vec<String> {
        if self.audit_reads_journal(name) {
            let mut argv = vec![
                "journalctl".to_owned(),
                "--user".to_owned(),
                "-u".to_owned(),
                format!("{name}-egress"),
                "-o".to_owned(),
                "cat".to_owned(),
            ];
            if let Some(since) = since {
                argv.push("--since".to_owned());
                argv.push(since.to_owned());
            }
            if follow {
                argv.push("-f".to_owned());
            } else {
                // Over-read; many lines are not audit entries.
                argv.push("-n".to_owned());
                argv.push("10000".to_owned());
            }
            return argv;
        }

        // `podman logs` takes Go durations / RFC3339, not journalctl's
        // "10 minutes ago", so `since` is not forwarded. The caller
        // applies the time filter post-parse on every backend.
        //
        // `_podman_cmd()`, not a bare `podman`: under `sudo` the
        // elevation prefix is what reaches the operator's own podman.
        let mut argv = self.podman.base().arg("logs").argv();
        if follow {
            argv.push("-f".to_owned());
        } else {
            argv.push("--tail".to_owned());
            argv.push("10000".to_owned());
        }
        argv.push(format!("{name}-egress"));
        argv
    }

    /// The quadlet directory, for the failure hint `cage create` prints.
    #[must_use]
    pub fn unit_dir(&self) -> &Path {
        self.paths.quadlet_dir()
    }
}

/// `services.patches_work_dir` — the shared patches directory, created.
///
/// # Errors
///
/// [`std::io::Error`] if it cannot be created.
pub fn patches_work_dir(paths: &Paths) -> std::io::Result<PathBuf> {
    let dir = paths.patches_dir();
    std::fs::create_dir_all(&dir)?;
    Ok(dir)
}

/// The `podman exec -u` spec a session runs under.
///
/// One function rather than two literals because `cage shell` builds
/// its own argv (it has to probe for `/bin/bash` first) and the two
/// must not drift.
#[must_use]
pub fn uid_spec(as_root: bool) -> &'static str {
    if as_root { "0:0" } else { "1000:1000" }
}
