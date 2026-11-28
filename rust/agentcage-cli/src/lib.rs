//! The parts of the `agentcage` binary that are worth testing from
//! outside it.
//!
//! `main.rs` stays the binary. This library exists because an
//! integration test is a separate crate and cannot reach into a
//! `[[bin]]`, and the three modules here are exactly the kind that has
//! to be tested against something external: the styling fixtures under
//! `tests/fixtures/output/`, and a pty.

/// The apple-container backend's generation half (Track E).
pub mod apple;
/// The backup tarball's container format: deterministic gzipped tar
/// out, traversal-safe extraction in (PR D11).
pub mod archive;
/// The container backend: podman, quadlets, systemd (PR D6).
pub mod backend;
/// Which backend a cage's `isolation:` names (PR E4).
pub mod backends;
/// `cage update`'s registry check for moved base images, and its restart decision.
pub mod base_images;
/// Which podman answers for a cage — host, or inside a `vm` cage's
/// Lima guest.
pub mod cage_podman;
/// Fingerprint gathering — what makes `cage update` a no-op (PR D6).
pub mod deploy;
/// `agentcage doctor` — the host diagnostics (PR D15).
pub mod doctor;
/// The egress image's tag and the `agentcage-egress` binary staged into
/// its build context.
pub mod egress_image;
/// `agentcage cage har` — the HAR export (PR D13).
pub mod har;
/// The host probes `agentcage-core` declares and does not implement.
pub mod hostenv;
/// Removal of the pre-rework grants watcher a legacy cage left behind
/// (PR D16).
pub mod legacy_watcher;
/// Styled terminal output: the banner, the status marks, the spinner.
pub mod output;
/// The checks a cage-addressing command runs before it does anything.
pub mod preflight;
/// Writing an operator-named file 0600 whatever the umask, without
/// following a link at the destination (`cage backup`, `cage har -o`).
pub mod private_file;
/// Point-in-time image-tag resolution for build args (PR D6).
pub mod registry;
/// The ephemeral `agentcage run` flow (PR D14).
pub mod run;
/// The scaffold search path and renderer (PR D14).
pub mod scaffold;
/// Secret resolution and the at-rest stores (PR D3).
pub mod secrets;
/// `agentcage update`: replace this binary with a released one.
pub mod self_update;
/// Build, render, install, start (PR D6).
pub mod services;
/// Staging a Containerfile's build context into a cage (PR D6).
pub mod staging;
/// Host terminal hygiene around interactive cage sessions.
pub mod terminal;
/// Per-phase wall times, behind the hidden `--timings` flags.
pub mod timing;

/// The `vm` backend: a Lima guest with podman and quadlets inside it.
pub mod vm;
