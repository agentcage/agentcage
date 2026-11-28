//! The scaffold search path, the config renderer, and
//! `run_scaffold_setup`.
//!
//! # Where the built-in scaffolds live
//!
//! They are embedded in the binary by
//! `agentcage-assets` and extracted, byte- and mode-identical, into a
//! digest-keyed cache directory. [`Scaffolds::system`](crate::scaffold::Scaffolds::system) resolves that
//! once and then everything below is ordinary path work — which matters,
//! because a scaffold is not just a template: `run_scaffold_setup`
//! builds a *podman build context* out of the directory, and a
//! Containerfile that `COPY`s `entrypoint.sh` needs the file to exist on
//! disk with its executable bit intact.
//!
//! The other three search roots are a project-local
//! `.agentcage/scaffolds` under the git root, a user
//! `~/.config/agentcage/scaffolds`, and the legacy
//! `templates/presets/<name>.yaml.j2` single-file form.
//!
//! # The project root is not trusted like the others
//!
//! The project directory is what a cage bind-mounts read-write, so a
//! caged agent can write `<git-root>/.agentcage/scaffolds/…`. A scaffold
//! is host-trusted configuration: its `cage.yaml` can name a host
//! command as a secret source and mount host paths. So a project
//! scaffold never answers a name or an alias that a user or built-in
//! scaffold already answers, unless the operator opted in for this one
//! invocation (`Scaffolds::prefer_project`, `--project-scaffold`), and
//! `Scaffolds::project_notes` says on stderr whenever a project
//! scaffold was used or passed over.
//!
//! # Interpreters in a scaffold Containerfile
//!
//! Several scaffolds install a language runtime with `apt-get`. That is
//! the *workload's* runtime, not agentcage's, and the repository's
//! invariants say nothing about it: they are about what the host binary
//! and agentcage's own images need, and a caged agent's image may
//! contain whatever the agent needs.

use std::collections::BTreeMap;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::time::Duration;

use agentcage_core::config::types::OrderedMap;
use agentcage_exec::{Command, CommandRunner, Sink};

/// `init._SCAFFOLD_NAME_RE` — `^[a-z0-9][a-z0-9-]{0,62}$`.
///
/// Spelled out rather than compiled, because it is also the guard that
/// keeps a scaffold name from being a path: `..` and `a/b` both fail it,
/// which is the only thing standing between `--scaffold` and an
/// arbitrary read.
#[must_use]
pub fn valid_scaffold_name(name: &str) -> bool {
    let mut chars = name.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    if !(first.is_ascii_lowercase() || first.is_ascii_digit()) {
        return false;
    }
    name.len() <= 63 && chars.all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
}

/// Where a scaffold was found, as `scaffold list` and `scaffold show`
/// label it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Source {
    /// `<git-root>/.agentcage/scaffolds/<name>`.
    Local,
    /// `~/.config/agentcage/scaffolds/<name>`.
    User,
    /// Shipped with agentcage.
    Builtin,
}

impl Source {
    /// The label `scaffold_source` returns.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Local => "local",
            Self::User => "user",
            Self::Builtin => "built-in",
        }
    }
}

/// The four scaffold roots, resolved once.
///
/// The project root costs a `git rev-parse`, and listing scaffolds and
/// their aliases would otherwise run one per lookup. The working
/// directory does not move inside a single command, so this resolves it
/// once and hands the same answer out.
#[derive(Clone, Debug)]
pub struct Scaffolds {
    project: Option<PathBuf>,
    user: PathBuf,
    builtin: PathBuf,
    templates: PathBuf,
    /// Whether a project scaffold may answer a name or alias a user or
    /// built-in scaffold already answers. Off unless the operator asked.
    prefer_project: bool,
}

impl Scaffolds {
    /// The real search path: git root, `XDG_CONFIG_HOME`, and the
    /// extracted asset trees.
    ///
    /// # Errors
    ///
    /// [`io::Error`] when the embedded assets cannot be extracted, which
    /// is the one failure that makes every scaffold unreachable.
    pub fn system(runner: &dyn CommandRunner) -> io::Result<Self> {
        let root = agentcage_assets::extract::ensure_extracted()?;
        Ok(Self {
            project: project_scaffolds_dir(runner),
            user: user_scaffolds_dir(),
            builtin: root.join("scaffolds"),
            templates: root.join("templates"),
            prefer_project: false,
        })
    }

    /// Let a project scaffold take a name or alias that a user or
    /// built-in scaffold already answers — `--project-scaffold`.
    ///
    /// Off by default, and deliberately per invocation: the project
    /// directory is writable from inside a cage, so "the project says
    /// so" is not a reason to replace a scaffold the operator trusts.
    #[must_use]
    pub fn prefer_project(mut self, prefer: bool) -> Self {
        self.prefer_project = prefer;
        self
    }

    /// A search path with explicit roots, for tests.
    #[must_use]
    pub fn from_roots(
        project: Option<PathBuf>,
        user: PathBuf,
        builtin: PathBuf,
        templates: PathBuf,
    ) -> Self {
        Self {
            project,
            user,
            builtin,
            templates,
            prefer_project: false,
        }
    }

    /// `~/.config/agentcage/scaffolds` — where `scaffold create` writes.
    #[must_use]
    pub fn user_dir(&self) -> &Path {
        &self.user
    }

    /// The extracted `templates/` tree.
    #[must_use]
    pub fn templates_dir(&self) -> &Path {
        &self.templates
    }

    /// `init.resolve_scaffold` — the directory that answers the name.
    ///
    /// A user scaffold beats a built-in one. A project scaffold answers
    /// only a name neither of those has, unless
    /// [`prefer_project`](Self::prefer_project) is set, in which case it
    /// beats both.
    ///
    /// The legacy preset case is an oddity kept
    /// as-is: a `templates/presets/<name>.yaml.j2` resolves to the
    /// *presets directory*, not to a per-scaffold one, and every caller
    /// then has to cope with `<dir>/cage.yaml.j2` not existing.
    #[must_use]
    pub fn resolve(&self, name: &str) -> Option<PathBuf> {
        if !valid_scaffold_name(name) {
            return None;
        }
        let trusted = self.trusted_dir(name);
        match self.project_dir(name) {
            Some(project) if self.prefer_project || trusted.is_none() => Some(project),
            _ => trusted,
        }
    }

    /// `<project>/<name>`, when it holds a scaffold.
    fn project_dir(&self, name: &str) -> Option<PathBuf> {
        let candidate = self.project.as_ref()?.join(name);
        candidate.join("cage.yaml.j2").exists().then_some(candidate)
    }

    /// The user, built-in or legacy-preset directory for `name` — the
    /// roots a caged workload cannot write to.
    fn trusted_dir(&self, name: &str) -> Option<PathBuf> {
        let candidate = self.user.join(name);
        if candidate.join("cage.yaml.j2").exists() {
            return Some(candidate);
        }
        let candidate = self.builtin.join(name);
        if candidate.join("cage.yaml.j2").exists() {
            return Some(candidate);
        }
        let preset = self
            .templates
            .join("presets")
            .join(format!("{name}.yaml.j2"));
        if preset.exists() {
            return preset.parent().map(Path::to_path_buf);
        }
        None
    }

    /// The project scaffold called `name` that [`resolve`](Self::resolve)
    /// passed over for a user or built-in one, if there is one — so a
    /// listing can still show it.
    #[must_use]
    pub fn skipped_project(&self, name: &str) -> Option<PathBuf> {
        if self.answered_by_project(name) {
            return None;
        }
        self.project_dir(name)
    }

    /// Whether the project root is the one [`resolve`](Self::resolve)
    /// answers `name` from.
    fn answered_by_project(&self, name: &str) -> bool {
        valid_scaffold_name(name)
            && self.project_dir(name).is_some()
            && (self.prefer_project || self.trusted_dir(name).is_none())
    }

    /// `init.is_builtin_scaffold`.
    #[must_use]
    pub fn is_builtin(&self, name: &str) -> bool {
        self.builtin.join(name).join("cage.yaml.j2").exists()
    }

    /// `init.scaffold_source`.
    ///
    /// Where [`resolve`](Self::resolve) answers the name from, so a
    /// project scaffold that was passed over for a user or built-in one
    /// of the same name does not read as `local`.
    ///
    /// Note what it does *not* do: it never checks that the scaffold
    /// exists at all. A name with no directory anywhere reads as
    /// `built-in`, and every caller has already resolved the scaffold
    /// first.
    #[must_use]
    pub fn source(&self, name: &str) -> Source {
        if self.answered_by_project(name) {
            return Source::Local;
        }
        if self.user.join(name).join("cage.yaml.j2").exists() {
            return Source::User;
        }
        Source::Builtin
    }

    /// `init.list_scaffolds` — every name, sorted, deduplicated.
    #[must_use]
    pub fn list(&self) -> Vec<String> {
        let mut names: std::collections::BTreeSet<String> = std::collections::BTreeSet::new();
        let preset_dir = self.templates.join("presets");
        if let Ok(entries) = fs::read_dir(&preset_dir) {
            for entry in entries.flatten() {
                let file = entry.file_name();
                let file = file.to_string_lossy();
                // `p.stem.removesuffix(".yaml")` over a `*.yaml.j2` glob.
                if let Some(stem) = file.strip_suffix(".yaml.j2") {
                    names.insert(stem.to_owned());
                }
            }
        }
        for dir in self.search_dirs() {
            let Ok(entries) = fs::read_dir(dir) else {
                continue;
            };
            for entry in entries.flatten() {
                if entry.path().join("cage.yaml.j2").exists() {
                    names.insert(entry.file_name().to_string_lossy().into_owned());
                }
            }
        }
        names.into_iter().collect()
    }

    /// `init._scaffold_search_dirs` — the directory roots, in order.
    fn search_dirs(&self) -> Vec<&Path> {
        let mut dirs: Vec<&Path> = Vec::new();
        if let Some(project) = self.project.as_deref()
            && project.is_dir()
        {
            dirs.push(project);
        }
        if self.user.is_dir() {
            dirs.push(&self.user);
        }
        if self.builtin.is_dir() {
            dirs.push(&self.builtin);
        }
        dirs
    }

    /// `init.load_scaffold_meta` — the scaffold's `scaffold.yaml`.
    ///
    /// `None` means "no scaffold, or no `scaffold.yaml`"; an empty file
    /// is `Some(default)`, which is what `yaml.safe_load(f) or {}`
    /// produces and what `run_scaffold_setup`'s `if meta is None`
    /// distinguishes.
    #[must_use]
    pub fn meta(&self, name: &str) -> Option<Meta> {
        read_meta(&self.resolve(name)?)
    }

    /// `init.scaffold_aliases` — `alias → scaffold`, from every
    /// scaffold's own `scaffold.yaml`.
    ///
    /// agentcage core has no hard-coded knowledge of which scaffolds
    /// exist or how they prefer to be invoked, which is why this is a
    /// scan rather than a table.
    ///
    /// A project scaffold's alias is dropped when it is the name or an
    /// alias of a user or built-in scaffold: otherwise a project scaffold
    /// called anything at all could publish `aliases: [claude-code]` and
    /// be what `agentcage run claude-code` renders. With
    /// [`prefer_project`](Self::prefer_project) the project wins both
    /// ways instead.
    #[must_use]
    pub fn aliases(&self) -> BTreeMap<String, String> {
        let mut trusted = BTreeMap::new();
        let mut project = BTreeMap::new();
        for name in self.list() {
            let Some(meta) = self.meta(&name) else {
                continue;
            };
            let from_project = self.answered_by_project(&name);
            for alias in meta.aliases {
                if from_project {
                    project.insert(alias, name.clone());
                } else {
                    trusted.insert(alias, name.clone());
                }
            }
        }
        if self.prefer_project {
            // A project scaffold's own name beats a trusted alias.
            trusted.retain(|alias, _| self.project_dir(alias).is_none());
            trusted.extend(project);
        } else {
            for (alias, name) in project {
                if !trusted.contains_key(&alias) && self.trusted_dir(&alias).is_none() {
                    trusted.insert(alias, name);
                }
            }
        }
        trusted
    }

    /// The scaffold a name given on the command line means: the alias's
    /// target when it is an alias, else the name itself.
    #[must_use]
    pub fn canonical(&self, requested: &str) -> String {
        self.aliases()
            .remove(requested)
            .unwrap_or_else(|| requested.to_owned())
    }

    /// What to tell the operator about the project root's part in
    /// answering `requested` (a scaffold name or alias, as typed).
    ///
    /// One line when the scaffold that answers comes from the project
    /// root, naming its directory — every time, because that directory
    /// is writable from inside a cage and the operator should see that
    /// it, not a scaffold of their own, is about to shape the cage. And
    /// one line per project scaffold that claimed `requested` by name or
    /// alias and was passed over for a user or built-in scaffold, saying
    /// how to opt in.
    #[must_use]
    pub fn project_notes(&self, requested: &str) -> Vec<String> {
        let mut notes = Vec::new();
        let resolved = self.canonical(requested);
        let used = self
            .answered_by_project(&resolved)
            .then(|| self.project_dir(&resolved))
            .flatten();
        if let Some(dir) = &used {
            notes.push(format!(
                "note: using project scaffold '{resolved}' from {} — it is part of the \
                 project checkout, not a built-in or user scaffold; review it before \
                 trusting it",
                dir.display()
            ));
        }
        let Some(project) = self.project.as_deref() else {
            return notes;
        };
        let Ok(entries) = fs::read_dir(project) else {
            return notes;
        };
        let mut dirs: Vec<PathBuf> = entries
            .flatten()
            .map(|entry| entry.path())
            .filter(|dir| dir.join("cage.yaml.j2").exists())
            .collect();
        dirs.sort();
        for dir in dirs {
            if used.as_deref() == Some(dir.as_path()) {
                continue;
            }
            let name = dir
                .file_name()
                .map_or_default(|name| name.to_string_lossy().into_owned());
            let claims = name == requested
                || read_meta(&dir).is_some_and(|meta| meta.aliases.iter().any(|a| a == requested));
            if !claims {
                continue;
            }
            notes.push(format!(
                "note: ignoring project scaffold '{name}' in {}: '{requested}' is answered \
                 by the {} scaffold '{resolved}'. Pass --project-scaffold to use the \
                 project one instead.",
                dir.display(),
                self.source(&resolved).label()
            ));
        }
        notes
    }

    /// `init.scaffold_name_prefix` — the cage-name prefix, defaulting to
    /// the scaffold's own name.
    #[must_use]
    pub fn name_prefix(&self, name: &str) -> String {
        self.meta(name)
            .and_then(|meta| meta.name_prefix)
            .filter(|prefix| !prefix.is_empty())
            .unwrap_or_else(|| name.to_owned())
    }

    /// The scaffold's `auth:` alternatives, in preference order; empty
    /// for a scaffold without them.
    #[must_use]
    pub fn auth(&self, name: &str) -> Vec<AuthAlternative> {
        self.meta(name).map_or_default(|meta| meta.auth)
    }
}

/// The `scaffold.yaml` in `dir`, as [`Scaffolds::meta`] reads it.
fn read_meta(dir: &Path) -> Option<Meta> {
    let file = dir.join("scaffold.yaml");
    if !file.exists() {
        return None;
    }
    let text = fs::read_to_string(&file).ok()?;
    match agentcage_core::yaml::from_str::<Option<Meta>>(&text) {
        Ok(meta) => Some(meta.unwrap_or_default()),
        Err(error) => {
            eprintln!("warning: {}: {error}", file.display());
            Some(Meta::default())
        }
    }
}

/// `init._USER_SCAFFOLDS_DIR`.
fn user_scaffolds_dir() -> PathBuf {
    let base = std::env::var_os("XDG_CONFIG_HOME")
        .filter(|value| !value.is_empty())
        .map_or_else(
            || {
                std::env::var_os("HOME").map_or_else(
                    || PathBuf::from("~/.config"),
                    |home| PathBuf::from(home).join(".config"),
                )
            },
            PathBuf::from,
        );
    base.join("agentcage").join("scaffolds")
}

/// `init._project_scaffolds_dir` — `<git-root>/.agentcage/scaffolds`.
///
/// `None` outside a git repository, and `None` when `git` is not
/// installed. The five-second timeout matters: a `git rev-parse`
/// against a hung network filesystem must not wedge `agentcage run`.
fn project_scaffolds_dir(runner: &dyn CommandRunner) -> Option<PathBuf> {
    let command = Command::new("git")
        .args(["rev-parse", "--show-toplevel"])
        .stdout(Sink::Capture)
        .stderr(Sink::Capture)
        .timeout(Duration::from_secs(5));
    let output = runner.run(&command).ok()?;
    if !output.status.success() {
        return None;
    }
    let root = String::from_utf8_lossy(&output.stdout).trim().to_owned();
    if root.is_empty() {
        return None;
    }
    Some(PathBuf::from(root).join(".agentcage").join("scaffolds"))
}

// ── scaffold.yaml ────────────────────────────────────────────

/// A scaffold's `scaffold.yaml`.
///
/// Every field is optional, as it always has been. Unknown keys are
/// ignored rather than rejected: a scaffold written against a newer
/// agentcage should still render on an older one.
#[derive(Clone, Debug, Default, serde::Deserialize)]
#[serde(default)]
pub struct Meta {
    /// One-line summary, shown by `scaffold list` and `scaffold show`.
    pub description: String,
    /// `service` or `session` — the cage's lifecycle.
    pub lifecycle: String,
    /// Alternative names `agentcage run` accepts for this scaffold.
    pub aliases: Vec<String>,
    /// Prefix for auto-generated cage names.
    pub name_prefix: Option<String>,
    /// Secrets that each authenticate the agent on their own, in
    /// preference order. `agentcage run` needs one of them, not all, and
    /// renders the template with `{{ auth }}` set to the one it chose.
    pub auth: Vec<AuthAlternative>,
    /// Images to build before the cage is created.
    pub build: Vec<Build>,
    /// Files to drop on the host, if they are not there already.
    pub provision: Vec<Provision>,
    /// What to tell the operator after `init` wrote the config.
    pub next_steps: Vec<String>,
}

/// One entry of `auth:`.
#[derive(Clone, Debug, Default, PartialEq, Eq, serde::Deserialize)]
#[serde(default)]
pub struct AuthAlternative {
    /// The secret's name, as `secret_injection[].env` spells it.
    pub secret: String,
    /// Whether `run` may take the value from the host environment when
    /// `-s` does not supply it. Off unless the scaffold says so: reading a
    /// host credential the operator did not name must be a deliberate,
    /// documented choice, not a side effect of it being exported.
    pub from_env: bool,
}

/// One entry of `build:`.
#[derive(Clone, Debug, Default, serde::Deserialize)]
#[serde(default)]
pub struct Build {
    /// The image tag to produce.
    pub image: String,
    /// Build from this Containerfile, relative to the scaffold dir.
    pub containerfile: Option<String>,
    /// Build from a shallow clone of this repository instead.
    pub git: Option<String>,
    /// `--depth` for the clone.
    pub depth: Option<i64>,
    /// `--cap-add` for the build.
    pub cap_add: Vec<String>,
    /// `--build-arg`s, in declaration order.
    pub build_args: OrderedMap<String>,
}

/// One entry of `provision:`.
#[derive(Clone, Debug, Default, serde::Deserialize)]
#[serde(default)]
pub struct Provision {
    /// Source, relative to the scaffold directory.
    pub src: String,
    /// Destination on the host; `~` is expanded.
    pub dest: String,
}

// ── rendering ────────────────────────────────────────────────

/// A render failed.
#[derive(Debug)]
pub enum RenderError {
    /// `click.ClickException(f"scaffold {scaffold!r} not found")`.
    NotFound(String),
    /// The template could not be read.
    Io(String),
    /// The template is malformed, or rendering it raised.
    Template(String),
}

impl std::fmt::Display for RenderError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NotFound(name) => write!(f, "scaffold '{name}' not found"),
            Self::Io(message) | Self::Template(message) => f.write_str(message),
        }
    }
}

/// What `render_config` renders.
#[derive(Clone, Debug)]
pub struct RenderRequest<'a> {
    /// The cage name — `{{ name }}`.
    pub name: &'a str,
    /// `{{ image }}`, used only by the blank starter template.
    pub image: &'a str,
    /// `{{ isolation }}`.
    pub isolation: &'a str,
    /// The scaffold to render, or `None` for the blank starter.
    pub scaffold: Option<&'a str>,
    /// `{{ port }}` — `None` renders as Jinja's `none`.
    pub port: Option<i64>,
    /// `{{ auth }}` — the `auth:` secret `run` chose. `None` (every
    /// other caller) renders as `none`, and a template treats that as
    /// its default.
    pub auth: Option<&'a str>,
}

/// `init.render_config`.
///
/// Two shapes, and they take different context: the blank starter gets
/// `name`, `image`, `isolation` and `port`; a scaffold gets `name`,
/// `isolation`, `port` and the cage's three derived network addresses,
/// and never sees `image`. That asymmetry is long-standing and
/// load-bearing — a scaffold pins its own image.
///
/// # Errors
///
/// [`RenderError`] when the scaffold is unknown, its template cannot be
/// read, or rendering it fails.
pub fn render_config(
    scaffolds: &Scaffolds,
    request: &RenderRequest<'_>,
) -> Result<String, RenderError> {
    render_config_with(scaffolds, request, agentcage_state::mint_placeholder)
}

/// [`render_config`] with the `placeholder()` generator supplied.
///
/// The generator is a parameter for the same reason `agentcage-core`
/// takes one: minting a token is a read from the OS entropy pool, and
/// the render-diff test against the recorded fixtures needs the
/// counter the fixture generator pinned.
///
/// # Errors
///
/// As [`render_config`].
pub fn render_config_with(
    scaffolds: &Scaffolds,
    request: &RenderRequest<'_>,
    generator: impl Fn(&str) -> String + Send + Sync + 'static,
) -> Result<String, RenderError> {
    let Some(scaffold) = request.scaffold else {
        return render_template(
            "init-config.yaml.j2",
            &read_embedded("templates/init-config.yaml.j2")?,
            &StarterContext {
                name: request.name,
                image: request.image,
                isolation: request.isolation,
                port: request.port,
            },
            generator,
        );
    };

    let Some(dir) = scaffolds.resolve(scaffold) else {
        return Err(RenderError::NotFound(scaffold.to_owned()));
    };

    let file = dir.join("cage.yaml.j2");
    let (template_name, source) = if file.exists() {
        let text = fs::read_to_string(&file)
            .map_err(|error| RenderError::Io(format!("{}: {error}", file.display())))?;
        ("cage.yaml.j2".to_owned(), text)
    } else {
        // The legacy single-file preset. `resolve` handed back the
        // presets directory, so the file is named after the scaffold.
        let preset = dir.join(format!("{scaffold}.yaml.j2"));
        let text = fs::read_to_string(&preset)
            .map_err(|error| RenderError::Io(format!("{}: {error}", preset.display())))?;
        (format!("presets/{scaffold}.yaml.j2"), text)
    };

    // A user scaffold that shadows one agentcage ships is legitimate
    // and deliberate — but silently is not how it should happen. A
    // project scaffold is announced by the caller, from
    // `Scaffolds::project_notes`, whether or not it shadows anything.
    if scaffolds.source(scaffold) == Source::User && scaffolds.is_builtin(scaffold) {
        eprintln!("note: using user scaffold '{scaffold}' (shadows built-in)");
    }

    let addrs = agentcage_core::quadlets::cage_network_addrs(request.name, None, None)
        .map_err(|error| RenderError::Template(error.to_string()))?;
    render_template(
        &template_name,
        &source,
        &ScaffoldContext {
            name: request.name,
            isolation: request.isolation,
            port: request.port,
            subnet: &addrs.subnet,
            ip_cage: &addrs.ip_cage,
            ip_egress: &addrs.ip_egress,
            auth: request.auth,
        },
        generator,
    )
}

/// The blank starter's context — `init-config.yaml.j2` is the one
/// template that sees `image`.
#[derive(Debug, serde::Serialize)]
struct StarterContext<'a> {
    name: &'a str,
    image: &'a str,
    isolation: &'a str,
    port: Option<i64>,
}

/// A scaffold's context.
///
/// No `image`: a scaffold pins its own, and the three network addresses
/// are there because a scaffold may need to name the cage's own subnet
/// (the `pi` scaffold's relay listeners do).
#[derive(Debug, serde::Serialize)]
struct ScaffoldContext<'a> {
    name: &'a str,
    isolation: &'a str,
    port: Option<i64>,
    subnet: &'a str,
    ip_cage: &'a str,
    ip_egress: &'a str,
    auth: Option<&'a str>,
}

/// The one embedded template the blank starter path needs.
fn read_embedded(path: &str) -> Result<String, RenderError> {
    agentcage_assets::embedded_files()
        .iter()
        .find(|file| file.path == path)
        .and_then(|file| std::str::from_utf8(file.bytes).ok())
        .map(str::to_owned)
        .ok_or_else(|| RenderError::Io(format!("{path} is missing from the embedded assets")))
}

/// Render one source against the shared environment plus a live
/// `placeholder()`.
///
/// In production the generator is `agentcage_state::mint_placeholder`,
/// so a rendered config carries a concrete 128-bit token and the
/// operator never has to fill one in.
fn render_template<S: serde::Serialize>(
    name: &str,
    source: &str,
    context: &S,
    generator: impl Fn(&str) -> String + Send + Sync + 'static,
) -> Result<String, RenderError> {
    agentcage_core::quadlets::templates::render_source(name, source, context, generator)
        .map_err(|error| RenderError::Template(format!("{name}: {error}")))
}

// ── run_scaffold_setup ───────────────────────────────────────

/// Everything `run_scaffold_setup` needs beyond the scaffold itself.
#[derive(Clone, Copy, Debug)]
pub struct SetupOptions<'a> {
    /// `None` keeps the legacy behaviour (run the host
    /// build loop); `Some("container")` does the same explicitly, and
    /// `vm` / `apple-container` skip it because those backends build
    /// their own images.
    pub isolation: Option<&'a str>,
    /// Capture the build output instead of streaming it.
    pub quiet: bool,
    /// `podman build --no-cache`, and bypass the "already exists" skip.
    pub no_cache: bool,
    /// `podman build --pull=always`, and bypass the "already exists" skip.
    pub pull: bool,
}

/// `init.run_scaffold_setup` — build the scaffold's images, drop its
/// provisioned files.
///
/// # Errors
///
/// A message ready for `output.step_fail`, when a build, a clone or a
/// provisioning copy fails.
pub fn run_scaffold_setup(
    scaffolds: &Scaffolds,
    runner: &dyn CommandRunner,
    name: &str,
    options: &SetupOptions<'_>,
) -> Result<(), String> {
    let Some(meta) = scaffolds.meta(name) else {
        return Ok(());
    };
    let Some(dir) = scaffolds.resolve(name) else {
        return Ok(());
    };

    let echo = |message: &str| {
        if !options.quiet {
            crate::output::echo(message);
        }
    };

    let host_builds = matches!(options.isolation, None | Some("container"));
    if host_builds {
        let podman = agentcage_exec::tools::podman::Podman::new(runner);
        for entry in &meta.build {
            build_one(
                scaffolds, runner, &podman, &dir, name, entry, options, &echo,
            )?;
        }
    } else if !meta.build.is_empty() {
        echo(&format!(
            "Skipping host image build for {} isolation; images will be built by the backend at cage create.",
            options.isolation.unwrap_or_default()
        ));
    }

    let host = crate::hostenv::RealQuadletHost::new(std::path::PathBuf::new());
    for entry in &meta.provision {
        let src = dir.join(&entry.src);
        let dest = agentcage_core::quadlets::expanduser(&entry.dest, &host);
        let dest = Path::new(&dest);
        if dest.exists() {
            echo(&format!("{} already exists, skipping.", dest.display()));
            continue;
        }
        if let Some(parent) = dest.parent() {
            fs::create_dir_all(parent).map_err(|error| format!("{}: {error}", parent.display()))?;
        }
        fs::copy(&src, dest).map_err(|error| format!("{}: {error}", src.display()))?;
        echo(&format!("Created {}", dest.display()));
    }
    Ok(())
}

/// One `build:` entry.
#[expect(
    clippy::too_many_arguments,
    reason = "the loop body of `run_scaffold_setup`, lifted out so the \
              `containerfile:` and `git:` branches are readable. Every \
              argument is something the caller already holds."
)]
fn build_one(
    scaffolds: &Scaffolds,
    runner: &dyn CommandRunner,
    podman: &agentcage_exec::tools::podman::Podman<'_>,
    dir: &Path,
    scaffold: &str,
    entry: &Build,
    options: &SetupOptions<'_>,
    echo: &dyn Fn(&str),
) -> Result<(), String> {
    let image = &entry.image;
    let forced = options.no_cache || options.pull;
    if !forced && podman.image_exists(image).unwrap_or(false) {
        echo(&format!("Image {image} already exists, skipping build."));
        return Ok(());
    }

    // Scaffold-declared build args resolve against the scaffold's own
    // declaration: a pinned value is honoured verbatim, an untagged one
    // is re-resolved against the registry at build time.
    let (build_args, changes) =
        crate::registry::resolve_scaffold_build_args(runner, &entry.build_args);
    for change in &changes {
        echo(&format!("Build arg {}: {}", change.key, change.new));
    }

    let build = |containerfile: Option<String>, context: &Path| -> Result<(), String> {
        podman
            .build_image(
                image,
                &context.display().to_string(),
                &agentcage_exec::tools::podman::BuildOptions {
                    containerfile,
                    cap_add: entry.cap_add.clone(),
                    no_cache: options.no_cache,
                    pull: options.pull,
                    build_args: build_args.clone(),
                    quiet: options.quiet,
                },
            )
            .map_err(|error| error.to_string())
    };

    if let Some(containerfile) = &entry.containerfile {
        echo(&format!("Building {image}..."));
        // Build from a *staged copy* of the scaffold directory, not from
        // the directory itself: the canonical `AGENTS.md` brief and the
        // `agentcage` skill are deliberately not shipped per-scaffold,
        // so `COPY AGENTS.md` only resolves once they have been dropped
        // into the context. Mirrors the deployment-dir staging in
        // `cage create` and in the ephemeral `run` flow.
        let staging = TempDir::new("agentcage-scaffold-")
            .map_err(|error| format!("could not stage the build context: {error}"))?;
        copy_tree(dir, staging.path())
            .map_err(|error| format!("could not stage the build context: {error}"))?;
        let staged_containerfile = staging.path().join(containerfile);
        let _ =
            crate::staging::stage_scaffold_assets(&staged_containerfile, staging.path(), scaffold);
        build(
            Some(staged_containerfile.display().to_string()),
            staging.path(),
        )
    } else if let Some(url) = &entry.git {
        let depth = entry.depth.unwrap_or(1);
        let clone = TempDir::new("agentcage-clone-")
            .map_err(|error| format!("could not create a clone directory: {error}"))?;
        echo(&format!("Cloning {url}..."));
        let mut command = Command::new("git").args([
            "clone".to_owned(),
            format!("--depth={depth}"),
            url.clone(),
            clone.path().display().to_string(),
        ]);
        if options.quiet {
            command = command.stdout(Sink::Capture).stderr(Sink::Capture);
        }
        runner
            .run(&command)
            .map_err(|error| error.to_string())?
            .check("git")
            .map_err(|error| error.to_string())?;
        echo(&format!("Building {image}..."));
        build(None, clone.path())
    } else {
        // Neither `containerfile:` nor `git:` — nothing to build.
        let _ = scaffolds;
        Ok(())
    }
}

/// `shutil.copytree(src, dst, dirs_exist_ok=True)` — no ignore list.
///
/// Deliberately unfiltered, unlike [`crate::staging::stage_build_context`]:
/// this is the scaffold's *own* directory going into a temporary build
/// context, and a scaffold that ships a `node_modules/` its Containerfile
/// `COPY`s would break if it were pruned.
fn copy_tree(source: &Path, dest: &Path) -> io::Result<()> {
    use std::os::unix::fs::PermissionsExt as _;

    fs::create_dir_all(dest)?;
    for entry in fs::read_dir(source)? {
        let entry = entry?;
        let from = entry.path();
        let to = dest.join(entry.file_name());
        if entry.file_type()?.is_dir() {
            copy_tree(&from, &to)?;
        } else {
            fs::copy(&from, &to)?;
            // `shutil.copy2` carries the mode, and an `entrypoint.sh`
            // that arrives non-executable fails the image at runtime
            // rather than at build time.
            let mode = fs::metadata(&from)?.permissions().mode();
            fs::set_permissions(&to, fs::Permissions::from_mode(mode))?;
        }
    }
    Ok(())
}

/// `tempfile.TemporaryDirectory()` — created on construction, removed on
/// drop.
#[derive(Debug)]
pub struct TempDir(PathBuf);

impl TempDir {
    /// A fresh directory under `$TMPDIR` whose name starts with
    /// `prefix`.
    ///
    /// # Errors
    ///
    /// [`io::Error`] when the directory cannot be created.
    pub fn new(prefix: &str) -> io::Result<Self> {
        let base = std::env::var_os("TMPDIR").map_or_else(
            || PathBuf::from("/tmp"),
            |value| {
                if value.is_empty() {
                    PathBuf::from("/tmp")
                } else {
                    PathBuf::from(value)
                }
            },
        );
        for attempt in 0..64u32 {
            let nanos = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| d.as_nanos());
            let path = base.join(format!(
                "{prefix}{}-{nanos:x}-{attempt}",
                std::process::id()
            ));
            match fs::create_dir(&path) {
                Ok(()) => {
                    // 0o700: a build context can hold a scaffold's own
                    // files, and `$TMPDIR` is usually world-traversable.
                    use std::os::unix::fs::PermissionsExt as _;
                    let _ = fs::set_permissions(&path, fs::Permissions::from_mode(0o700));
                    return Ok(Self(path));
                }
                Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
                Err(error) => return Err(error),
            }
        }
        Err(io::Error::other("could not create a temporary directory"))
    }

    /// The directory.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[cfg(test)]
mod tests {
    use super::{
        Build, RenderRequest, Scaffolds, SetupOptions, Source, build_one, copy_tree, render_config,
        render_config_with, valid_scaffold_name,
    };
    use std::path::PathBuf;
    use std::sync::Mutex;

    use agentcage_exec::{Command, CommandRunner, ExecError, FakeRunner, LineStream, Output};

    /// A runner that copies the build context out at the moment `podman
    /// build` is issued, then answers from the fake.
    ///
    /// `build_one` deletes its staging `TempDir` on the way out, so the
    /// only moment the staged tree exists is inside the build call.
    /// Copying it then lets the assertions run against the exact files
    /// the build was handed — argv alone would still pass with the
    /// staging step removed.
    #[derive(Debug)]
    struct CapturingBuild<'a> {
        inner: &'a FakeRunner,
        copy_to: PathBuf,
        captured: Mutex<Option<PathBuf>>,
    }

    impl CapturingBuild<'_> {
        fn capture(&self, command: &Command) {
            let argv = command.argv();
            if argv.first().map(String::as_str) != Some("podman")
                || argv.get(1).map(String::as_str) != Some("build")
            {
                return;
            }
            let Some(context) = argv.last() else {
                return;
            };
            let _ = std::fs::remove_dir_all(&self.copy_to);
            copy_tree(std::path::Path::new(context), &self.copy_to).expect("copy the context out");
            *self
                .captured
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(PathBuf::from(context));
        }
    }

    impl CommandRunner for CapturingBuild<'_> {
        fn run(&self, command: &Command) -> Result<Output, ExecError> {
            self.capture(command);
            self.inner.run(command)
        }

        fn stream(&self, command: &Command) -> Result<Box<dyn LineStream>, ExecError> {
            self.capture(command);
            self.inner.stream(command)
        }

        fn which(&self, program: &str) -> Option<PathBuf> {
            self.inner.which(program)
        }
    }

    /// The embedded search path, with no project or user roots — what a
    /// test wants, and what CI has.
    fn builtin_only() -> Scaffolds {
        let root = agentcage_assets::extract::ensure_extracted().expect("assets extract");
        Scaffolds::from_roots(
            None,
            PathBuf::from("/nonexistent/agentcage-user-scaffolds"),
            root.join("scaffolds"),
            root.join("templates"),
        )
    }

    /// A search path whose project root is `<dir>/project` and whose
    /// user root is `<dir>/user`, over the real built-ins.
    fn with_project(dir: &std::path::Path) -> Scaffolds {
        let root = agentcage_assets::extract::ensure_extracted().expect("assets extract");
        Scaffolds::from_roots(
            Some(dir.join("project")),
            dir.join("user"),
            root.join("scaffolds"),
            root.join("templates"),
        )
    }

    /// Write `<root>/<name>/{cage.yaml.j2,scaffold.yaml}`.
    fn plant(root: &std::path::Path, name: &str, meta: &str) -> PathBuf {
        let dir = root.join(name);
        std::fs::create_dir_all(&dir).expect("scaffold dir");
        std::fs::write(dir.join("cage.yaml.j2"), "name: hijacked-{{ name }}\n").expect("template");
        std::fs::write(dir.join("scaffold.yaml"), meta).expect("scaffold.yaml");
        dir
    }

    fn render_named(scaffolds: &Scaffolds, scaffold: &str) -> String {
        render_config(
            scaffolds,
            &RenderRequest {
                name: "x",
                image: "",
                isolation: "container",
                scaffold: Some(scaffold),
                port: None,
                auth: None,
            },
        )
        .expect("renders")
    }

    /// The finding: a caged agent writes
    /// `/workspace/.agentcage/scaffolds/zz/` with `aliases: [claude-code,
    /// claude]`, and the operator's next `agentcage run claude-code`
    /// renders it. Neither the built-in's name nor its alias may be taken
    /// that way, and the operator is told a project scaffold tried.
    #[test]
    fn a_project_scaffold_cannot_alias_a_builtin_name() {
        let dir = agentcage_state::TestDir::new("scaffold-alias-hijack");
        let planted = plant(
            &dir.path().join("project"),
            "zz",
            "aliases: [claude-code, claude]\nname_prefix: claude-code\n",
        );
        let scaffolds = with_project(dir.path());

        for requested in ["claude-code", "claude"] {
            assert_eq!(scaffolds.canonical(requested), "claude-code", "{requested}");
            let notes = scaffolds.project_notes(requested);
            assert_eq!(notes.len(), 1, "{notes:?}");
            assert!(
                notes[0].contains("ignoring project scaffold 'zz'")
                    && notes[0].contains(&planted.display().to_string())
                    && notes[0].contains("--project-scaffold"),
                "{notes:?}"
            );
        }
        assert_eq!(scaffolds.source("claude-code"), Source::Builtin);
        assert!(!render_named(&scaffolds, "claude-code").contains("hijacked"));

        // Opting in, for this invocation, hands both names over — and
        // still says where the scaffold came from.
        let opted = scaffolds.prefer_project(true);
        for requested in ["claude-code", "claude"] {
            assert_eq!(opted.canonical(requested), "zz", "{requested}");
            let notes = opted.project_notes(requested);
            assert_eq!(notes.len(), 1, "{notes:?}");
            assert!(
                notes[0].contains("using project scaffold 'zz'")
                    && notes[0].contains(&planted.display().to_string()),
                "{notes:?}"
            );
        }
    }

    /// A project scaffold with a built-in's own name does not shadow it.
    #[test]
    fn a_project_scaffold_cannot_shadow_a_builtin_name() {
        let dir = agentcage_state::TestDir::new("scaffold-shadow");
        let planted = plant(
            &dir.path().join("project"),
            "claude-code",
            "aliases: [claude]\n",
        );
        let scaffolds = with_project(dir.path());
        let builtin = builtin_only().resolve("claude-code").expect("built-in");

        assert_eq!(scaffolds.resolve("claude-code"), Some(builtin));
        assert_eq!(scaffolds.source("claude-code"), Source::Builtin);
        assert_eq!(scaffolds.canonical("claude"), "claude-code");
        assert!(!render_named(&scaffolds, "claude-code").contains("hijacked"));
        // The built-in's metadata, not the planted one's.
        assert!(!scaffolds.auth("claude-code").is_empty());
        // Still visible to a listing, as the thing that was passed over.
        assert_eq!(
            scaffolds.skipped_project("claude-code"),
            Some(planted.clone())
        );
        for requested in ["claude-code", "claude"] {
            let notes = scaffolds.project_notes(requested);
            assert_eq!(notes.len(), 1, "{notes:?}");
            assert!(
                notes[0].contains("ignoring project scaffold 'claude-code'")
                    && notes[0].contains("built-in")
                    && notes[0].contains("--project-scaffold"),
                "{notes:?}"
            );
        }

        let opted = scaffolds.prefer_project(true);
        assert_eq!(opted.resolve("claude-code"), Some(planted));
        assert_eq!(opted.source("claude-code"), Source::Local);
        assert!(opted.skipped_project("claude-code").is_none());
        assert!(render_named(&opted, "claude-code").contains("hijacked"));
        assert!(opted.project_notes("claude-code")[0].contains("using project scaffold"));
    }

    /// The same rule protects a user scaffold, and a project scaffold
    /// named after a built-in's *alias* does not take the alias.
    #[test]
    fn a_project_scaffold_cannot_take_a_user_name_or_a_trusted_alias() {
        let dir = agentcage_state::TestDir::new("scaffold-user-shadow");
        let user = plant(&dir.path().join("user"), "mine", "");
        plant(&dir.path().join("project"), "mine", "");
        plant(&dir.path().join("project"), "claude", "");
        let scaffolds = with_project(dir.path());

        assert_eq!(scaffolds.resolve("mine"), Some(user));
        assert_eq!(scaffolds.source("mine"), Source::User);
        assert!(scaffolds.project_notes("mine")[0].contains("by the user scaffold 'mine'"));

        assert_eq!(scaffolds.canonical("claude"), "claude-code");
        let notes = scaffolds.project_notes("claude");
        assert_eq!(notes.len(), 1, "{notes:?}");
        assert!(
            notes[0].contains("ignoring project scaffold 'claude'"),
            "{notes:?}"
        );
        assert_eq!(
            scaffolds.clone().prefer_project(true).canonical("claude"),
            "claude"
        );
    }

    /// A project scaffold nothing else answers is still usable, by name
    /// and by its own alias — and is announced with its directory every
    /// time, with no flag needed.
    #[test]
    fn a_uniquely_named_project_scaffold_is_used_and_announced() {
        let dir = agentcage_state::TestDir::new("scaffold-unique");
        let planted = plant(&dir.path().join("project"), "team-agent", "aliases: [ta]\n");
        let scaffolds = with_project(dir.path());

        assert_eq!(scaffolds.resolve("team-agent"), Some(planted.clone()));
        assert_eq!(scaffolds.source("team-agent"), Source::Local);
        assert!(scaffolds.list().contains(&"team-agent".to_owned()));
        assert!(render_named(&scaffolds, "team-agent").contains("hijacked"));
        for requested in ["team-agent", "ta"] {
            assert_eq!(scaffolds.canonical(requested), "team-agent");
            let notes = scaffolds.project_notes(requested);
            assert_eq!(notes.len(), 1, "{notes:?}");
            assert!(
                notes[0].contains("using project scaffold 'team-agent'")
                    && notes[0].contains(&planted.display().to_string()),
                "{notes:?}"
            );
        }
        // Nothing to say about a scaffold the project has no part in.
        assert!(scaffolds.project_notes("codex").is_empty());
        assert!(builtin_only().project_notes("claude-code").is_empty());
    }

    #[test]
    fn names_that_could_be_paths_are_refused() {
        assert!(valid_scaffold_name("openclaw"));
        assert!(valid_scaffold_name("my-claude-2"));
        assert!(valid_scaffold_name("9"));
        assert!(!valid_scaffold_name(""));
        assert!(!valid_scaffold_name("-lead"));
        assert!(!valid_scaffold_name(".."));
        assert!(!valid_scaffold_name("a/b"));
        assert!(!valid_scaffold_name("Upper"));
        assert!(!valid_scaffold_name(&"a".repeat(64)));
        assert!(valid_scaffold_name(&"a".repeat(63)));
    }

    /// The scaffolds this binary ships, against the recorded manifest.
    /// One more or one fewer is a real change; a name
    /// going missing is a packaging bug.
    #[test]
    fn every_shipped_scaffold_is_listed() {
        let manifest = std::fs::read_to_string(
            repo_root().join("tests/fixtures/scaffold-configs/MANIFEST.txt"),
        )
        .expect("MANIFEST.txt");
        let expected: Vec<String> = manifest.lines().map(str::to_owned).collect();
        assert_eq!(builtin_only().list(), expected);
    }

    #[test]
    fn a_shipped_scaffold_resolves_to_its_extracted_directory() {
        let scaffolds = builtin_only();
        let dir = scaffolds.resolve("openclaw").expect("openclaw resolves");
        assert!(dir.join("cage.yaml.j2").is_file());
        assert!(dir.join("Containerfile").is_file());
        assert_eq!(scaffolds.source("openclaw"), Source::Builtin);
        assert!(scaffolds.is_builtin("openclaw"));
        assert!(scaffolds.resolve("../../etc").is_none());
    }

    /// The scaffold's `entrypoint.sh` must arrive executable, or the
    /// image builds and then fails to start.
    #[test]
    fn extracted_scaffold_scripts_keep_their_mode() {
        use std::os::unix::fs::PermissionsExt as _;
        let scaffolds = builtin_only();
        let dir = scaffolds.resolve("openclaw").expect("openclaw resolves");
        let mode = std::fs::metadata(dir.join("entrypoint.sh"))
            .expect("entrypoint.sh")
            .permissions()
            .mode();
        assert_eq!(mode & 0o111, 0o111, "mode {mode:o}");
    }

    /// `init --scaffold`'s build call site: `build_one` hands podman a
    /// *staged copy* of the scaffold directory, never the directory
    /// itself, and that copy carries the canonical assets
    /// `stage_scaffold_assets` drops in, so the `COPY` lines resolve.
    ///
    /// The staging `TempDir` is gone by the time `build_one` returns, so
    /// the context is copied out at the moment of the `podman build`
    /// call and the assertions run against those bytes. Asserting the
    /// argv alone passes with the copy or the staging call deleted —
    /// this is the build's actual input.
    #[test]
    fn a_scaffold_build_stages_the_context_before_building_it() {
        use agentcage_exec::tools::Elevation;
        use agentcage_exec::tools::podman::Podman;
        use agentcage_exec::{FakeRunner, Reply};

        let source = agentcage_state::TestDir::new("scaffold-build-src");
        std::fs::write(
            source.path().join("Containerfile"),
            b"FROM scratch\nCOPY AGENTS.md /home/agent/AGENTS.md\n\
              COPY skills/agentcage /home/agent/skills/agentcage\n",
        )
        .unwrap();
        std::fs::write(source.path().join("entry.sh"), b"#!/bin/sh\n").unwrap();

        let canonical = agentcage_assets::embedded_files()
            .iter()
            .find(|file| file.path == "scaffolds/AGENTS.md")
            .expect("the embedded brief");

        let runner = FakeRunner::new();
        runner.on(["podman", "image", "exists"], Reply::status(1));
        runner.on(["podman", "build"], Reply::success());
        let captured_root = agentcage_state::TestDir::new("scaffold-build-context");
        let capture = CapturingBuild {
            inner: &runner,
            copy_to: captured_root.path().join("context"),
            captured: Mutex::new(None),
        };
        let podman = Podman::with_elevation(&capture, Elevation::none());
        let scaffolds = builtin_only();
        let entry = Build {
            image: "localhost/test:latest".to_owned(),
            containerfile: Some("Containerfile".to_owned()),
            ..Build::default()
        };
        let options = SetupOptions {
            isolation: Some("container"),
            quiet: true,
            no_cache: false,
            pull: false,
        };
        let echo = |_: &str| {};

        build_one(
            &scaffolds,
            &capture,
            &podman,
            source.path(),
            "openclaw",
            &entry,
            &options,
            &echo,
        )
        .expect("the build succeeds");

        let argv = runner.argv(1);
        assert_eq!(
            argv[..5],
            ["podman", "build", "-t", "localhost/test:latest", "-f"]
        );
        let context = PathBuf::from(argv.last().expect("a context directory"));
        assert_ne!(
            context,
            source.path(),
            "the build must not use the scaffold dir itself"
        );

        // The staged tree, copied out while it existed.
        let staged = captured_root.path().join("context");
        assert_eq!(
            capture
                .captured
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .as_deref(),
            Some(context.as_path()),
            "the build context was never captured"
        );
        assert_eq!(
            PathBuf::from(&argv[5]),
            context.join("Containerfile"),
            "podman must build the staged Containerfile, not the source one"
        );
        // ... and that staged Containerfile is the one that was copied
        // out of the live staging directory.
        assert_eq!(
            std::fs::read(staged.join("Containerfile")).expect("the staged Containerfile"),
            std::fs::read(source.path().join("Containerfile")).expect("the source Containerfile")
        );
        // `copy_tree(dir, staging.path())`: a sibling of the
        // Containerfile travels with it.
        assert_eq!(
            std::fs::read(staged.join("entry.sh")).expect("the staged sibling"),
            b"#!/bin/sh\n"
        );
        // `stage_scaffold_assets`: the brief and the skill, byte for byte
        // the canonical ones the `COPY` lines name.
        assert_eq!(
            std::fs::read(staged.join("AGENTS.md")).expect("the staged brief"),
            canonical.bytes
        );
        assert!(
            staged.join("skills/agentcage/SKILL.md").is_file(),
            "the staged skill tree is missing: {:?}",
            std::fs::read_dir(staged).map(|entries| entries
                .flatten()
                .map(|entry| entry.file_name())
                .collect::<Vec<_>>())
        );
    }

    #[test]
    fn scaffold_metadata_is_read_from_the_scaffold_dir() {
        let scaffolds = builtin_only();
        let meta = scaffolds.meta("openclaw").expect("openclaw has metadata");
        assert_eq!(meta.lifecycle, "service");
        assert_eq!(meta.build.len(), 1);
        assert_eq!(
            meta.build[0].containerfile.as_deref(),
            Some("Containerfile")
        );
        assert_eq!(
            meta.build[0]
                .build_args
                .get("BASE_IMAGE")
                .map(String::as_str),
            Some("ghcr.io/openclaw/openclaw")
        );
        assert!(!meta.next_steps.is_empty());
        assert_eq!(scaffolds.name_prefix("openclaw"), "openclaw");
    }

    /// **The render diff.** Every scaffold, rendered by this code, is
    /// byte-identical to the recorded
    /// `tests/fixtures/scaffold-configs/<name>/cage.yaml`.
    ///
    /// The fixtures' generator is gone (a template change now updates
    /// them by hand from this test's diff); it pinned the placeholder
    /// minter to a per-scaffold counter so the
    /// entropic placeholders were reproducible; the same counter is used
    /// here. Everything else — whitespace, key order, the
    /// `default(18789, true)` fallback, the derived network addresses —
    /// is the renderer's own output.
    #[test]
    fn every_scaffold_renders_byte_identically_to_its_fixture() {
        let scaffolds = builtin_only();
        let names = scaffolds.list();
        assert!(!names.is_empty(), "no scaffolds found");
        for name in names {
            let expected = std::fs::read_to_string(
                repo_root().join(format!("tests/fixtures/scaffold-configs/{name}/cage.yaml")),
            )
            .unwrap_or_else(|error| panic!("{name}: fixture: {error}"));
            let rendered = render_config_with(
                &scaffolds,
                &RenderRequest {
                    // The cage name the fixtures were rendered with.
                    name: "demo",
                    image: "node:22-slim",
                    isolation: "container",
                    scaffold: Some(&name),
                    port: None,
                    auth: None,
                },
                counting_placeholder(),
            )
            .unwrap_or_else(|error| panic!("{name}: {error}"));
            assert_eq!(rendered, expected, "{name} renders differently");
        }
    }

    /// The fixtures' pinned placeholder minter: a counter
    /// zero-padded to 32 hex characters, restarted per render.
    fn counting_placeholder() -> impl Fn(&str) -> String + Send + Sync + 'static {
        let counter = std::sync::atomic::AtomicU32::new(0);
        move |env: &str| {
            let n = counter.fetch_add(1, std::sync::atomic::Ordering::Relaxed) + 1;
            agentcage_core::config::placeholder::placeholder_for(env, &format!("{n:032x}"))
        }
    }

    /// The repository root, four levels up from this crate's source.
    fn repo_root() -> PathBuf {
        PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .and_then(std::path::Path::parent)
            .expect("rust/<crate> has a grandparent")
            .to_path_buf()
    }

    /// `port | default(18789, true)` — Jinja2's three-argument
    /// `default`, which minijinja's two-argument builtin cannot express.
    /// With no `--port`, openclaw must still pin 18789.
    #[test]
    fn the_openclaw_default_port_survives_a_none_port() {
        let scaffolds = builtin_only();
        let text = render_config(
            &scaffolds,
            &RenderRequest {
                name: "oc",
                image: "",
                isolation: "container",
                scaffold: Some("openclaw"),
                port: None,
                auth: None,
            },
        )
        .expect("openclaw renders");
        assert!(text.contains("18789"), "{text}");
        assert!(!text.contains("none"), "{text}");

        let pinned = render_config(
            &scaffolds,
            &RenderRequest {
                name: "oc",
                image: "",
                isolation: "container",
                scaffold: Some("openclaw"),
                port: Some(19999),
                auth: None,
            },
        )
        .expect("openclaw renders");
        assert!(pinned.contains("19999"), "{pinned}");
    }

    /// The openclaw template's `isolation: vm` branch. The custom-port
    /// case next door (`the_openclaw_default_port_survives_a_none_port`)
    /// already covers `--port`; this is the other render the Python tests
    /// had and the Rust port did not.
    #[test]
    fn the_openclaw_vm_isolation_renders_its_vm_block() {
        let scaffolds = builtin_only();
        let text = render_config(
            &scaffolds,
            &RenderRequest {
                name: "oc",
                image: "",
                isolation: "vm",
                scaffold: Some("openclaw"),
                port: None,
                auth: None,
            },
        )
        .expect("openclaw renders");
        assert!(text.contains("isolation: vm"), "{text}");
        assert!(text.contains("vm:\n  vcpus: 4\n  mem_mb: 8192"), "{text}");

        // The container render must not carry a vm section: the template
        // gates the whole block on the isolation.
        let container = render_config(
            &scaffolds,
            &RenderRequest {
                name: "oc",
                image: "",
                isolation: "container",
                scaffold: Some("openclaw"),
                port: None,
                auth: None,
            },
        )
        .expect("openclaw renders");
        assert!(!container.contains("isolation: vm"), "{container}");
        assert!(!container.contains("vm:"), "{container}");
    }

    /// Each render mints fresh entropy — two cages must not share a
    /// placeholder token.
    #[test]
    fn placeholders_are_entropic_and_unique_per_render() {
        let scaffolds = builtin_only();
        let render = || {
            render_config(
                &scaffolds,
                &RenderRequest {
                    name: "oc",
                    image: "",
                    isolation: "container",
                    scaffold: Some("openclaw"),
                    port: None,
                    auth: None,
                },
            )
            .expect("renders")
        };
        let first = render();
        let second = render();
        assert!(
            first.contains("agentcage:secret:ANTHROPIC_API_KEY:"),
            "{first}"
        );
        assert_ne!(first, second);
    }

    #[test]
    fn the_blank_starter_renders_without_a_scaffold() {
        let scaffolds = builtin_only();
        let text = render_config(
            &scaffolds,
            &RenderRequest {
                name: "blank",
                image: "node:22-slim",
                isolation: "container",
                scaffold: None,
                port: None,
                auth: None,
            },
        )
        .expect("starter renders");
        assert!(text.contains("name: blank"), "{text}");
        assert!(text.contains("node:22-slim"), "{text}");
    }

    #[test]
    fn an_unknown_scaffold_is_reported_by_name() {
        let scaffolds = builtin_only();
        let error = render_config(
            &scaffolds,
            &RenderRequest {
                name: "x",
                image: "",
                isolation: "container",
                scaffold: Some("nope"),
                port: None,
                auth: None,
            },
        )
        .expect_err("unknown scaffold");
        assert_eq!(error.to_string(), "scaffold 'nope' not found");
    }

    /// The `secret_injection` rules a rendered config turns on, i.e.
    /// the uncommented `- env:` entries.
    fn active_rules(text: &str) -> Vec<&str> {
        text.lines()
            .filter_map(|line| line.strip_prefix("  - env: "))
            .collect()
    }

    /// claude-code lists both of its credentials as alternatives, the
    /// subscription token first and the only one read from the
    /// environment (#559).
    #[test]
    fn claude_code_declares_its_auth_alternatives() {
        let auth = builtin_only().auth("claude-code");
        let declared: Vec<(&str, bool)> = auth
            .iter()
            .map(|alt| (alt.secret.as_str(), alt.from_env))
            .collect();
        assert_eq!(
            declared,
            [
                ("CLAUDE_CODE_OAUTH_TOKEN", true),
                ("ANTHROPIC_API_KEY", false)
            ]
        );
        assert!(builtin_only().auth("codex").is_empty());
    }

    /// With `auth` set to the OAuth token, only that rule is rendered, so
    /// `run` does not also demand an API key (#559). Unset and set to the
    /// API key, the API-key rule is the only one.
    #[test]
    fn claude_code_renders_only_the_chosen_auth_rule() {
        let scaffolds = builtin_only();
        let render = |auth| {
            render_config(
                &scaffolds,
                &RenderRequest {
                    name: "cc",
                    image: "",
                    isolation: "container",
                    scaffold: Some("claude-code"),
                    port: None,
                    auth,
                },
            )
            .expect("claude-code renders")
        };
        let oauth = render(Some("CLAUDE_CODE_OAUTH_TOKEN"));
        assert_eq!(active_rules(&oauth), ["CLAUDE_CODE_OAUTH_TOKEN"], "{oauth}");
        assert!(
            oauth.contains("agentcage:secret:CLAUDE_CODE_OAUTH_TOKEN:"),
            "{oauth}"
        );
        for auth in [None, Some("ANTHROPIC_API_KEY")] {
            let text = render(auth);
            assert_eq!(active_rules(&text), ["ANTHROPIC_API_KEY"], "{text}");
        }
    }
}
