# Scaffolds Reference

A **scaffold** is a reusable template that packages a base container image, runtime dependencies, environment configurations, and network policies for a specific coding agent or base distribution.

Scaffolds power both one-shot ephemeral sessions (`agentcage run <scaffold>`) and declarative cage initialization (`agentcage init --scaffold <scaffold>`).

---

## Catalog of Built-In Scaffolds

agentcage includes hardened, pre-configured scaffolds for leading AI agent harnesses and base Linux distributions:

| Scaffold | Alias | Default Lifecycle | Description |
| :--- | :--- | :--- | :--- |
| **`claude-code`** | `claude` | `interactive` | Anthropic's Claude Code CLI. Pre-configures `anthropic.com` and `claude.com` allowlists, injects `ANTHROPIC_API_KEY` or `CLAUDE_CODE_OAUTH_TOKEN`, and masks `.git/hooks`, `.claude/` and `.agentcage/`. |
| **`codex`** | — | `interactive` | OpenAI Codex CLI on `debian:stable-slim`, installed from upstream's checksum-verified standalone release (no Node.js). Allowlists `api.openai.com` and injects `OPENAI_API_KEY`. |
| **`pi`** | — | `interactive` | Pi.dev autonomous terminal coding agent harness. Supports Anthropic/OpenAI keys or in-cage `/login`. |
| **`openclaw`** | — | `service` | Full-featured OpenClaw agent with browser automation and local web gateway (`127.0.0.1:18789`). Supports nested rootless containers and named volume caches. |
| **`ubuntu`** | — | `interactive` | Minimal Ubuntu Linux development environment with `apt` package management. |
| **`debian`** | — | `interactive` | Minimal Debian Linux base container. |
| **`arch`** | — | `interactive` | Minimal Arch Linux environment with `pacman`. |

---

## Anatomy of a Scaffold

Each scaffold is a self-contained directory containing three files:

```text
my-scaffold/
├── scaffold.yaml      # Scaffold metadata, declared secrets, and defaults
├── Containerfile      # OCI container image build definition
└── cage.yaml.j2       # Jinja2 template rendered into the final cage.yaml
```

### 1. `scaffold.yaml` (Metadata & Secret Declarations)
Defines the scaffold's parameters and required credentials:

```yaml
name: my-scaffold
description: "Custom Node.js agent scaffold with GitHub CLI"
aliases: ["node-agent"]
lifecycle: interactive

# Every secret declared here is mandatory when running `agentcage run`
secrets:
  - env: API_KEY
    description: "Production API access key"
  - env: GITHUB_TOKEN
    description: "GitHub personal access token"

# Default domains required for basic functionality
domains:
  allow:
    - api.github.com
    - registry.npmjs.org
```

#### Alternative credentials (`auth:`)

An agent that can authenticate in more than one way lists the alternatives under `auth:`, in preference order:

```yaml
auth:
  - secret: CLAUDE_CODE_OAUTH_TOKEN
    from_env: true
  - secret: ANTHROPIC_API_KEY
```

`agentcage run` then needs only one of them:

1. The one given with `-s` (a bare `KEY`, which prompts, or a non-empty `KEY=VALUE`). Giving two alternatives is an error, because only one rule is rendered.
2. Otherwise the first alternative marked `from_env: true` that is set and non-empty in the host environment. `from_env` defaults to `false`: a credential is read from the environment only when the scaffold documents that as the way to supply it.

`run` renders `cage.yaml.j2` with `{{ auth }}` set to the chosen name, so the template can emit the `secret_injection` rule for it alone, and stores a value taken from the environment exactly as `-s KEY=VALUE` would. When none is available, `{{ auth }}` is `none`, the template renders its default, and the missing-secret error lists every alternative. `agentcage init` always renders the default. The built-in `claude-code` scaffold is the example.

### 2. `Containerfile` (Build Definition)
Specifies the workload container build layers:

```dockerfile
FROM node:22-slim

# Install system dependencies
RUN apt-get update && apt-get install -y git curl jq && rm -rf /var/lib/apt/lists/*

# Run as unprivileged UID 1000
USER 1000:1000
WORKDIR /workspace

CMD ["bash"]
```

### 3. `cage.yaml.j2` (Jinja2 Configuration Template)
Renders into `cage.yaml` when running `agentcage init`:

```yaml
name: {{ name }}
isolation: {{ isolation }}
lifecycle: {{ lifecycle }}

container:
  image: {{ image }}
  user: 1000:1000
  read_only: true
  drop_capabilities: [ALL]
  volumes:
    - ".:/workspace:rw"

domains:
  mode: allowlist
  allow:
    {% for domain in domains.allow %}
    - {{ domain }}
    {% endfor %}

secret_injection:
  {% for secret in secrets %}
  - env: {{ secret.env }}
    inject_headers: true
  {% endfor %}
```

---

## Scaffold Resolution Hierarchy

When you request a scaffold by name or alias (e.g. `agentcage run my-scaffold`), agentcage looks in three places:

1. **User Scaffolds (`~/.config/agentcage/scaffolds/<name>/`)**: Personal custom scaffolds stored in your user profile.
2. **Built-In Scaffolds**: Pre-packaged templates distributed with the agentcage package.
3. **Project Scaffolds (`<git-root>/.agentcage/scaffolds/<name>/`)**: Scaffolds checked into your repository. This allows teams to version-control project-specific agent environments.

*A user scaffold overrides a built-in scaffold of the same name, and prints a note when it does.*

### Project scaffolds are not trusted by default

A scaffold is configuration agentcage trusts on the host: its `cage.yaml.j2` can name a host command as a secret source and mount host paths. The project directory is also what a cage mounts read-write at `/workspace`, so anything in it may have been written by an agent. Project scaffolds therefore follow these rules:

- **A project scaffold never replaces a user or built-in scaffold on its own.** If its name, or one of the `aliases` in its `scaffold.yaml`, is already the name or an alias of a user or built-in scaffold, the user or built-in scaffold is used. agentcage prints a `note: ignoring project scaffold ...` line on stderr that names the project scaffold's directory.
- **`--project-scaffold` opts in for one invocation.** With it, the project scaffold takes the name or alias. The flag is accepted by `agentcage run`, `agentcage init`, and `agentcage scaffold create`, `show`, `edit` and `export`. There is no setting that turns it on permanently.
- **A project scaffold with a name and aliases nothing else uses works without the flag.** Each time it is used, agentcage prints a `note: using project scaffold '<name>' from <directory> ...` line on stderr. Read the scaffold before you rely on it.
- **Listings still show project scaffolds.** `agentcage scaffold list` reports the source of each name as `local`, `user` or `built-in`, and shows `(local ignored)` beside a name whose project scaffold was passed over. `agentcage init --list-scaffolds` names the directory of each project scaffold.

The shipped scaffolds also mask `/workspace/.agentcage/` with a tmpfs, so a caged agent can read the project's scaffolds but cannot write to the directory on the host. Add the same `tmpfs` entry to your own scaffolds and `cage.yaml` files that mount a project read-write:

```yaml
container:
  tmpfs:
    - "/workspace/.agentcage/:rw,noexec,nosuid,nodev,size=64M,tmpcopyup"
```

---

## Authoring & Managing Custom Scaffolds

The `agentcage scaffold` command group provides tools for creating, editing, and managing custom scaffolds:

### 1. List Available Scaffolds
Lists all discovered scaffolds across project, user, and built-in paths:

```bash
agentcage scaffold list
```

### 2. Fork an Existing Scaffold
Create a new custom scaffold by cloning an existing template:

```bash
agentcage scaffold create my-custom-agent --from claude-code
```
This copies the scaffold files into `~/.config/agentcage/scaffolds/my-custom-agent/`. Forking a project scaffold makes the copy a user scaffold, which agentcage trusts, so review it first.

### 3. Edit a Scaffold
Opens the scaffold template files in `$EDITOR`:

```bash
agentcage scaffold edit my-custom-agent
```

### 4. Inspect a Scaffold Manifest
Shows declared secrets, default domains, and metadata:

```bash
agentcage scaffold show my-custom-agent
```

### 5. Export a Scaffold
Exports a built-in or user scaffold to an arbitrary directory (e.g. to commit into a repository):

```bash
agentcage scaffold export claude-code -o ./.agentcage/scaffolds/claude-code
```

### 6. Delete a Custom Scaffold
Removes a custom scaffold from your user directory:

```bash
agentcage scaffold delete my-custom-agent -y
```

---

## Next Steps

- **[Run Agent Harnesses How-To](../how-to/run-agent-harnesses.md)** — Practical guides for running Claude Code, Pi, and Codex.
- **[Configuration Reference](configuration.md)** — Learn how `cage.yaml.j2` renders configuration keys.
