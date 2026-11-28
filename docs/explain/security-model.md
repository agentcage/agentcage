# Security Model & Threat Analysis

agentcage is a defense-in-depth security harness designed for running untrusted, autonomous AI coding agents.

This document describes the threat model, the eight protective security layers, the fail-closed design, trust boundaries, and known residual risks.

---

## 1. Threat Model

### A. What We Assume About the Agent
We assume the agent process is **actively compromised or malicious**:
- **Prompt Injection**: The agent will read untrusted text (from GitHub issues, pull request diffs, scraped websites, or npm dependencies) containing indirect prompt injections attempting to hijack its execution.
- **Rogue Dependencies**: The agent will execute code that installs malicious packages containing obfuscated telemetry, credential stealers, or reverse shells.
- **Hallucinatory Operations**: The agent may hallucinate destructive commands or query sensitive internal network resources.

### B. What We Assume About the Host
- The operator's host operating system and kernel are trustworthy prior to running the agent.
- The host user running agentcage is unprivileged (rootless).
- Host directories outside explicit volume mounts are inaccessible to the sandbox.

### C. Adversaries in Scope
| Adversary Class | Motivation & Attack Vectors |
| :--- | :--- |
| **Credential Harvesters** | Exfiltrating environment variables (`ANTHROPIC_API_KEY`, `AWS_ACCESS_KEY_ID`), git credentials, or SSH keys. |
| **Data Exfiltrators** | Uploading proprietary source code or intellectual property to attacker-controlled C2 servers. |
| **LAN / Cloud Pivoters** | Probing RFC 1918 internal subnets, local development services, or cloud instance metadata (`169.254.169.254`). |
| **Persistent Host Compromisers**| Planting malicious git hooks (`.git/hooks/`) or agent configs (`.claude/`) that trigger host execution when the operator works outside the cage. |

### D. Explicitly Out of Scope
- Compromise of the host machine prior to launching agentcage.
- Operator explicitly disabling security controls (e.g. running with `--as-root`, allowlisting a bare top-level domain such as `com`, or enabling broad passthrough).
- Malicious source code intentionally committed to your repository that is later reviewed, approved, and executed directly on the host by the operator.

---

## 2. The Eight Defense-in-Depth Layers

agentcage enforces eight independent defensive rings between the agent workload and external resources:

```
┌─────────────────────────────────────────────────────────────────────────────┐
│ 1. NETWORK LAYER       Internal=true private bridge; iptables FORWARD DROP  │
│ 2. DNS LAYER           dnsmasq allowlist; TEST-NET sinkhole (198.51.100.1)   │
│ 3. PROXY IDENTITY      Strict SNI ↔ Host equality; anti-DNS rebinding guard │
│ 4. L7 INSPECTORS       Domain, secrets regex, Shannon entropy, content-type │
│ 5. SECRETS LAYER       128-bit decoy placeholders; wire injection; redaction│
│ 6. CONFINEMENT LAYER   UID 1000; drop ALL capabilities; no-new-privileges   │
│ 7. FILESYSTEM LAYER    Read-only rootfs; tmpfs pivot masks on .git/hooks    │
│ 8. AGENTIC LAYER       In-egress Decider Agent; background Traffic Watcher  │
└─────────────────────────────────────────────────────────────────────────────┘
```

---

### Layer 1: Network Confinement
- **Internal Network**: Workload containers attach to an unrouted Podman network (`Internal=true`), created with `DisableDNS=true` so that Podman serves no DNS on the bridge.
- **Default-Drop Forwarding**: The egress container enforces `iptables -P FORWARD DROP` and `ip6tables -P FORWARD DROP`, and does not start if either fails. On `apple-container` the cage microVM also drops all of its own IPv6 traffic except loopback.
- **Protocol Drops**: Raw UDP, ICMP, and unapproved TCP ports are dropped at the packet filter level. Ports in `ports.tcp.allow` (default: 80, 443) are redirected to the egress proxy, except those also in `ports.tcp.passthrough`, which are forwarded uninspected.
- **Forward-proxy ports**: The forward proxy (`HTTPS_PROXY`) only connects to the same inspected ports. A `CONNECT host:22` is refused with a `403`, so the proxy cannot be used to reach a port the packet filter drops.

### Layer 2: DNS Filtering & Sinkholing
- **Strict Allowlist**: `dnsmasq` answers queries only for domains matching `domains.allow` or active runtime grants.
- **One Resolver**: The egress's `dnsmasq` is the only resolver the workload can reach. On the `container` and `vm` backends the cage network has Podman's own DNS (aardvark-dns) turned off, because before aardvark-dns 1.11.0 a resolver on the bridge gateway would forward any name to the host's resolvers.
- **RFC 5737 Sinkhole**: Unauthorized domains resolve to `198.51.100.1` (TEST-NET-2). This guarantees that HTTP clients connect to the local proxy and receive clear `403 Forbidden` policy responses rather than ambiguous connection timeouts.
- **SSRF & Wildcard Prevention**: An IP literal never matches a domain allowlist, and names that encode a private address for a wildcard DNS service (e.g. `169-254-169-254.nip.io`) can never be granted at runtime.

### Layer 3: Proxy Identity & Rebinding Guards
- **Strict SNI ↔ Host Matching**: The proxy terminates TLS and verifies that the TLS SNI extension names the host the request goes to: the HTTP `Host` header, or the connection's destination when the request has no `Host` header. This defeats domain-fronting evasion. The upstream TLS handshake and certificate check use that same host, never the client's SNI, and a request with no `Host` header is given one naming it before it is forwarded.
- **Anti-Rebinding Check**: A host that is reachable only through a runtime grant is resolved before the connect, and refused if any answer is not globally routable (RFC 1918, loopback, link-local, CGNAT, ULA, IPv4-mapped forms). The proxy then connects to exactly the addresses it checked, so the name cannot re-resolve in between, and the host stays refused. Baseline entries are the operator's and may name LAN hosts.
- **Passthrough Pinning**: A `domains.passthrough` name is spliced uninspected only when the connection's real destination is an address that name resolves to. Sending a passthrough SNI to any other address gets the connection intercepted and inspected like any other.
- **Token-Bucket Rate Limiter**: Per-host rate limiting prevents denial-of-service or rapid brute-force attacks against upstream APIs.

### Layer 4: L7 Content Inspectors
Every HTTP request (and every WebSocket message the cage sends) passes through a chain of inspectors, run on worker threads so a large body never stalls other connections. The built-ins inspect requests only; responses are inspected only by custom inspectors that ask for them.
- **`domain`**: Enforces the allowlist (baseline plus runtime grants, with expiry) or the blocklist. Not applied to inbound (reverse-proxied) traffic.
- **`secrets`**: Scans the method, URL, header names and values, and body for 20 built-in credential patterns plus `extra_patterns`; flags by default. The body is scanned whatever `Content-Type` it declares, in the declared charset and as plain UTF-8, so a request cannot label its body binary or UTF-16 to skip the scan.
- **`body-size`**: Caps request bodies at `max_request_body` (10 MiB by default).
- **`entropy`** (opt-in): Blocks (by default) high-entropy bodies, query parameters and path segments that look like encrypted or encoded exfiltration.
- **`content-type`** (on by default): Blocks (by default) bodies that claim a text type but carry high-entropy or long base64 content. The media type is matched case-insensitively, and a request with conflicting `Content-Type` headers is treated as text.
- **Custom inspectors**: WebAssembly components loaded with no capabilities and a CPU and memory budget; see [Custom Inspectors](../how-to/custom-inspectors.md).

### Layer 5: Zero-Leak Placeholder Secrets
Real credentials never enter the workload sandbox:
- **Decoy Tokens**: The sandbox environment variable contains an entropic decoy string:
  ```text
  agentcage:secret:ANTHROPIC_API_KEY:4f2a7b8c9d0e1f2a3b4c5d6e7f8a9b0c
  ```
- **Wire Injection**: The proxy replaces this placeholder with the real secret **only** on outbound requests targeting the authorized domain (`inject_to`) and inside credential-bearing headers (`Authorization`, `x-api-key`).
- **Credentials Only, TLS Only**: The workload chooses the header and the URL scheme, so the proxy does not trust either. Headers an upstream stores or answers from (object metadata such as `x-goog-meta-*` / `x-amz-meta-*` / `x-ms-meta-*`, the `Sec-WebSocket-*` handshake, `Idempotency-Key`) are never injected into, even with `inject_body: true`, and a request that would leave in cleartext (`http://`, `ws://`) is forwarded with the placeholder unreplaced and flagged, unless the rule opts in with `inject_headers` or `allow_plain_http: true`.
- **Response Redaction**: The proxy redacts any real secret value (or a token a transform minted) back to its placeholder in responses (headers, body and the HTTP/1 reason phrase), WebSocket messages, the capture file and every audit record, including its percent-encoded, JSON-escaped, HTML-escaped and base64 forms; base64 is also matched when it is wrapped over lines, and a secret shorter than 8 bytes is matched inside the `Authorization: Basic` credentials it was injected into. Streamed responses are redacted as they stream. What is not matched is listed under residual risks below.
- **Literal-Value Blocking**: A request that carries a real secret value to a host outside that secret's `inject_to` is blocked before anything is forwarded. The `403` does not say which secret matched, or that one did; the audit record does. A cage only holds placeholders, so these blocks are counted for the life of the egress, across all hosts: the third, and every one after it, writes a `secret_probe_suspected` record and makes the egress refuse every outbound request, unread, for 5 minutes, doubling with each further block up to 1 hour (see residual risk 6).
- **Encrypted At-Rest Storage**: Real credentials on the host are encrypted using `systemd-creds` (Linux TPM2 / host key) or the macOS Keychain. On the container backend a `systemd-creds` value is decrypted only into a tmpfs file for the running egress and never written to the unencrypted Podman secret store. Cleartext at rest needs `secrets.allow_plaintext: true`. The vm backend keeps a cleartext copy inside its Lima guest; see [Where a value is in cleartext](../reference/secrets.md#where-a-value-is-in-cleartext).

### Layer 6: Process Confinement
- **Unprivileged User**: The agent workload executes as an unprivileged user (UID 1000).
- **Dropped Capabilities**: All Linux kernel capabilities are dropped (`drop_capabilities: [ALL]`), including `CAP_NET_ADMIN`, `CAP_NET_RAW`, and `CAP_SYS_ADMIN`.
- **No New Privileges**: `no_new_privileges: true` prevents privilege escalation via `setuid` binaries.
- **User Namespaces**: On Linux, rootless Podman maps container UID 0 to an unprivileged host subuid, preventing host root compromise even in the event of a container breakout.

### Layer 7: Filesystem Isolation & Pivot Masks
- **Read-Only Root Filesystem**: The container root filesystem is mounted read-only (`read_only: true`), preventing agents from installing persistent backdoors or modifying system binaries.
- **Host Pivot Masks**: The shipped scaffolds that bind a project directory to `/workspace` declare tmpfs overlays in their `container.tmpfs` list. They are ordinary `cage.yaml` entries, not something agentcage adds to every bind: a `cage.yaml` written by hand, or one with the entries removed, has no masks.
  - `/workspace/.git/hooks/` (every scaffold that binds a project): Prevents the agent from writing executable git hooks that execute on your host during your next `git commit`.
  - `/workspace/.claude/` (the `claude-code` scaffold): Prevents the agent from tampering with host-level agent configuration files or memory dumps.
  - `/workspace/.agentcage/` (every scaffold that binds a project): Prevents the agent from writing a project scaffold (`.agentcage/scaffolds/<name>/`) that your next `agentcage run` or `agentcage init` on the host would render. The cage sees a copy of the directory, and its writes are discarded when the cage stops.
- **Read-Only Repository Config**: Wherever a cage masks `<dir>/.git/hooks` inside a host bind, agentcage also binds `<dir>/.git/config` read-only over itself, if that file exists when the cage is deployed (`container` and `vm` backends) or started (`apple-container`). Without this, a caged agent could set `core.fsmonitor`, `core.hooksPath`, `core.sshCommand`, `core.pager`, a `filter.*` driver, an alias or `include.path` there, and your next `git status` on the host would run a program the agent chose. Inside the cage, git still commits, branches, fetches and pushes, and reads the repository's remotes and settings, but it cannot change them: `git config --local`, `git remote add`, `git branch --set-upstream-to`, `git push -u`, `git submodule init` and creating a branch that tracks a remote branch (`git checkout <remote-branch>`) report an error writing `.git/config`. Use `git -c key=value`, `GIT_CONFIG_*` environment variables or `git config --global` (the cage's own home) instead, for example `git config --global branch.autoSetupMerge false`. A `.git/config` that is a symlink, or that sits under a symlinked `.git`, is not bound and agentcage prints a warning. Removing the hooks mask from `container.tmpfs` removes this bind too. See residual risk 6 for what this does not cover.
- **Untrusted Project Scaffolds**: A scaffold in the project's `.agentcage/scaffolds/` never replaces a built-in or user scaffold with the same name or alias unless you pass `--project-scaffold` for that command, and agentcage prints the scaffold's directory on stderr whenever it uses one. See [Scaffold Resolution Hierarchy](../reference/scaffolds.md#scaffold-resolution-hierarchy).
- **Isolated State**: The agent cannot access `~/.ssh`, `~/.aws`, or host configuration directories.

### Layer 8: Autonomous Policy & Auditing
- **In-Egress Policy API**: The agent can introspect reachable domains at `https://agentcage.local/v1/allowlist` and request dynamic egress via `POST /v1/allowlist/requests`.
- **Decider Agent**: A dedicated in-egress LLM adjudicates domain requests against technical justifications and security rules.
- **Traffic Watcher**: An asynchronous background LLM agent scans recent audit and HAR capture logs. If it detects suspicious patterns or beaconing, it can autonomously revoke runtime grants.

---

## 3. Fail-Closed Design

The egress is built so that a failure narrows egress rather than widening it:

- **Internal errors block.** A flow the egress cannot process (a body whose `Content-Encoding` cannot be removed, an injection that cannot be applied) gets a JSON `502` and an `internal_error` audit record. It is never forwarded unfiltered.
- **A compressed request is inspected whole or refused.** The inspectors read a decoded copy of a request body while the upstream receives the body as the cage sent it, so the copy has to be everything the upstream's decoder will produce. Every member of a `gzip` body and every frame of a `zstd` body is decoded, and a body with bytes after the end of its compressed stream, a stream that is cut short, or a `zstd` skippable frame counts as one that cannot be decoded. Response bodies, which come from the upstream, are decoded leniently: a truncated `gzip` or `zstd` stream is read as far as it goes, and bytes after a `gzip` or `deflate` stream are ignored.
- **A bad config never goes live.** A config edit that does not parse, or whose inspector chain or rate limit cannot be built, is refused: the last good config stays live and one `config_reload_failed` record is written. A config that fails at boot makes the egress refuse every request until a good version lands.
- **Broken plugins block.** A custom inspector that traps, runs out of fuel or memory, or returns a malformed verdict counts as a `block`.
- **The decider fails to deny.** Any error, timeout or malformed answer from the Policy API's LLM decider is a denial, never a grant. The traffic watcher records a failed scan instead of a verdict, and never revokes on a failure.
- **Upstream failures are explicit.** A failed upstream is a JSON `502` with an `upstream_error` record, and a response that fails mid-stream cuts the client connection rather than ending it cleanly.
- **Memory is bounded per flow, not per process.** Request bodies have a per-body limit (`413`) and all buffered bodies share one budget (`503` when exhausted), so a burst of large transfers fails those transfers instead of the whole egress. The decoded copy of a compressed body is held to both while it is decoded, so a small body that inflates enormously fails its own flow the same way.

---

## 4. Trust Boundaries

| Component | Trust Level | Justification |
| :--- | :--- | :--- |
| **Agent Workload** | **Untrusted** | Assumed to be under active adversarial manipulation or prompt injection. |
| **Egress Gateway** | **Trusted (Hardened)** | Runs minimal, unprivileged proxy and DNS daemons; owns the network boundary. |
| **Host CLI & State**| **Trusted** | Operator-controlled; holds encrypted secrets and controls quadlet generation. |
| **Policy Decider** | **Semi-Trusted** | Autonomous LLM gatekeeper; can only issue runtime grants, which are capped (32), rate limited, revocable, and never written to `cage.yaml`. Only the operator can promote one into the baseline. |
| **Traffic Watcher**| **Constrained** | Narrowing-only: can revoke dynamic grants, but cannot add new grants or alter baseline config. |

---

## 5. Known Residual Risks & Limitations

Transparency is a fundamental tenet of security engineering. agentcage documents the following known residual risks:

1. **Abuse of Allowlisted Domains**: If an agent is granted access to a domain with arbitrary upload endpoints (e.g. `github.com` or `pastebin.com`), it could potentially exfiltrate non-credential data (such as source code) within legitimate HTTP calls. *Mitigation: Restrict allowlists to minimal API endpoints; enable the Traffic Watcher.*
2. **Shared Linux Kernel (`container` backend)**: The Linux `container` backend relies on user namespaces. While robust, it shares the host kernel. *Mitigation: Use the `apple-container` (macOS) or `vm` (Lima) backends when strict hardware virtualization boundaries are required.*
3. **TLS Passthrough Blindspots**: Declaring domains under `domains.passthrough` tunnels raw TCP without terminating TLS. The egress cannot inspect payloads, inject secrets or capture anything in passthrough streams. *Mitigation: Use passthrough only for certificate-pinned endpoints that fail under custom CAs.*
4. **HAR Captures**: `capture.jsonl` records full request and response bodies. Both of its views (`cage har --view inbound` and `--view outbound`) hold every secret agentcage manages as its placeholder, the injected credentials included, but everything else is recorded as is: cookies, session tokens and any credential the agent holds itself. Captures recorded by agentcage 0.50.0 or earlier can also hold real secrets, in the `outbound` view (a server's echo of an injected secret, a token a transform minted) and in a blocked request's `inbound` view. *Mitigation: Review a capture before sharing it, and treat captures from 0.50.0 or earlier as sensitive.*
5. **Elevated Debug Flags**: Running `agentcage run --as-root` or setting `nested_containers: true` relaxes user namespace protections. These flags should only be used in isolated CI environments.
6. **Short or Guessable Secrets**: The protections that keep a real secret value away from the cage also answer the question "is this value the secret?". Outbound, a request that carries the value is blocked while one that does not is forwarded, so a compromised cage can send batches of candidate values and learn which batch held the secret. The egress does not say which secret matched, and after three such blocks it writes a `secret_probe_suspected` audit record (which the traffic watcher reports as a critical finding) and refuses all outbound requests for an escalating period. This makes guessing visible and slower, but it does not prevent it: one blocked request can single out one batch among thousands that were forwarded, so a secret with few possible values (a human password, a PIN, a token shorter than about 16 random bytes) can be recovered within the first few blocks. Inbound, the same question is answered by redaction and is not rate-limited or reported at all: if any server the cage can reach echoes what it is sent, a guess that comes back as the placeholder was right. *Mitigation: Use long random credentials (`agentcage secret set` and the egress log warn about values shorter than 16 bytes), treat any `secret_probe_suspected` record as a compromise, and rotate the secret it names.*
7. **Encodings Redaction Does Not Match**: Response redaction matches the forms an honest upstream produces when it echoes a credential (see [Architecture, Secret injection and redaction](architecture.md#f-secret-injection-and-redaction)). It does not match an encoding applied twice (double percent-encoding, a JSON string escaped again, an HTML reference whose `&` is itself escaped), JavaScript `\xXX` escapes, base64 of base64, or any transformation an upstream applies on purpose (compression inside the body, encryption, reversal). A secret shorter than 8 bytes is matched literally and in its escaped forms, but in base64 only inside the last 32 `Authorization: Basic` credentials of at least 8 bytes that the egress sent for its rule. Line-wrapped base64 is matched when its lines have at least 16 standard-alphabet characters, and a wrapped blob longer than 8 MiB is examined in 8 MiB pieces, so a value straddling a piece boundary is missed. *Mitigation: Use secrets of at least 8 bytes; inject credentials only for hosts you trust not to transform them (`inject_to`).*

8. **A Writable Project Directory Is Untrusted Input to Host Tools**: The hooks mask and the read-only `.git/config` close the two most direct ways a cage makes host-side git run its code. They do not make a read-write bind safe to work in on the host, and mounts alone cannot. A caged agent can still:
   - **Replace `.git` itself.** `.git` is a directory inside the bind, not a mount point, so the agent can rename it away and create a new one, or replace it with a `gitdir:` pointer file. The masks stay attached to the old directory; the new `.git/config` and `.git/hooks` are plain host files the agent wrote. On `apple-container`, a start is refused when `.git` is a file whose `gitdir:` target is inside the bind or cannot be resolved (the hooks mask cannot be mounted over a file), but that check runs at start, not while the cage runs. In a git worktree or submodule, where `.git` is a pointer file to begin with, the agent can rewrite the pointer.
   - **Redirect the repository without touching its config.** A `.git/commondir` file makes git read `config` and `hooks/` from another directory, which the agent can create anywhere in the bind.
   - **Change a submodule's config.** `.git/modules/<name>/config` is not bound read-only, and `git status` in the parent repository runs git inside each initialized submodule.
   - **Create another repository.** A nested directory with its own `.git`, or a bare repository layout (`HEAD`, `objects/`, `refs/`, `config`), carries its own config. A shell prompt that shows git status runs git there as soon as you `cd` in.
   - **Write files other host tools execute.** None of these are masked: `.envrc` (direnv), `.vscode/tasks.json` and `.vscode/settings.json`, `.idea/`, `.devcontainer/`, `.husky/`, `.pre-commit-config.yaml`, `.mcp.json`, `.cursor/`, `Makefile`, `justfile`, `package.json` scripts, `build.rs`, `setup.py`, `conftest.py`, `.gitattributes` and `.gitmodules`, and the project's own source and tests. On scaffolds other than `claude-code`, `.claude/` is not masked either.

   *Mitigation: Treat a project directory a cage has written to like a checkout from an untrusted source. Review what changed (`git status` is itself one of the commands at risk; `ls -la .git` and reading `.git/config` are not) before running git, build tools, editors with workspace trust enabled, or agents in it on the host. For a hard boundary, mount the project with the `np` option so the cage's writes never reach the host, or give the cage its own clone and fetch its commits from another repository.*

---

## 6. Security Hardening Checklist

When configuring production cages:

- [ ] Ensure `domains.allow` contains only specific, fully qualified hostnames (an entry also covers every subdomain, so avoid broad suffixes like `com` or `co.uk`).
- [ ] Verify that `container.read_only: true` is enabled.
- [ ] Do not mount sensitive host directories (never mount `~/.ssh`, `~/.aws`, or Docker sockets).
- [ ] Store secrets with `agentcage secret set` rather than placing cleartext in `cage.yaml`.
- [ ] Run `agentcage doctor` to verify that unprivileged user namespaces and lingering are active.
- [ ] Enable the `agents.watcher` block in `cage.yaml` to monitor background traffic anomalies.

---

## Reporting Vulnerabilities

If you identify a security vulnerability in agentcage, please report it privately according to the procedure in **[SECURITY.md](../../SECURITY.md)**.
