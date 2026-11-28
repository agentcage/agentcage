# Secrets Management Reference

agentcage implements a **zero-leak secret architecture**. Real API keys, tokens, and credentials **never enter the sandboxed workload container**. 

Instead, the agent container only ever holds cryptographically random decoy tokens. Real secrets remain encrypted on the host, where the egress proxy swaps them on the wire outbound and redacts them inbound.

---

## The Secret Lifecycle

```
[ Operator ]
     │
     ▼ (agentcage secret set my-agent ANTHROPIC_API_KEY)
[ Encrypted Host Storage ]
  • Linux: systemd-creds (TPM2 / host key encrypted)
  • macOS: macOS Keychain
     │
     ▼ (agentcage cage create)
[ Mint Entropic Placeholder ]
  agentcage:secret:ANTHROPIC_API_KEY:4f2a7b8c9d0e1f2a3b4c5d6e7f8a9b0c
     │
     ├───────────────────────────────────────────┐
     │ Injected into Container                   │ Loaded into Egress Proxy
     ▼                                           ▼
[ Workload Container ]                     [ Egress Proxy ]      
  ANTHROPIC_API_KEY=agentcage:secret:…       Mapping: placeholder ↔ Real Secret
     │                                           │
     ▼ (Outbound HTTPS Request)                  ▼
  Authorization: Bearer agentcage:secret:…  ──▶ [ Wire Substitution ]
                                                  Authorization: Bearer sk-ant-api03-...
                                                         │
                                                         ▼
                                                  [ Upstream API ]
                                                         │
                                                         ▼ (Inbound Response)
                                            ──▶ [ Streaming Reverse Redactor ]
                                                  (Redacts any echoed real key)
                                                         │
                                                         ▼
                                            [ Workload Container ]
```

---

## 1. Entropic Placeholder Format

Placeholders are generated at cage creation or during placeholder rotation. Each placeholder is an immutable, 128-bit random token formatted as:

```text
agentcage:secret:<VARIABLE_NAME>:<32_HEX_CHARS>
```

Example:
```text
agentcage:secret:ANTHROPIC_API_KEY:a1b2c3d4e5f60718293a4b5c6d7e8f90
```

### Why Entropic Placeholders?
- **Guess-Resistant**: Unlike static placeholders (such as `{{API_KEY}}`), entropic placeholders cannot be guessed or forged by malicious dependencies.
- **Self-Identifying**: The `agentcage:secret:` prefix allows the proxy's reverse response redactor to instantly distinguish placeholders from arbitrary application data.
- **Safe to Leak**: If a prompt injection tricks an agent into running `env` or printing variables to a public GitHub issue, only the harmless placeholder string is revealed.

---

## 2. At-Rest Encrypted Storage

Secrets are stored outside the cage directory in host-level secure vaults:

| Platform | Storage Backend | Encryption Mechanism |
| :--- | :--- | :--- |
| **Linux (systemd ≥ 250)** | `systemd-creds` | Encrypted using host TPM2 or root systemd credential key. Saved to `~/.config/agentcage/cages/<name>/creds/`. |
| **macOS (All versions)** | macOS Keychain | Stored securely in the user's login Keychain under service `agentcage.<name>`. |
| **Fallback (Plaintext)** | Podman secret store on Linux, a `0600` file on apple-container | Stored in cleartext only if `secrets.allow_plaintext: true` (or `secrets.backend: plaintext`) is explicitly configured. Podman's default `file` secret driver does not encrypt: it keeps values base64-encoded in a `0600` `secretsdata.json` under the user's container storage. |

### Strict Fail-Closed Guarantee
agentcage defaults to **fail-closed** encryption. If `systemd-creds` or the macOS Keychain is unavailable, agentcage refuses to store credentials in cleartext unless the operator explicitly sets `secrets.allow_plaintext: true` in `cage.yaml`.

On the container backend this holds for every way a value reaches the store: `agentcage secret set`, `cage create -s`, `run -s`, a rule's `source: env:` or `source: cmd:` (resolved at `cage create`, `cage start` and `run`), and the secrets in a `cage restore`. With neither an encrypting backend nor `allow_plaintext`, each of them stops with `no encrypting secret backend is available and secrets.allow_plaintext is not set`. A restore carries on without the refused secrets and names them.

A rule with `source: podman:` reads a secret you created in the Podman store yourself. That value is cleartext at rest, whatever the `secrets:` block says.

### Where a value is in cleartext

A `systemd-creds` secret on the container backend is on disk only as its encrypted `.cred` file. When the egress starts, its unit decrypts each one into a `0600` file in a per-cage directory on the runtime tmpfs (`$XDG_RUNTIME_DIR/agentcage/<name>/secrets/`), which is mounted read-only into the egress container and never into the cage. The unit removes that directory when the egress stops. The value does not pass through the Podman secret store.

While a cage runs, the cleartext is therefore in memory only: the tmpfs file and the egress process. Swap is not excluded; encrypt it if that matters to you.

The vm backend is different. The host keeps the value encrypted (`systemd-creds` on Linux, the Keychain on macOS), and each start copies it into the Podman secret store inside the Lima guest, which is cleartext on the guest's disk image. `run -s` and `cage restore` on the vm backend also stage values in cleartext on the host first (a `0600` file and the host Podman store). Protect a host that runs vm cages with disk encryption.

---

## 3. Wire Substitution & Reverse Redaction

### Outbound Substitution
When an outbound request leaves the cage:
1. Before anything else, a request that carries a **real** secret value to a host outside that secret's `inject_to` is blocked (`403`), and a placeholder sent to such a host is flagged. The `403` reads `request blocked by egress policy; the reason is in the operator's audit log`: the secret's name is only in the audit record. From the third such block since the egress started, each one writes a `secret_probe_suspected` audit record and the egress refuses every outbound request for 5 minutes, doubling with each further block up to 1 hour, because a cage that keeps sending real values may be guessing a secret. Restarting the cage clears the count. A secret shorter than 16 bytes can be guessed this way despite the lockout, so `agentcage secret set` warns about one (see [Security Model](../explain/security-model.md), residual risk 6).
2. The proxy matches the destination host against the rule's `inject_to` (each entry also covers its subdomains). An empty `inject_to` means the secret is never injected.
3. If it matches and the request leaves over TLS, the placeholder is replaced in credential-bearing headers: a header whose name has a `-`/`_`-separated word that is `authorization` or ends in `auth`, `key` or `token` (`Authorization`, `x-api-key`, `x-auth-token`, …), any header listed in `inject_headers`, and inside `Authorization: Basic`.
4. With `inject_body: true`, the proxy also replaces placeholders in the URL's path and query, in the other headers and in the body (JSON, form-encoded or anything else). The host is never rewritten: a request with a placeholder in its host name fails with a `502`. A rewritten body is sent without `Content-Encoding` and with a corrected `Content-Length`.
5. Content headers (`x-*-meta-*` object metadata, `Sec-WebSocket-*`, `Idempotency-Key`, `x-goog-custom-audit-*`, `x-bz-info-*`) are never injected into unless `inject_headers` names them, and a request over plain `http://` or `ws://` is not injected at all unless the rule sets `allow_plain_http: true`: it is forwarded with the placeholder unreplaced and flagged. A rule declared with `agentcage secret set --declare` gets the opt-in from `--allow-plain-http`. See [`secret_injection`](configuration.md) for the exact rules.

### Inbound Reverse Redaction
If the upstream API reflects the submitted credential (for example, in an error payload: `Invalid token: sk-ant-api03-...`), the proxy redacts it in the response headers, body and HTTP/1 reason phrase before the response reaches the workload: every occurrence of the real value becomes its placeholder, including percent-encoded, JSON-escaped, HTML-escaped and base64 forms (base64 also when wrapped over lines), written back in the same encoding. A secret shorter than 8 bytes is matched in base64 only inside the `Authorization: Basic` credentials it was injected into; [Architecture](../explain/architecture.md#f-secret-injection-and-redaction) lists exactly what is and is not matched. Streamed responses (server-sent events, LLM token streams) are redacted as they stream, without being buffered. The same redaction applies to WebSocket messages, the capture file and every audit record, and to the tokens a `google-jwt-bearer` transform mints.

---

## 4. Zero-Restart Secret Updates

In agentcage, updating a secret does **not** require stopping or restarting the running container:

```bash
agentcage secret set my-agent ANTHROPIC_API_KEY
```

1. The new secret value is stored encrypted on the host.
2. The CLI stages the new value in the running egress's secrets directory, then touches the egress's config file. (An egress too old to have that directory mounted is restarted instead.)
3. The egress notices the config change within a second and re-resolves every secret from the staged files. An empty staged file is a tombstone: the secret is treated as unset, without falling back to an older value.
4. The workload container continues running without dropping active connections.

---

## 5. Secret Rotation (`rotate-placeholders`)

If you suspect a decoy placeholder has been exposed or want to refresh tokens periodically:

```bash
agentcage secret rotate-placeholders my-agent
```

This command:
1. Mints fresh 128-bit random tokens for all declared secrets.
2. Updates `cage.yaml` and proxy mapping tables.
3. Restarts the cage so running agent processes pick up the fresh environment variables.

---

## 6. CLI Command Summary

| Command | Action |
| :--- | :--- |
| `agentcage secret set <cage> <key>` | Prompt for and securely store a secret value. |
| `agentcage secret set <cage> <key> --declare` | Store secret and automatically add `secret_injection` rule to `cage.yaml`. |
| `agentcage secret set <cage> <key> --declare --inject-to <domain> --allow-plain-http` | The same, with the declared rule scoped to `<domain>` and opted in to plain `http://` / `ws://` (`allow_plain_http: true`). |
| `agentcage secret list <cage>` | List all configured secrets, storage status, and mapped placeholders. |
| `agentcage secret rm <cage> <key>` | Delete a secret from host storage. |
| `agentcage secret rotate-placeholders <cage>` | Mint fresh random decoy placeholders for injection rules. |

---

## Next Steps

- **[Configuration Reference](configuration.md)** — Learn how to define `secret_injection` rules.
- **[Security Model](../explain/security-model.md)** — Threat boundaries and credential confinement.
