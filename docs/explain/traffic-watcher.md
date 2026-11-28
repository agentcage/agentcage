# The Traffic Watcher & Background Auditing

The inspectors in the request path judge one request at a time, in milliseconds. Some threats only show in the aggregate: **slow exfiltration** spread over many small requests, **beaconing** to a command-and-control host, a **multi-step pivot** after a prompt injection.

The **traffic watcher** is an LLM auditor that runs inside the egress, re-reads the cage's recent traffic every interval, records what looks suspicious, and can **revoke runtime grants** it finds abused. It is opt-in.

---

## Architecture & Scan Loop

The watcher runs on its own thread in the egress process (`agentcage-egress`), so a slow model provider never holds up proxied traffic.

```
┌──────────────────────────── EVIDENCE ─────────────────────────────────┐
│                                                                        │
│  audit ring     every audit record the egress writes, allowed          │
│                 requests included (even with allowed_requests off)     │
│  capture.jsonl  tailed by byte offset; the placeholder view only       │
│                                                                        │
└───────────────────────────────────┬────────────────────────────────────┘
                                    │  every interval_seconds × U(0.5, 1.5)
                                    │  (never less than 60 s)
                                    ▼
┌────────────────────────────── ONE SCAN ────────────────────────────────┐
│                                                                        │
│  1. Collect: drain the ring, read new capture lines                    │
│     no traffic since the last scan → no model call                     │
│  2. Digest: per-host aggregates, deduplicated samples, short body      │
│     excerpts, evasion indicators; the whole digest is trimmed to       │
│     max_digest_tokens and says what was cut                            │
│  3. Review: one forced tool call to the watcher's LLM                  │
│  4. Apply: findings → audit + findings.jsonl;                          │
│     revocations → runtime grants removed (if auto_revoke)              │
│     failure → evidence pushed back, retried next scan;                 │
│     third failure in a row → window dropped, high finding              │
│                                                                        │
└────────────────────────────────────────────────────────────────────────┘
```

---

## 1. Enabling the Watcher in `cage.yaml`

```yaml
agents:
  watcher:
    enable: true
    provider: openrouter # anthropic | openai | openrouter
    model: z-ai/glm-5.3
    api_key: env:OPENROUTER_API_KEY
    interval_seconds: 900 # one scan per 15 minutes at most (default)
    window_seconds: 3600 # look-back for a scan that starts from scratch (default)
    max_flows: 200 # capture samples per digest, after dedup (default)
    max_digest_tokens: 8000 # prompt ceiling per scan (default)
    auto_revoke: true # revoke condemned runtime grants (default)
    dedup_samples: true # collapse repeated flow shapes (default)
    context: >
      This cage runs a Python backend's unit test suite.
      Expected traffic: GitHub API calls and PyPI package downloads.
      Flag requests that carry serialized source code or unusual uploads.
```

Every key's accepted values are in the [Configuration Reference](../reference/configuration.md#5-agents-decider--watcher). The watcher requires `domains` allowlist mode.

`max_digest_tokens` is the setting that caps spend whatever the traffic volume. The whole digest is trimmed to fit it, not only the capture samples; about one scan in twenty is a "full-fidelity" scan with four times the budget, so a cage cannot learn which traffic always falls outside the trimmed digest.

---

## 2. Evidence & Secret Hygiene

The watcher reads two sources:
1. **The audit ring**: every record the egress audits, kept in memory (the most recent 5000), including allowed requests that `logging.allowed_requests: false` keeps out of the log. It carries the host, method, path, decision and inspector verdicts of every request, plus relay, Policy API and other records.
2. **`capture.jsonl`** (when `capture.enable_har` is on): tailed by byte offset across rotations and truncations. Only short excerpts of request and response bodies reach the digest.

Alongside them, every digest lists the cage's baseline and its live runtime grants. Each runtime grant comes with its provenance from the grants overlay: when it was granted, when it lapses (or that it is standing), which adjudicator granted it, and the rationale recorded at grant time, cut to 300 characters. The audit ring holds only the Policy API records of the window being scanned, so without this a grant made days earlier would look unexplained on every scan. The rationale is untrusted like the rest of the digest, because it restates the confined agent's own justification. The watcher is asked to check it against what the domain was actually used for.

`window_seconds` applies only when the watcher has to start reading the capture from scratch: the first scan after the egress starts, or after the file was rotated or truncated. Later scans read only what is new since the last one.

### Secret hygiene
The digest never carries a real secret value. Body excerpts come only from the capture's placeholder view, the values of sensitive headers (`Authorization`, cookies, API-key headers) are replaced by name, and the capture itself holds placeholders only. Everything in the digest is treated as untrusted data; the operator's `context` is the only trusted free text in the prompt.

### What the cage cannot do to the digest
Everything in the digest is recorded from the cage's own traffic, so the cage decides what the watcher has to read. Three limits keep it from deciding what the watcher gets to see:

- **Size.** Every string in the digest is cut to a fixed length and every aggregate map to a fixed number of keys, and `max_digest_tokens` bounds the whole digest. When the sections around the capture samples (policy events, the baseline, the per-host aggregates, grant provenance) would leave the samples less than a quarter of the budget, those sections are shortened first, newest policy events and commonest hosts kept, and a `digest_truncated` block tells the model which sections were shortened and by how much. The digest stays under its budget unless the budget is too small for the fixed framing, which the allowed minimum of 2000 tokens rules out.
- **Sampling.** Capture lines are deduplicated before anything is cut, so 200 identical requests are one sample with `repeated: 200`, not 200 samples that push others out. When there are still more samples than `max_flows`, every distinct (host, method, path shape) group keeps at least one sample while the groups fit, and the rest of the room is filled by a random draw. With more groups than `max_flows`, a random `max_flows` of them are shown; the digest then carries a `capture_samples_capped` block and a `shape_groups_cut_by_max_flows` indicator, and the watcher records a `medium` finding without waiting for the model. Requests sent after the ones a cage wants hidden do not evict them.
- **Volume.** The audit ring holds 5000 records. A cage that pushes more than that through it between two scans (blocked requests count) evicts the oldest; the watcher cannot recover them, and records a `low` "audit ring was saturated" finding and an `audit_ring_saturated` indicator so the eviction is not silent. The Policy API cannot be used for this: its audited routes are rate limited (see [Policy API](policy-api.md)).

### Fail closed
An error, a timeout, a missing tool call or a malformed verdict is a **recorded failed scan**, never an all-clear and never a revocation. The evidence of a failed scan is not lost at once: the drained audit records go back to the front of the ring and the capture offset is not advanced, so the next scan sees the same window plus anything newer. Repeated failures produce a `medium` finding on the first failure and every tenth after it.

The retry is bounded. A window whose review fails **three times in a row** is dropped: its audit records are not queued again and the capture offset moves past its lines, so the next scan reviews fresh traffic instead of failing on the same window forever. The drop is recorded as a `high` finding, "watcher dropped unreviewed evidence after 3 failed scans", which names the counts and the busiest hosts of the dropped window, and a summary of it (`unreviewed_dropped_evidence`: counts, time span, hosts) is put in front of the model in the following digests until a review succeeds. Nothing is revoked on a drop. A provider outage or a missing API key looks the same as a window built to break the review, so during an outage this finding repeats every third scan; what the egress logged of a dropped window is still in the audit log (`agentcage cage audit`) and in `capture.jsonl` (`agentcage cage har`) for review by hand.

Each scan draws its own random seed for the choices that shape the digest (excerpt windows, tie-breaks, which samples survive the `max_flows` cap and the budget), so a cage cannot shape its traffic to sit just past a fixed boundary. The seed is recorded in `state.json`.

---

## 3. Autonomous Revocation (Narrowing Only)

- **What it can do**: revoke a runtime grant (a domain the [Policy API](policy-api.md) granted) when its analysis finds the grant abused. The domain is blocked at once and removed from DNS, and a `watcher_revoke` record is written. With `auto_revoke: false` the revocation is recorded as a finding for you to apply instead.
- **What it cannot do**: grant anything, widen an allowlist, or edit the operator's baseline. A baseline domain it distrusts becomes a recommendation finding, not a removal. The never-grant floor is never touched.

---

## 4. Findings

Each finding is written twice: as a `watcher_finding` audit record (with `decision: flagged` and an inspector entry named `watcher`, so `cage audit --inspector watcher` and `--decision flagged` find it), and as a line in `findings.jsonl` in the cage's grants directory (`~/.local/share/agentcage/<name>/grants/watcher/`), rotated to `findings.jsonl.1` at 16 MiB.

```json
{
  "kind": "watcher_finding",
  "ts": "2026-09-08T10:24:12.513402+00:00",
  "decision": "flagged",
  "method": "",
  "direction": "",
  "host": "api.example.com",
  "url": "",
  "path": "",
  "port": 0,
  "reason": "",
  "severity": "high",
  "title": "Repeated base64 uploads to a granted API",
  "detail": "Every 60 s a POST of ~4 KB of base64 to /v1/events, unrelated to the stated task.",
  "recommendation": "Revoke the grant and review the workspace for an injected script.",
  "decided_by": "watcher:agent:openrouter",
  "inspectors": [{"name": "watcher", "severity": "high", "reason": "Repeated base64 uploads to a granted API"}]
}
```

Severities are `info`, `low`, `medium`, `high` and `critical`. The scan state (last scan, scans run, findings total, failures, capture backlog, digest size, seed) is in `state.json` beside it.

---

## 5. Operator Commands

```bash
# Configuration and the last scan's state:
agentcage watcher status <name>

# Recorded findings (most recent 50 by default):
agentcage watcher findings <name>
agentcage watcher findings <name> -s high -s critical
agentcage watcher findings <name> --host example.com -n 0
agentcage watcher findings <name> --json
```

`watcher status` shows the scan interval, look-back window, auto-revoke setting and agent, then the scan state: last scan, scans run, flows in the last window, findings total, digest size against its budget and the capture backlog. Neither command triggers a scan or changes a grant.

---

## Next Steps

- **[System Architecture](architecture.md)** — The egress and its request pipeline.
- **[Configuration Reference](../reference/configuration.md)** — `agents.watcher` keys and defaults.
- **[Managing Egress How-To](../how-to/manage-egress-and-domains.md)** — Managing and promoting domain grants.
