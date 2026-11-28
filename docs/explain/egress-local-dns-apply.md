<!-- owner: @luca  last-reviewed: 2026-08-30 -->
# Egress-local DNS apply

Design note for removing the host-side grants **watcher** — the systemd user
unit on Linux and the launchd plist on macOS — and applying a granted
domain's DNS inside the egress container instead.

Read this alongside [Policy API](../reference/policy-api.md), which describes
the feature this changes the plumbing of. Nothing about *who decides* a grant
changes; only *who applies* it.

## The problem

A grant needs two things to become real:

1. **L7** — the domain must pass the domain inspector. The egress proxy
   already does this synchronously, in memory, the instant the decider says yes.
2. **DNS** — dnsmasq must be willing to forward the zone, or the cage cannot
   resolve the name at all.

Only (2) was remote. The egress proxy (`acproxy`, uid 200, `--bounding-set=-all`)
cannot signal dnsmasq (`acdns`, uid 201) — it has no `CAP_KILL` — so applying
DNS was delegated to a host process, and the host learned about grants by
**polling a file**:

- container: a `<name>-grants.service` systemd user unit, 1 Hz.
- apple-container: an `io.agentcage.<name>.grants.plist` launchd agent, 1 Hz.
- vm: the same, but each tick is a `limactl shell` SSH round-trip, 5 s.

That is ~86,400 wakeups per day per cage (~17,280 SSH hops on vm) to observe a
file that changes a handful of times in a cage's life. It also made the
feature's correctness depend on per-OS service supervision, which is where the
bugs were: a plist with no `PATH` could not find `limactl` and failed every
tick while reporting healthy to `launchctl`.

The deeper observation is that **the host was never the right place for this**.
The egress already *is* the enforcement domain — the egress proxy and dnsmasq
both run there. Anyone who can execute code in that container already owns policy
enforcement completely. Routing a DNS update through the host bought no
security; it bought latency, an OS-specific supervisor, and a polling loop.

## The design

The egress proxy publishes the granted zone list; the supervisor renders and
reloads.

```
agentcage-egress (uid 200)         supervisor (root, PID 1)         dnsmasq (uid 201)
  |                                   |                                |
  | decider says grant                |                                |
  | grant in memory ── L7 live now    |                                |
  | persist + publish                 |                                |
  |    ├─ grants.yaml   (durability)  |                                |
  |    └─ dns/granted   (apply)  ───► | step G loop notices mtime      |
  |                                   | re-render servers-file         |
  |                                   | kill -HUP ───────────────────► | re-reads
  |                                   |                                | servers-file
```

Three properties make this sound.

**The supervisor's loop already exists.** Step G is a required liveness poll —
it `kill -0`s both children every second and exits so the runtime can restart
the container when one dies. Adding a `stat` of one file to an iteration that
already runs and already sleeps 1 s introduces *no new wakeups, no new process,
and no new service*. This is the difference between "polling" and "noticing":
the wakeup is already paid for.

**The egress proxy can only name a zone, never route it.** It writes newline-delimited
**domain names** to `/home/acproxy/dns/granted`, not `server=` directives. The
supervisor decides the upstream for each zone using exactly the logic it
already applies to the baseline. A compromised egress proxy therefore cannot point a
zone at a resolver it controls — the worst it can do is name a domain, which is
precisely the authority it already has (it is the component that decides
grants).

**The baseline is never mutated.** `/etc/agentcage/dns-allowlist.conf` stays a
read-only bind mount. The rendered servers-file is always
`baseline-lines + granted-lines`, regenerated from the baseline every time, so
a grant is strictly additive and cannot delete or repoint an operator zone.

### Why `--servers-file` and not the config file

dnsmasq does **not** re-read its main config on `SIGHUP`. It does re-read the
file named by `--servers-file`, which is exactly why the existing host path
worked. Both supervisor branches already start dnsmasq with a *writable
runtime* servers-file (`/run/agentcage/dns-allowlist.egress.conf`) when a
default-route gateway is derivable, so the seam already exists; this change
makes that runtime file unconditional so there is a single path to re-render.

### Permissions

`/home/acproxy` is chowned to `acproxy` in an image layer, so the proxy can
create `dns/granted` with no runtime `chown` — the supervisor deliberately
avoids `chown` at runtime because hardened rootless podman
(`default_capabilities = []`) drops `CAP_CHOWN`. The file is written
temp+rename so the supervisor never observes a partial list.

### Cage-local DNS on apple-container

On the apple-container backend the cage workload runs its **own**
baseline-scoped resolver — `cage-init.sh` stage A' starts a `dnsmasq` on
`127.0.0.1:53` inside the cage — so a granted zone does **not** get a real
in-cage `A` record: it gets the intentional TEST-NET (`198.51.100.1`)
sinkhole answer, the same as any non-baseline name. Only allowlisted
**baseline** domains get real in-cage `A` records. This is by design and
grants still **work** end-to-end: the connection to that sinkhole IP is
transparently intercepted at the egress, the proxy re-derives the real
destination from SNI/Host (the request is re-targeted to the `Host` name),
enforces the grant, and resolves the upstream itself via the egress resolver
— which *does* serve the granted zone. Think "DNS answer vs. connectivity":
the sinkhole answer is a scoped-DNS artifact of the cage-local resolver,
not a grant failure. The container and vm backends resolve granted zones
directly via the egress `dnsmasq` and see real `A` records.

## What happens on the host

The host owns the durable `domains.allow` baseline in the operator's
`cage.yaml`, which lives behind a **read-only** Lima/bind mount and must stay
authoritative across a guest compromise. Nothing a grant needs is left on the
host, so the host does **not** copy grants into that baseline:

- `agentcage cage grants <name> sync` prunes: it removes baseline entries whose
  `domains.expires` TTL has passed, and drops expired grants from the overlay.
- The same reconcile runs implicitly from `agentcage domain list`, so the list
  does not show a baseline entry that has already expired. It is a no-op when
  nothing has expired.
- `agentcage cage grants <name> promote <domain>` is the only path from the
  overlay into `cage.yaml`. It is an operator decision about one named domain.

Deliberately NOT hooked into `cage status`: pruning writes `cage.yaml` and
drives the live-reload chain, and a read-only status command should not have
that side effect.

### Why the reconcile does not promote

Until this changed, the reconcile appended every overlay entry to
`domains.allow` and removed it from the overlay. That was a leftover from the
watcher design above, where the host write was what made the name resolve.
With DNS applied in the egress it had one remaining effect, and it was the
wrong one: a decision of the in-egress LLM decider became the operator's
baseline the next time anyone ran `domain list`. A baseline entry is treated
as vetted by the operator, so the promoted name

- lost the private-peer (DNS-rebinding) guard, which only covers hosts that are
  reachable *only* through a runtime grant — whoever controls the name's DNS
  could repoint it at `169.254.169.254` or an RFC 1918 address afterwards;
- could no longer be revoked by the traffic watcher or given back through
  `POST /v1/allowlist/removals`;
- stopped counting against `max_grants` (32), so the cap reset every time the
  overlay was emptied;
- became permanent, in a file that outlives the cage.

A runtime grant now stays a runtime grant until it expires, is revoked, or the
operator promotes it.

### What survives what

The overlay (`grants.yaml`) is the egress's own persistence: it reloads it at
startup and re-publishes the DNS list.

| Event | Un-promoted runtime grant |
| :-- | :-- |
| Egress or cage restart, host reboot | Kept. The egress reloads the overlay. |
| `agentcage cage update` (rebuild in place) | Kept. The overlay is in the cage's data directory (`~/.local/share/agentcage/<name>/grants/`; inside the guest on the vm backend), which an update does not touch. |
| `agentcage cage destroy` | Left on disk with the rest of the data directory, but not used again: creating a cage with the same name removes the leftover overlay. On the vm backend it is deleted with the guest. |
| Recreating the cage (`destroy` then `create`) | Gone. Promote what should outlive the cage, or add it to `cage.yaml`. |

## Trade-offs

**An expired *baseline* entry stays resolvable until the next reconcile.** Only
entries from `agentcage domain add --expires-in` are affected (decider TTLs are
swept by the egress itself every 30 seconds, which re-publishes on expiry). The L7 inspector
blocks an expired domain immediately and unconditionally, so the window is
cosmetic — DNS resolution is not egress. This is already the behavior between
watcher ticks today; it just widens from ≤1 s to "until the operator runs a
command".

**Runtime grants are not in `cage.yaml`.** `domain list` reads the overlay and
shows them marked `[runtime grant]`, apart from the baseline, so the operator
sees what the cage can reach; the file on disk holds only what the operator
wrote or promoted. A cage whose decider issues permanent grants can therefore
reach `max_grants` (32) and get `409` until the operator promotes or revokes
some. That is the cap working as intended.

**The cage can trigger supervisor work.** A grant causes a re-render. This is
bounded by the policy API's existing per-cage rate limit (1 rps, burst 5) and
by `max_grants` (32), so the amplification ceiling is a few file writes.

## What this removed

- The per-cage `<name>-grants.service` systemd user unit.
- The `io.agentcage.<name>.grants.plist` launchd agent.
- Every backend's install, enable, stop and uninstall step for them.
- The host's `grants watch` polling loop (`--once` survives as `grants sync`,
  which now only prunes).

Net: one fewer long-lived process per cage, no per-OS service supervision in
the feature's correctness path, and no `PATH`/`limactl`/GUI-domain class of bug.
