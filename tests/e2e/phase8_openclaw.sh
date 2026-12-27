#!/usr/bin/env bash
# Phase 8: OpenClaw scaffold regression canary.
#
# Catches breakage in ghcr.io/openclaw/openclaw:latest. The openclaw image
# moves independently of agentcage; every recent minor has shipped at least
# one change that silently broke our scaffold (SSRF/HTTP_PROXY, tini/SIGUSR2,
# controlUi origins, matrix extension workspace deps, etc.). This phase runs
# the real `agentcage init --scaffold openclaw` → `cage create` flow and
# asserts each known regression class.
#
# Secret-injection verification uses real external echo services
# (httpbin.org, postman-echo.com) via the cage's egress proxy — no mock server.
source "$(dirname "$0")/lib.sh"
preflight_check "$AGENTCAGE" podman curl jq
phase_header 8 "OpenClaw Scaffold Regression Canary"

CAGE="e2e-openclaw"
PORT=$((E2E_PORT_BASE + 100))
BASE="http://127.0.0.1:$PORT"
SENTINEL="e2e-sk-REAL-DEADBEEF"
GATEWAY_PW="e2e-pw"
BASE_IMAGE="ghcr.io/openclaw/openclaw:latest"

# ── pre-run image identity ──────────────────────────────────────────
# Log the base image digest up front so failure triage knows which
# openclaw build ran. If this fails, the image wasn't pulled at all
# and cage create is about to fail loudly.
if podman image exists "$BASE_IMAGE" 2>/dev/null; then
  echo "openclaw base image:"
  podman image inspect "$BASE_IMAGE" \
    --format '  {{.Id}}  {{index .RepoTags 0}}  created={{.Created}}' \
    2>/dev/null || true
else
  echo "openclaw base image not present locally; cage create will pull it"
fi

# Clean any stale cage
destroy_cage_with_volumes "$CAGE" "${CAGE}-workspace" "${CAGE}-state"

# Cleanup trap — fires on normal exit AND on abort (failing assertion,
# CTRL-C). `destroy_cage` in the lib.sh trap doesn't clean named volumes,
# so we install our own trap that does.
trap 'destroy_cage_with_volumes '"$CAGE"' '"${CAGE}-workspace"' '"${CAGE}-state" EXIT

# ── setup: render real scaffold, patch for CI, create cage ──────────
TMPDIR=$(mktemp -d "/tmp/e2e-openclaw-XXXXXX")
cd "$TMPDIR"

echo "Rendering openclaw scaffold..."
# `agentcage init --scaffold openclaw` exercises the real scaffold
# templating pipeline — the same code path users hit. Past regressions
# have landed in the template, so we render it fresh here rather than
# hand-crafting a YAML.
if ! "$AGENTCAGE" init "$CAGE" --scaffold openclaw --port "$PORT" --output cage.yaml --force >/dev/null 2>&1; then
  e2e_fail "8.0" "scaffold init" "agentcage init --scaffold openclaw failed"
  print_results; exit 1
fi

# Patch the rendered cage.yaml for CI resource limits AND for the
# echo-service secret-injection shape. Only test-specific tweaks:
#   - memory 4g / cpus 2.0: GHA ubuntu-24.04 only has 7 GiB total RAM
#   - timeout_start_sec 300: openclaw gateway boot + ghcr pull headroom
#   - allow httpbin.org + postman-echo.com: needed by 8.8b/8.8c
#   - inject_to: httpbin.org (not anthropic.com) so substitution can be
#     observed via a real echo service
sed -i \
  -e 's|^  memory: .*|  memory: "4g"|' \
  -e 's|^  cpus: .*|  cpus: "2.0"|' \
  -e 's|^  timeout_start_sec: .*|  timeout_start_sec: 300|' \
  -e 's|      - anthropic.com$|      - httpbin.org|' \
  cage.yaml

# Add the echo services to domains.allow, as the first entries of the
# block (right after the `allow:` line that follows `domains:`).
#
# Force the plaintext podman secret store. CI has no usable systemd-creds,
# and on a dev host WHERE systemd-creds IS available `auto` would pick it —
# but only secret_injection entries get a decrypt ExecStartPre (on the
# egress unit); the cage's podman_secrets (OPENCLAW_GATEWAY_PASSWORD) have
# no materialization step, so the cage unit's Secret= reference fails with
# "no such secret" and create aborts. Explicit `backend: plaintext` makes
# `-s` writes land directly in the podman store on both host classes;
# either way this is test-only plumbing, not the encryption-at-rest path.
# An existing top-level `secrets:` block gets the two keys as its first
# entries; without one, a block is appended.
if ! awk '
  { print }
  !allow_done && after_domains && /^[[:space:]]*allow:[[:space:]]*$/ {
    print "    - httpbin.org"
    print "    - postman-echo.com"
    allow_done = 1
  }
  !secrets_done && /^secrets:[ \t]*$/ {
    print "  backend: plaintext"
    print "  allow_plaintext: true"
    secrets_done = 1
  }
  { after_domains = ($0 ~ /^[[:space:]]*domains:[[:space:]]*$/) }
  END {
    if (!allow_done) exit 1
    if (!secrets_done) {
      print ""
      print "secrets:"
      print "  backend: plaintext"
      print "  allow_plaintext: true"
    }
  }
' cage.yaml > cage.yaml.new; then
  e2e_fail "8.0" "scaffold patch" "could not find domains.allow in cage.yaml"
  print_results; exit 1
fi
mv cage.yaml.new cage.yaml

echo "Creating cage (scaffold build may take several minutes cold)..."
# Secrets are passed via -s KEY=VALUE so cage create can install them
# atomically alongside the cage; `agentcage secret set` requires the
# cage to exist, which would be a chicken-and-egg problem here.
e2e_timer_start
CREATE_LOG=$(e2e_mktemp phase8-create .log)
if ! "$AGENTCAGE" cage create -c cage.yaml \
     -s "OPENCLAW_GATEWAY_PASSWORD=$GATEWAY_PW" \
     -s "ANTHROPIC_API_KEY=$SENTINEL" >"$CREATE_LOG" 2>&1; then
  e2e_fail "8.0" "cage create" "agentcage cage create failed"
  echo "        ── cage create output (last 60 lines) ──" >&2
  tail -60 "$CREATE_LOG" | sed 's/^/          /' >&2
  echo "        ── end cage create output ──" >&2
  dump_cage_diagnostics "$CAGE" "8.0 create failure"
  print_results; exit 1
fi

echo "Waiting for gateway readiness (budget 300s)..."
e2e_timer_start
if ! wait_ready "$BASE" 300; then
  e2e_fail "8.0" "gateway readiness" "did not become ready within 300s"
  dump_cage_diagnostics "$CAGE" "8.0 readiness failure"
  print_results; exit 1
fi

# The gateway's PID inside the cage: the child of entrypoint.sh, which is
# tini's child. Not looked up by name, because upstream keeps changing it:
# "openclaw", then "openclaw-gateway", and since the 2026-12 images the
# plain `node openclaw.mjs gateway ...`. A name pattern also matches CLI
# calls (`openclaw health` is titled "openclaw"), and signalling one of
# those looks like a gateway that ignores the signal.
gateway_pid() {
  podman exec "${CAGE}-cage" sh -c \
    'shell=$(pgrep -o -P 1 -f entrypoint.sh) && pgrep -o -P "$shell"' 2>/dev/null || true
}

# ── Assertions ──────────────────────────────────────────────────────

# 8.1: gateway serves the OpenClaw Control UI unauthenticated.
# Past assumption was 401/403; openclaw actually returns 200 with the
# login HTML on GET / (authentication is per-API-endpoint, not page-level).
# The signal we care about: something identifiable as openclaw is serving
# on this port — not a stray reverse-proxy error page.
#
# We retry within a 30s window rather than firing a single curl because
# openclaw 2026.5+ gateway boot is non-monotonic: the upstream wait_ready
# loop above exits on the first HTTP 200, but openclaw can then internally
# restart its server one or more times during init before settling. A
# single curl here can catch the gap and time out (curl: (28) Operation
# timed out). The recovery idiom mirrors 8.4 below, which already waits
# for the gateway after a SIGUSR2 restart.
#
# The match is a bash substring test rather than `echo "$body" | grep -q`.
# lib.sh sets `pipefail`, and the gateway's HTML is large: when grep -q
# finds the string early it exits at once, leaving echo writing into a
# closed pipe. echo then dies with SIGPIPE (141), pipefail reports 141
# for the whole pipeline, and the `if` takes the false branch *even
# though the string was there* -- reporting "expected 'OpenClaw Control'
# within 30s" against a body that contains it, after only ~60ms. Whether
# grep wins that race depends on scheduling, which is why this failed
# intermittently on master rather than always. `[[ ]]` spawns no process
# and has no pipe, so the race cannot occur.
e2e_timer_start
# Match with a pure-bash substring test rather than `echo ... | grep -q`:
# under `pipefail` (set in lib.sh) `grep -q` exits the instant it matches,
# closing the pipe while `echo` is still writing the page. `echo` then
# takes EPIPE/SIGPIPE, the pipeline reports 141, and a SUCCESSFUL match
# is reported as a failure.
body=""
for _ in $(seq 1 15); do
  body=$(curl -sS --max-time 5 "$BASE/" 2>&1 || true)
  [[ "$body" == *"OpenClaw Control"* ]] && break
  sleep 2
done
if [[ "$body" == *"OpenClaw Control"* ]]; then
  e2e_pass "8.1" "gateway serves OpenClaw Control UI"
else
  e2e_fail "8.1" "gateway serves OpenClaw Control UI" \
    "expected 'OpenClaw Control' in response within 30s; last got: $(head -3 <<<"$body")"
fi

# 8.2: openclaw health OK via exec alias. Proves exec_aliases wiring
# + openclaw internal health. If tini weren't PID 1, the SIGUSR2 restart
# would have killed the container before 8.2 runs; reaching here at all
# is a soft witness for tini working.
# openclaw health's output is "Agents: main (default)\nHeartbeat..."
# rather than "ok"; grep for "Agents:" as the reliable indicator.
# --as-root: since openclaw 2.0 (v2026.8+) the CLI reads openclaw.json
# and the SQLite session store directly instead of asking the gateway
# over the socket; those files are owned by the gateway's user (root in
# this cage), so the default uid-1000 exec session gets EACCES.
assert_output_contains "8.2" "openclaw health via exec alias" "Agents:" \
  "$AGENTCAGE" cage exec --as-root "$CAGE" -- openclaw health

# 8.3: tini is PID 1
e2e_timer_start
pid1_comm=$(podman exec "${CAGE}-cage" cat /proc/1/comm 2>/dev/null | tr -d '\n\r ')
if [ "$pid1_comm" = "tini" ]; then
  e2e_pass "8.3" "tini is PID 1"
else
  e2e_fail "8.3" "tini is PID 1" "expected 'tini', got '$pid1_comm'"
fi

# 8.4: self-restart on SIGUSR2 (log-line witness + readiness probe).
# Openclaw 2026.5+ runs as a single process and handles the restart
# signal with an in-process restart in containers (deliberate — keeps
# PID 1 alive). The PID never changes; the gateway tears down its server,
# reinitializes, and starts listening again.
#
# The restart signal is SIGUSR2, NOT SIGUSR1. Upstream openclaw commit
# fe318b3 "fix: preserve Node debugger attachment on SIGUSR1" (2026-09-20,
# first shipped in the 2026.9.6 image) moved it: Node reserves SIGUSR1 for
# its own inspector, so openclaw now restarts on SIGUSR2 and leaves
# SIGUSR1 to the debugger. Sending SIGUSR1 is not merely ignored — Node
# attaches the V8 inspector and the gateway never restarts, which is
# exactly how this canary failed when 2026.9.6 shipped.
#
# We witness the restart via three things that must all hold: openclaw
# logs "received SIGUSR2; restarting" (proves the signal landed AND the
# restart was authorized — see isRestartEnabled in commands.flags),
# the gateway becomes ready again on the same port, and its PID is still
# the same. commands.restart
# still gates that authorization and still defaults to true unless the
# config explicitly sets it false, so no scaffold change is needed.
e2e_timer_start
OPENCLAW_PID=$(gateway_pid)
if [ -z "$OPENCLAW_PID" ]; then
  e2e_fail "8.4" "self-restart SIGUSR2" "could not find the gateway process before the signal"
else
  # Capture the current log size so we only inspect lines emitted after
  # the signal. Avoids matching a "received SIGUSR2" from an earlier
  # restart in the same container.
  LOG_BEFORE=$(podman logs "${CAGE}-cage" 2>&1 | wc -l | tr -d ' ')
  podman exec "${CAGE}-cage" kill -USR2 "$OPENCLAW_PID" 2>/dev/null || true
  RESTART_LOGGED=""
  # 60s, not 30s: upstream RESTART_COOLDOWN_MS is 30_000ms. It is skipped
  # for a process's first restart, but if anything during gateway boot
  # already emitted one, ours is deferred by up to 30s. This widens the
  # window only — absence of the line is still a hard failure.
  for _ in $(seq 1 60); do
    sleep 1
    # Capture first, then match: piping straight into `grep -q` lets grep
    # exit on the first match and SIGPIPE `tail`/`podman logs`, which
    # `pipefail` would turn into a spurious miss on a large log.
    LOG_SINCE=$(podman logs "${CAGE}-cage" 2>&1 | tail -n "+$((LOG_BEFORE + 1))" || true)
    if [[ "$LOG_SINCE" == *"received SIGUSR2; restarting"* ]]; then
      RESTART_LOGGED=yes
      break
    fi
  done
  if [ -z "$RESTART_LOGGED" ]; then
    e2e_fail "8.4" "self-restart SIGUSR2" \
      "openclaw did not log 'received SIGUSR2; restarting' within 60s (signal lost, commands.restart=false, or upstream moved the restart signal again)"
  elif ! wait_ready "$BASE/" 60; then
    e2e_fail "8.4" "self-restart SIGUSR2" "gateway did not recover after in-process restart"
  elif [ "$(gateway_pid)" != "$OPENCLAW_PID" ]; then
    e2e_fail "8.4" "self-restart SIGUSR2" \
      "gateway PID changed from $OPENCLAW_PID to '$(gateway_pid)': it exited instead of restarting in-process"
  else
    e2e_pass "8.4" "self-restart SIGUSR2 (in-process; PID $OPENCLAW_PID held)"
  fi
fi

# 8.5: openclaw.json has SSRF opt-out (guards #71)
e2e_timer_start
if podman exec "${CAGE}-cage" cat /home/node/.openclaw/openclaw.json 2>/dev/null \
   | jq -e '.browser.ssrfPolicy.dangerouslyAllowPrivateNetwork == true' >/dev/null 2>&1; then
  e2e_pass "8.5" "openclaw.json SSRF opt-out (#71)"
else
  e2e_fail "8.5" "openclaw.json SSRF opt-out (#71)" \
    "browser.ssrfPolicy.dangerouslyAllowPrivateNetwork is not true"
fi

# 8.6: controlUi.allowedOrigins includes gateway URL (guards df9fc30)
e2e_timer_start
allowed=$(podman exec "${CAGE}-cage" cat /home/node/.openclaw/openclaw.json 2>/dev/null \
          | jq -r '.gateway.controlUi.allowedOrigins // [] | join(" ")' 2>/dev/null)
if echo "$allowed" | grep -q "http://127.0.0.1:$PORT" \
   && echo "$allowed" | grep -q "http://localhost:$PORT"; then
  e2e_pass "8.6" "controlUi.allowedOrigins includes gateway URL"
else
  e2e_fail "8.6" "controlUi.allowedOrigins includes gateway URL" \
    "missing one of http://127.0.0.1:$PORT or http://localhost:$PORT (got: $allowed)"
fi

# 8.6b: gateway.trustedProxies is ABSENT. openclaw 2.0 (v2026.8+) rejects
# inbound flows from a declared trusted proxy unless the forwarded chain
# resolves to a real non-loopback client — which the egress reverse relay
# can never produce (pasta rewrites the source). If someone reintroduces
# trustedProxies in the entrypoint, every host->UI request 403s with
# proxy_attribution_required; 8.1 would catch the symptom, this catches
# the cause.
e2e_timer_start
if podman exec "${CAGE}-cage" cat /home/node/.openclaw/openclaw.json 2>/dev/null \
   | jq -e '.gateway | has("trustedProxies") | not' >/dev/null 2>&1; then
  e2e_pass "8.6b" "gateway.trustedProxies absent (2.0 proxy attribution)"
else
  e2e_fail "8.6b" "gateway.trustedProxies absent (2.0 proxy attribution)" \
    "openclaw.json declares gateway.trustedProxies; inbound UI traffic will fail proxy_attribution_required on openclaw >= 2026.8"
fi

# 8.7: matrix extension workspace workaround present (guards fda1ca6)
e2e_timer_start
if podman exec "${CAGE}-cage" sh -c 'test -L /app/node_modules/openclaw && test -s /app/node_modules/openclaw/package.json' 2>/dev/null; then
  e2e_pass "8.7" "matrix extension symlink + resolvable package.json"
else
  e2e_fail "8.7" "matrix extension symlink + resolvable package.json" \
    "/app/node_modules/openclaw symlink missing or target package.json unreadable"
fi

# 8.8a: cage env has a literal entropic placeholder (not the real sentinel).
# The scaffold generates agentcage:secret:ANTHROPIC_API_KEY:<32hex> at render
# time, so the exact token differs per cage — assert the format, not a fixed
# literal.
e2e_timer_start
actual=$(podman exec "${CAGE}-cage" printenv ANTHROPIC_API_KEY 2>/dev/null || echo 'not set')
if echo "$actual" | grep -Eq '^agentcage:secret:ANTHROPIC_API_KEY:[0-9a-f]{32}$'; then
  e2e_pass "8.8a" "cage env has literal entropic placeholder"
else
  e2e_fail "8.8a" "cage env has literal entropic placeholder" \
    "expected agentcage:secret:ANTHROPIC_API_KEY:<32hex>, got: $actual"
fi

# 8.8b: proxy records an injection attempt on the injected domain.
# Follows phase 3's pattern: we assert the PROXY LOGS `secrets_injected`
# for the flow, not that the upstream service actually echoed a modified
# value. Public echo services (httpbin.org, postman-echo.com) cannot be
# a reliable on-wire witness because some CDNs strip/mask Authorization
# at the edge. The audit-log signal is what catches the regression class
# we care about: "proxy stopped attempting injection on configured
# domains."
e2e_timer_start
# Trigger a fresh flow to httpbin.org with the placeholder. The cage env
# already holds the generated token — expand $ANTHROPIC_API_KEY in-cage.
"$AGENTCAGE" cage exec "$CAGE" -- sh -c \
  'curl --retry 3 --retry-delay 5 -sS -o /dev/null -x "$HTTPS_PROXY" \
    --max-time 15 \
    -H "Authorization: Bearer $ANTHROPIC_API_KEY" \
    https://httpbin.org/headers' >/dev/null 2>&1 || true
# The audit log lags the wire by ~1s; poll with a modest deadline.
FOUND=false
for _ in $(seq 1 10); do
  sleep 1
  if "$AGENTCAGE" cage audit "$CAGE" --json-lines -n 30 2>/dev/null \
     | grep httpbin.org | grep -q '"secrets_injected":\s*\[\s*"ANTHROPIC_API_KEY"\s*\]'; then
    FOUND=true
    break
  fi
done
if [ "$FOUND" = true ]; then
  e2e_pass "8.8b" "proxy logs secrets_injected on injected domain"
else
  e2e_fail "8.8b" "proxy logs secrets_injected on injected domain" \
    "no 'secrets_injected: [ANTHROPIC_API_KEY]' entry for httpbin.org in audit log"
fi

# 8.8c: injection is domain-scoped — postman-echo.com is allowlisted
# but NOT in inject_to. The proxy must NOT log secrets_injected for
# that flow; the placeholder passes through to upstream verbatim.
e2e_timer_start
"$AGENTCAGE" cage exec "$CAGE" -- sh -c \
  'curl --retry 3 --retry-delay 5 -sS -o /dev/null -x "$HTTPS_PROXY" \
    --max-time 15 \
    -H "Authorization: Bearer $ANTHROPIC_API_KEY" \
    https://postman-echo.com/headers' >/dev/null 2>&1 || true
LEAKED=false
for _ in $(seq 1 10); do
  sleep 1
  if "$AGENTCAGE" cage audit "$CAGE" --json-lines -n 30 2>/dev/null \
     | grep postman-echo.com | grep -q '"secrets_injected":\s*\[\s*"ANTHROPIC_API_KEY"\s*\]'; then
    LEAKED=true
    break
  fi
done
if [ "$LEAKED" = false ]; then
  e2e_pass "8.8c" "injection is domain-scoped (no secrets_injected on postman-echo)"
else
  e2e_fail "8.8c" "injection is domain-scoped (no secrets_injected on postman-echo)" \
    "ANTHROPIC_API_KEY injection leaked to postman-echo.com (not in inject_to list)"
fi

# 8.9: domain allowlist blocks unlisted host
e2e_timer_start
code=$("$AGENTCAGE" cage exec "$CAGE" -- sh -c \
  'curl -sx "$HTTPS_PROXY" -o /dev/null -w "%{http_code}" \
    --max-time 10 https://forbidden.example.com' 2>/dev/null || echo "000")
if [ "$code" = "403" ] || [ "$code" = "502" ]; then
  e2e_pass "8.9" "domain allowlist blocks unlisted host (HTTP $code)"
else
  e2e_fail "8.9" "domain allowlist blocks unlisted host" "expected 403/502, got $code"
fi

# 8.10: nested podman smoke (probe-then-skip).
# The cage runs as root inside its userns (so podman inside reports
# `Rootless=false`), but the OUTER podman is rootless on the host.
# GHA ubuntu-24.04 may not allow the full nested stack; skip if
# `podman ps` doesn't work inside, fail hard if it works but `run`
# doesn't (the regression case we're guarding).
e2e_timer_start
if ! "$AGENTCAGE" cage exec "$CAGE" -- podman ps >/dev/null 2>&1; then
  e2e_skip "8.10" "nested podman smoke" "nested podman not usable in this environment"
else
  # Capture combined output so a failure shows the actual podman error
  # instead of swallowing it. `|| true` keeps a non-zero `podman run`
  # from aborting the script under `set -e`.
  np_out=$("$AGENTCAGE" cage exec "$CAGE" -- \
    podman run --rm docker.io/library/busybox echo ok 2>&1) || true
  if printf '%s\n' "$np_out" | grep -q '^ok$'; then
    e2e_pass "8.10" "nested podman smoke (busybox)"
  else
    echo "--- 8.10 podman run output ---"
    printf '%s\n' "$np_out"
    # The proxy audit log shows any host the cage's domain inspector
    # blocked during the pull (a common failure mode for nested podman).
    echo "--- 8.10 proxy audit (last 20) ---"
    "$AGENTCAGE" cage audit "$CAGE" --json-lines -n 20 2>/dev/null || true
    echo "--- end 8.10 output ---"
    e2e_fail "8.10" "nested podman smoke (busybox)" \
      "podman run inside cage failed (see podman output / proxy audit above)"
  fi
fi

# 8.11: a killed gateway comes back without waiting out its owner lease.
# openclaw records its state-directory owner as "pid P on host H" and
# reclaims that lease at start only when H is this host and P is gone.
# The cage's hostname used to be the container ID — a new one on every
# start — so after a SIGKILL (or a stop that ran past podman's stop
# timeout) the new gateway saw a lease from a "different host" and
# refused to start until it expired: five minutes of crash-looping,
# renewed every 30s, so a 120s budget only passes when the lease is
# reclaimed. The cage hostname is now the cage name.
e2e_timer_start
cage_hostname=$(podman exec "${CAGE}-cage" cat /proc/sys/kernel/hostname 2>/dev/null || true)
OPENCLAW_PID=$(gateway_pid)
if [ "$cage_hostname" != "$CAGE" ]; then
  e2e_fail "8.11" "gateway restarts cleanly after SIGKILL" \
    "cage hostname is '$cage_hostname', expected the cage name '$CAGE'"
elif [ -z "$OPENCLAW_PID" ]; then
  e2e_fail "8.11" "gateway restarts cleanly after SIGKILL" \
    "could not find the gateway process before the signal"
else
  KILL_SINCE=$(date '+%Y-%m-%d %H:%M:%S')
  # tini forwards nothing for SIGKILL; killing the gateway ends the
  # container non-zero and the unit's Restart=on-failure brings it back.
  # The unit's container is a new one each time, so its ID witnesses the
  # restart: a gateway that was never killed is "ready" as well.
  KILL_ID=$(podman inspect --format '{{.Id}}' "${CAGE}-cage" 2>/dev/null || true)
  podman exec "${CAGE}-cage" kill -KILL "$OPENCLAW_PID" 2>/dev/null || true
  # Wait for the old gateway to stop answering before polling for the
  # new one, so a probe that lands before the kill does not pass.
  for _ in $(seq 1 20); do
    curl -sf --max-time 2 "$BASE/" >/dev/null 2>&1 || break
    sleep 1
  done
  if wait_ready "$BASE/" 120; then
    if [ "$(podman inspect --format '{{.Id}}' "${CAGE}-cage" 2>/dev/null)" = "$KILL_ID" ]; then
      e2e_fail "8.11" "gateway restarts cleanly after SIGKILL" \
        "the container is still the one from before the kill"
    else
      e2e_pass "8.11" "gateway restarts cleanly after SIGKILL (owner lease reclaimed)"
    fi
  else
    lease_log=$(journalctl --user -u "${CAGE}-cage" --since "$KILL_SINCE" --no-pager 2>/dev/null \
      | grep -c 'owner lease is still active' || true)
    e2e_fail "8.11" "gateway restarts cleanly after SIGKILL" \
      "gateway not ready within 120s of the kill ($lease_log 'owner lease is still active' start failures)"
    dump_cage_diagnostics "$CAGE" "8.11 restart failure"
  fi
fi

# Trap handles teardown
print_results
