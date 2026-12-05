#!/usr/bin/env bash
# scripts/modes-smoke.sh
set -u
umask 077
cd "$(dirname "$0")/.."
SRV=./target/debug/vegvisir-server
CLI=./target/debug/vegvisir-client
[ -x "$SRV" ] && [ -x "$CLI" ] || { echo "build first: cargo build --workspace"; exit 1; }

T=$(mktemp -d)
PIDS=()
cleanup() {
  for p in "${PIDS[@]}"; do kill "$p" 2>/dev/null; done
  wait 2>/dev/null
  rm -rf "$T"
}
trap cleanup EXIT

fail=0
ok()  { echo "ok:   $1"; }
bad() { echo "FAIL: $1"; fail=1; }
expect() { local msg=$1; shift; if "$@" >/dev/null 2>&1; then ok "$msg"; else bad "$msg"; fi; }
wait_port() {
  for _ in $(seq 1 100); do
    (exec 3<>"/dev/tcp/127.0.0.1/$1") 2>/dev/null && return 0
    sleep 0.1
  done
  return 1
}
denied_count() { grep -c 'destination denied' "$1"; }

TP=18443; DP=18444
TC=11080; DC=11081; XC=11082

for m in tor direct; do
  port=$TP; [ "$m" = direct ] && port=$DP
  "$SRV" --dir "$T/$m" init --host 127.0.0.1 --port "$port" >/dev/null || { echo "init failed for $m"; exit 1; }
  "$SRV" --dir "$T/$m" add-client me --out "$T/$m/me.vegvisir" >/dev/null || { echo "add-client failed for $m"; exit 1; }
  "$SRV" --dir "$T/$m" run --listen "127.0.0.1:$port" --exit "$m" 2>"$T/$m.log" &
  PIDS+=($!)
done

expect "tor instance is listening"    wait_port "$TP"
expect "direct instance is listening" wait_port "$DP"
expect "tor instance logs exit Tor"       grep -q 'exit Tor' "$T/tor.log"
expect "direct instance logs exit Direct" grep -q 'exit Direct' "$T/direct.log"
expect "direct instance warns about no anonymity" grep -q 'no anonymity' "$T/direct.log"
expect "tor instance has no direct warning" bash -c "! grep -q 'no anonymity' '$T/tor.log'"
expect "profiles point at different ports" bash -c "! cmp -s '$T/tor/me.vegvisir' '$T/direct/me.vegvisir'"

"$CLI" --profile "$T/tor/me.vegvisir" connect --listen "127.0.0.1:$TC" 2>"$T/c-tor.log" &
PIDS+=($!)
"$CLI" --profile "$T/direct/me.vegvisir" connect --listen "127.0.0.1:$DC" 2>"$T/c-direct.log" &
PIDS+=($!)
expect "tor client is listening"    wait_port "$TC"
expect "direct client is listening" wait_port "$DC"

for pair in "tor:$TC" "direct:$DC"; do
  m=${pair%%:*}; cp=${pair##*:}
  before=$(denied_count "$T/$m.log")
  if curl -s --max-time 10 --socks5-hostname "127.0.0.1:$cp" http://127.0.0.1:22 >/dev/null 2>&1; then
    bad "$m: loopback destination must not succeed"
  else
    ok "$m: loopback destination refused to the client"
  fi
  sleep 0.5
  after=$(denied_count "$T/$m.log")
  if [ "$after" -gt "$before" ]; then ok "$m: server logged 'destination denied'"; else bad "$m: server did not log 'destination denied'"; fi
done

sed "s/:$TP\b/:$DP/" "$T/tor/me.vegvisir" >"$T/cross.vegvisir"
if cmp -s "$T/tor/me.vegvisir" "$T/cross.vegvisir"; then
  bad "could not build the cross-instance profile (profile format differs from expected)"
else
  "$CLI" --profile "$T/cross.vegvisir" connect --listen "127.0.0.1:$XC" 2>"$T/c-cross.log" &
  PIDS+=($!)
  wait_port "$XC"
  before=$(denied_count "$T/direct.log")
  curl -s --max-time 10 --socks5-hostname "127.0.0.1:$XC" http://127.0.0.1:22 >/dev/null 2>&1
  sleep 0.5
  after=$(denied_count "$T/direct.log")
  if [ "$before" = "$after" ]; then
    ok "tor profile is not accepted by the direct instance"
  else
    bad "direct instance processed a request from a tor profile"
  fi
fi

if [ "$fail" = 0 ]; then echo "all checks passed"; else exit 1; fi
