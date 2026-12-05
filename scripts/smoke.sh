#!/usr/bin/env bash
# Offline check of the server and client commands. Needs no Tor, root or network.
set -euo pipefail
cd "$(dirname "$0")/.."

cargo build -q -p vegvisir-server -p vegvisir-client
S=target/debug/vegvisir-server
C=target/debug/vegvisir-client
T=$(mktemp -d)
trap 'rm -rf "$T"' EXIT
export XDG_CONFIG_HOME="$T/config"
unset SUDO_USER

ok()   { echo "ok:   $1"; }
fail() { echo "FAIL: $1"; exit 1; }
quiet() { "$@" >/dev/null 2>&1; }

$S --dir "$T/srv" init --host 127.0.0.1 --port 8443 >/dev/null || fail "init"
ok "init"
[ "$(stat -c %a "$T/srv/key.pem")" = 600 ] || fail "key.pem must be mode 600"
ok "key.pem is mode 600"
quiet $S --dir "$T/srv" init --host 127.0.0.1 && fail "second init must refuse" || ok "second init refused"

$S --dir "$T/srv" add-client alice --out "$T/alice.vegvisir" >/dev/null || fail "add alice"
$S --dir "$T/srv" add-client bob   --out "$T/bob.vegvisir"   >/dev/null || fail "add bob"
ok "two clients created"
[ "$(stat -c %a "$T/alice.vegvisir")" = 600 ] || fail "profile must be mode 600"
ok "profile is mode 600"
quiet $S --dir "$T/srv" add-client alice --out "$T/x.vegvisir" && fail "duplicate name must fail" || ok "duplicate name refused"
quiet $S --dir "$T/srv" add-client "bad name" --out "$T/y.vegvisir" && fail "bad name must fail" || ok "bad name refused"
LIST=$($S --dir "$T/srv" list)
[ "$(grep -c active <<<"$LIST")" = 2 ] || fail "list should show 2 active"
ok "list shows 2 active"

$S --dir "$T/srv" revoke alice >/dev/null || fail "revoke"
LIST=$($S --dir "$T/srv" list)
grep -q 'alice.*revoked' <<<"$LIST" || fail "alice should be revoked"
grep -q 'bob.*active'    <<<"$LIST" || fail "bob should stay active"
ok "revoke affects only alice"
quiet $S --dir "$T/srv" revoke nobody && fail "revoke unknown must fail" || ok "revoke unknown refused"

$C import "$T/bob.vegvisir" >/dev/null || fail "import"
[ "$(stat -c %a "$XDG_CONFIG_HOME/vegvisir/profile.vegvisir")" = 600 ] || fail "installed profile must be mode 600"
ok "import installs to the default path with mode 600"
quiet $C import "$T/bob.vegvisir" && fail "second import must refuse" || ok "second import refused"
$C import "$T/bob.vegvisir" --force >/dev/null || fail "import --force"
ok "import --force works"
INFO=$($C info)
grep -q '127.0.0.1:8443' <<<"$INFO" || fail "info should show the server"
ok "info shows the server"
quiet $C import "$T/srv/cert.pem" --force && fail "importing a non-profile must fail" || ok "non-profile rejected"

quiet timeout 30 $C test && fail "test must fail with no server running" || ok "test fails cleanly with no server"
if [ "$(id -u)" != 0 ]; then
  quiet $C up && fail "up must refuse without root" || ok "up refuses without root"
fi

echo "all checks passed"
