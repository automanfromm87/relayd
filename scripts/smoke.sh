#!/bin/sh
# End-to-end smoke test on the host with the real binaries and mTLS on
# both legs: echo targets (native and HTTP) + relayd
# (configs/local-tls.yaml) + the echo smoke client, the HTTP edge with
# curl, a service that registers itself, a user's device that signs in
# with a platform-signed token and the platform calling it for the user,
# its revocation on SIGHUP, a reload of routes and header rules, a
# bad-token check, a short benchmark, a metrics check and a graceful
# SIGTERM. Uses ports 8443, 9000, 9001, 9002 and 9090.
#
# Usage: ./scripts/smoke.sh [bench-duration]
set -eu

DURATION="${1:-5s}"
ROOT="$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)"
cd "$ROOT"
BIN="$ROOT/bin"
mkdir -p "$BIN"
go build -o "$BIN/relayd" ./cmd/apps/relayd
go build -o "$BIN/echo" ./cmd/apps/echo
[ -f certs/relayd.crt ] && [ -f certs/echo.crt ] && [ -f certs/issuer.key ] && [ -f certs/issuer.jwks.json ] ||
	./scripts/gen-certs.sh 7 >/dev/null

LOGS="$(mktemp -d)"
ECHO_PID=""
WEB_PID=""
REG_PID=""
DEV_PID=""
RELAYD_PID=""
cleanup() {
	[ -n "$REG_PID" ] && kill "$REG_PID" 2>/dev/null || true
	[ -n "$DEV_PID" ] && kill "$DEV_PID" 2>/dev/null || true
	[ -n "$RELAYD_PID" ] && kill "$RELAYD_PID" 2>/dev/null || true
	[ -n "$ECHO_PID" ] && kill "$ECHO_PID" 2>/dev/null || true
	[ -n "$WEB_PID" ] && kill "$WEB_PID" 2>/dev/null || true
}
trap cleanup EXIT INT TERM
fail() {
	echo "smoke: FAIL: $*" >&2
	echo "--- relayd log ---" >&2
	tail -n 40 "$LOGS/relayd.log" >&2 || true
	echo "--- echo log ---" >&2
	tail -n 20 "$LOGS/echo.log" >&2 || true
	exit 1
}

"$BIN/echo" -mode server -addr 127.0.0.1:9001 -token test-token \
	-tls-enabled -tls-cert certs/echo.crt -tls-key certs/echo.key -tls-ca certs/ca.crt >"$LOGS/echo.log" 2>&1 &
ECHO_PID=$!
"$BIN/echo" -mode http-server -addr 127.0.0.1:9002 -token test-token \
	-tls-enabled -tls-cert certs/echo.crt -tls-key certs/echo.key -tls-ca certs/ca.crt >"$LOGS/web.log" 2>&1 &
WEB_PID=$!
# A copy, edited by the reload check; relative paths stay relative to $ROOT.
cp configs/local-tls.yaml "$LOGS/relayd.yaml"
RELAYD_ECHO_TARGET_TOKEN=test-token "$BIN/relayd" -config "$LOGS/relayd.yaml" >"$LOGS/relayd.log" 2>&1 &
RELAYD_PID=$!

i=0
until curl -sf http://127.0.0.1:9090/readyz >/dev/null 2>&1; do
	i=$((i + 1))
	[ "$i" -gt 50 ] && fail "relayd did not become ready"
	sleep 0.1
done
echo "smoke: relayd ready (logs in $LOGS)"

CLIENT="-relay-addr 127.0.0.1:9000 -token test-token -tls-enabled -tls-ca certs/ca.crt \
	-tls-cert certs/echo-client.crt -tls-key certs/echo-client.key -tls-server-name relayd"
# shellcheck disable=SC2086
"$BIN/echo" -mode client $CLIENT || fail "smoke client"
# shellcheck disable=SC2086
"$BIN/echo" -mode client -bad-token $CLIENT || fail "bad-token check"
# shellcheck disable=SC2086
"$BIN/echo" -mode bench -conns 4 -streams 16 -size 512 -duration "$DURATION" $CLIENT || fail "bench"

# The HTTP edge: plain HTTP clients, configuration only.
edge() { curl -sS --cacert certs/ca.crt -H "Authorization: Bearer test-token" "$@"; }
out=$(edge -H 'Content-Type: application/json' -d '{"hello":"smoke"}' https://127.0.0.1:8443/echo) || fail "http edge echo"
[ "$out" = '{"hello":"smoke"}' ] || fail "http edge echo: got $out"
echo "SMOKE: http edge -> http target echoed"
n=$(edge -N -d '{"count":3,"interval_ms":50}' https://127.0.0.1:8443/stream | grep -c '^data: ') || fail "http edge stream"
[ "$n" = 3 ] || fail "http edge stream: $n events, want 3"
echo "SMOKE: http edge -> http target streamed $n server-sent events"
out=$(edge -d 'native hello' https://127.0.0.1:8443/native/echo) || fail "http edge native"
[ "$out" = 'native hello' ] || fail "http edge native: got $out"
echo "SMOKE: http edge -> native target echoed"
code=$(curl -s -o /dev/null -w '%{http_code}' --cacert certs/ca.crt -d x https://127.0.0.1:8443/echo)
[ "$code" = 401 ] || fail "http edge without a token: $code, want 401"
proto=$(edge -o /dev/null -w '%{http_version}' --http2 -d '{}' https://127.0.0.1:8443/echo) || fail "http/2"
[ "$proto" = 2 ] || fail "http edge protocol: $proto, want 2"
echo "SMOKE: http edge rejects a missing token, speaks HTTP/2"

# A service registers itself: relayd has no target entry for local-echo,
# only a rule that lets echo-client register local-* names.
waitlog() {
	i=0
	until grep -q "$1" "$LOGS/relayd.log"; do
		i=$((i + 1))
		[ "$i" -gt 50 ] && fail "no \"$1\" in the relayd log"
		sleep 0.1
	done
}
# shellcheck disable=SC2086
"$BIN/echo" -mode register -target local-echo $CLIENT >"$LOGS/register.log" 2>&1 &
REG_PID=$!
waitlog 'service registered'
# shellcheck disable=SC2086
"$BIN/echo" -mode client -target local-echo $CLIENT || fail "client -> registered service"
out=$(edge -d 'registered hello' https://127.0.0.1:8443/local/echo) || fail "http edge -> registered service"
[ "$out" = 'registered hello' ] || fail "http edge -> registered service: got $out"
echo "SMOKE: a service registered itself; native and HTTP clients reached it by name"
kill -TERM "$REG_PID"
wait "$REG_PID" || fail "the registered service did not stop cleanly"
REG_PID=""
waitlog 'service unregistered'
code=$(edge -o /dev/null -w '%{http_code}' -d x https://127.0.0.1:8443/local/echo)
[ "$code" = 503 ] || fail "a stopped service: $code, want 503"
echo "SMOKE: the stopped service unregistered itself: 503 target_unavailable"

# A user's own service. The device signs in with a short-lived token the
# platform signed (here echo -mode token, with the host-only
# certs/issuer.key) and no client certificate, and registers local-echo
# in its owner's namespace. The platform (echo-client, allowed to act for
# user:*) lists the owner's devices, then calls the one it picked, as the
# user. Other users need the owner's share.
DEVICE="-relay-addr 127.0.0.1:9000 -tls-enabled -tls-ca certs/ca.crt -tls-server-name relayd"
token() { "$BIN/echo" -mode token -key certs/issuer.key "$@"; }
expired=$(token -sub alice -device laptop -ttl -2m) || fail "sign an expired device token"
# shellcheck disable=SC2086
if out=$("$BIN/echo" -mode register -target local-echo -token "$expired" $DEVICE 2>&1); then
	fail "a device registered with an expired token"
fi
echo "$out" | grep -q unauthorized || fail "an expired device token: want unauthorized, got: $out"
tok=$(token -sub alice -device laptop -ttl 10m) || fail "sign a device token"
# shellcheck disable=SC2086
"$BIN/echo" -mode register -target local-echo -token "$tok" $DEVICE >"$LOGS/device.log" 2>&1 &
DEV_PID=$!
waitlog 'service registered.*owner=user:alice device=laptop'
# shellcheck disable=SC2086
out=$("$BIN/echo" -mode devices -act-as user:alice $CLIENT) || fail "list alice's devices"
[ "$out" = '{"owner":"user:alice","devices":[{"device":"laptop","services":["local-echo"]}]}' ] ||
	fail "alice's devices: got $out"
# shellcheck disable=SC2086
"$BIN/echo" -mode client -target local-echo -act-as user:alice -device laptop $CLIENT ||
	fail "platform -> alice's laptop"
echo "SMOKE: a device signed in with a platform token; the platform listed it and called it for user:alice"
# shellcheck disable=SC2086
if out=$("$BIN/echo" -mode client -target local-echo -act-as user:bob -owner user:alice -device laptop $CLIENT 2>&1); then
	fail "user:bob reached alice's device without a share"
fi
echo "$out" | grep -q forbidden || fail "user:bob -> alice's device: want forbidden, got: $out"
# shellcheck disable=SC2086
"$BIN/echo" -mode client -streams 1 -messages 1 -target local-echo -act-as user:bob -owner user:alice \
	-device laptop -share grant-1 $CLIENT >/dev/null || fail "user:bob -> alice's device with a share"
grep -q 'act_as=user:bob.*share=grant-1' "$LOGS/relayd.log" || fail "the share is not in the relayd log"
# shellcheck disable=SC2086
if out=$("$BIN/echo" -mode client -target local-echo -token "$tok" $DEVICE 2>&1); then
	fail "a device token opened a stream"
fi
echo "$out" | grep -q forbidden || fail "a device as a caller: want forbidden, got: $out"
code=$(edge -o /dev/null -w '%{http_code}' -d x https://127.0.0.1:8443/local/echo)
[ "$code" = 503 ] || fail "alice's local-echo answered as the global name: $code, want 503"
echo "SMOKE: another user needs alice's share; a device cannot call; alice's service is not a global name"
# Revoke the laptop on SIGHUP: the reload ends its session at once, and
# its token is refused from then on, so the device gives up.
awk '{ print } /^auth:$/ { print "  revoked: [{subject: \"user:alice\", device: laptop}]" }' \
	"$LOGS/relayd.yaml" >"$LOGS/relayd.yaml.new"
mv "$LOGS/relayd.yaml.new" "$LOGS/relayd.yaml"
kill -HUP "$RELAYD_PID"
waitlog 'credential revoked; closing the session'
if wait "$DEV_PID"; then
	fail "the revoked device kept registering"
fi
DEV_PID=""
grep -q unauthorized "$LOGS/device.log" || fail "the revoked device was not refused as unauthorized"
waitlog 'service unregistered.*owner=user:alice device=laptop'
# shellcheck disable=SC2086
out=$("$BIN/echo" -mode devices -act-as user:alice $CLIENT) || fail "list alice's devices"
[ "$out" = '{"owner":"user:alice","devices":[]}' ] || fail "alice's devices once revoked: got $out"
echo "SMOKE: SIGHUP revoked the device: its session ended at once, its token is refused, its listing is empty"

# SIGHUP reloads routes and HTTP target settings without a restart:
# /echo moves to /v2/echo, and the target's X-Echo-Caller stops crossing.
caller() { edge -D - -o /dev/null -d '{}' "$1" | tr -d '\r' | awk -F': ' 'tolower($1) == "x-echo-caller" { print $2 }'; }
[ "$(caller https://127.0.0.1:8443/echo)" = echo-client ] || fail "X-Echo-Caller before the reload"
sed -e 's#match: POST /echo,#match: POST /v2/echo,#' -e 's#headers: \[X-Echo-Caller\]#headers: []#' \
	"$LOGS/relayd.yaml" >"$LOGS/relayd.yaml.new"
mv "$LOGS/relayd.yaml.new" "$LOGS/relayd.yaml"
kill -HUP "$RELAYD_PID"
i=0
until grep -q 'http routes reloaded' "$LOGS/relayd.log" && grep -q 'http target settings reloaded' "$LOGS/relayd.log"; do
	i=$((i + 1))
	[ "$i" -gt 50 ] && fail "the routes and target settings were not reloaded on SIGHUP"
	sleep 0.1
done
out=$(edge -d '{"moved":true}' https://127.0.0.1:8443/v2/echo) || fail "reloaded route"
[ "$out" = '{"moved":true}' ] || fail "reloaded route: got $out"
code=$(edge -o /dev/null -w '%{http_code}' -d x https://127.0.0.1:8443/echo)
[ "$code" = 404 ] || fail "removed route: $code, want 404"
[ -z "$(caller https://127.0.0.1:8443/v2/echo)" ] || fail "X-Echo-Caller still crosses after the reload"
echo "SMOKE: SIGHUP moved a route and changed a header rule, with no restart"

curl -s http://127.0.0.1:9090/metrics | grep -q 'relayd_streams_total{target="echo",method="echo",result="ok"}' ||
	fail "metrics do not show completed streams"
curl -s http://127.0.0.1:9090/metrics | grep -q 'relayd_http_upstream_responses_total{target="web",code="200"}' ||
	fail "metrics do not show HTTP target responses"
curl -s http://127.0.0.1:9090/metrics | grep -q 'relayd_streams_total{target="local-echo",method="echo",result="ok"}' ||
	fail "metrics do not show streams to the registered service"
curl -s http://127.0.0.1:9090/metrics | grep -q 'relayd_target_up{target="local-echo"} 0' ||
	fail "metrics do not show the registered service gone"
curl -s http://127.0.0.1:9090/metrics | grep -q 'relayd_streams_total{target="relayd.registry",method="devices",result="ok"}' ||
	fail "metrics do not show device listings"
curl -s http://127.0.0.1:9090/metrics | grep -q 'relayd_sessions_evicted_total{reason="credential_revoked"} 1' ||
	fail "metrics do not show the revoked session"
echo "smoke: metrics ok"

kill -TERM "$RELAYD_PID"
wait "$RELAYD_PID" || fail "relayd did not exit cleanly on SIGTERM"
RELAYD_PID=""
grep -q '"relayd stopped"\|msg="relayd stopped"' "$LOGS/relayd.log" || fail "no clean shutdown in the log"
echo "smoke: graceful shutdown ok"
echo "SMOKE OK"
