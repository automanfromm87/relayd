#!/usr/bin/env bash
# Load tests in a cluster of three relays (deploy/loadtest/compose.yml,
# docs/load-tests.md), with Docker Compose or podman-compose.
#
#   scripts/loadtest.sh up            build, start the stack, make the keys
#   scripts/loadtest.sh run [flags]   run loadgen in the stack (flags: loadgen -h);
#                                     JSON reports on stdout
#   scripts/loadtest.sh stats         CPU and memory of every container
#   scripts/loadtest.sh down          stop the stack, remove its key set
#
# The load test's signing key is made inside the loadgen container, on a
# tmpfs; only its public JWK Set leaves (certs/loadtest.jwks.json, for
# the relays). certs/ca.key and certs/issuer.key are never mounted.
set -euo pipefail
cd "$(dirname "$0")/.."

COMPOSE_FILE=deploy/loadtest/compose.yml
PROJECT=relayd-loadtest
JWKS=certs/loadtest.jwks.json
RELAYS=relay1:9000,relay2:9000,relay3:9000
METRICS=http://relay1:9090/metrics,http://relay2:9090/metrics,http://relay3:9090/metrics

if command -v docker >/dev/null 2>&1 && docker compose version >/dev/null 2>&1; then
	ENGINE=docker
	compose() { docker compose -p "$PROJECT" -f "$COMPOSE_FILE" "$@"; }
elif command -v podman-compose >/dev/null 2>&1; then
	ENGINE=podman
	compose() { podman-compose -p "$PROJECT" -f "$COMPOSE_FILE" "$@"; }
else
	echo "loadtest: needs docker compose or podman-compose" >&2
	exit 1
fi

ready() { # relay admin port on the host
	for _ in $(seq 1 100); do
		curl -fsS "http://127.0.0.1:$1/readyz" >/dev/null 2>&1 && return 0
		sleep 0.2
	done
	echo "loadtest: relay on admin port $1 is not ready" >&2
	return 1
}

case "${1:-}" in
up)
	for f in ca.crt relayd.crt relayd.key relayd-client.crt relayd-client.key; do
		[ -f "certs/$f" ] || { echo "loadtest: certs/$f is missing; run scripts/gen-certs.sh" >&2; exit 1; }
	done
	compose build relay1
	compose up -d loadgen
	"$ENGINE" exec lt-loadgen loadgen -mode keygen -key /keys/issuer.key -jwks /keys/issuer.jwks.json
	"$ENGINE" exec lt-loadgen cat /keys/issuer.jwks.json >"$JWKS"
	chmod 644 "$JWKS"
	compose up -d relay1 relay2 relay3
	for p in 9191 9192 9193; do ready "$p"; done
	echo "loadtest: up; relays' admin ports 127.0.0.1:9191-9193"
	;;
run)
	shift
	exec "$ENGINE" exec lt-loadgen loadgen -mode run -key /keys/issuer.key -ca /etc/relayd/certs/ca.crt \
		-relays "$RELAYS" -metrics "$METRICS" "$@"
	;;
stats)
	"$ENGINE" stats --no-stream --format '{{.Name}} cpu={{.CPUPerc}} mem={{.MemUsage}} pids={{.PIDs}}' \
		lt-relay1 lt-relay2 lt-relay3 lt-loadgen
	;;
down)
	compose down
	rm -f "$JWKS"
	;;
*)
	sed -n '2,13p' "$0" | sed 's/^# \{0,1\}//'
	exit 2
	;;
esac
