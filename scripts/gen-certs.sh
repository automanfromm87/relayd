#!/bin/sh
# Generate local development certificates for relayd mTLS.
#
# Issuance happens HERE, on the host, outside any container. The CA
# private key (certs/ca.key) never leaves this machine: it is not baked
# into the image, not mounted into any container, and never committed.
# Containers receive only their own leaf certificate and the public CA
# certificate, mounted read-only. In production an external issuer (an
# internal CA, cert-manager, or SPIFFE) replaces this script; relayd
# reloads rotated files without a restart.
#
# Every service gets its own certificate:
#   relayd.crt         relayd's server certificate (clients verify "relayd")
#   relayd-client.crt  relayd's client certificate towards targets
#   echo.crt           the echo target's server certificate ("echo")
#   echo-client.crt    the smoke-test client's certificate (identity "echo-client")
#
# and a key pair for signed device tokens (docs/ingress-and-auth.md#signed-tokens):
#   issuer.key         the platform's Ed25519 signing key (host only, like ca.key)
#   issuer.jwks.json   its public key as a JWK Set, for auth.issuers[].keys_file
#
# Usage: ./scripts/gen-certs.sh [days]
#   OPENSSL=openssl ./scripts/gen-certs.sh 7
# Requires OpenSSL 3 or later (the macOS system LibreSSL lacks -addext).
set -eu

DAYS="${1:-7}"
OPENSSL="${OPENSSL:-openssl}"

VER="$("$OPENSSL" version 2>/dev/null || true)"
case "$VER" in
OpenSSL\ 3*|OpenSSL\ 4*) ;;
*)
	echo "gen-certs: need OpenSSL 3+ on PATH (got: $VER)" >&2
	echo "gen-certs: install it with: brew install openssl@4 (or openssl@3)" >&2
	exit 1
	;;
esac

ROOT="$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)"
OUT="$ROOT/certs"
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT INT TERM

mkdir -p "$OUT"
chmod 700 "$OUT"
rm -f "$OUT"/*.srl

key() { "$OPENSSL" genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out "$1"; }

# --- Local CA (host only). The short lifetime is the revocation story
# locally: there is no CRL/OCSP, so a leaked key dies with expiry.
key "$OUT/ca.key"
"$OPENSSL" req -x509 -new -key "$OUT/ca.key" -sha256 -days "$DAYS" \
	-subj "/CN=relayd-local-ca" \
	-addext "basicConstraints=critical,CA:TRUE,pathlen:0" \
	-addext "keyUsage=critical,keyCertSign,cRLSign" \
	-out "$OUT/ca.crt"

issue() { # name subject extfile
	key "$OUT/$1.key"
	"$OPENSSL" req -new -key "$OUT/$1.key" -subj "$2" -out "$TMP/$1.csr"
	"$OPENSSL" x509 -req -in "$TMP/$1.csr" -CA "$OUT/ca.crt" -CAkey "$OUT/ca.key" \
		-CAcreateserial -sha256 -days "$DAYS" -extfile "$3" -out "$OUT/$1.crt"
}

server_ext() { # file dns...
	f="$1"
	shift
	san=""
	for n in "$@"; do san="${san:+$san,}DNS:$n"; done
	printf '%s\n' "subjectAltName=$san,IP:127.0.0.1" "extendedKeyUsage=serverAuth" \
		"basicConstraints=CA:FALSE" "keyUsage=digitalSignature" > "$f"
}
server_ext "$TMP/relayd.ext" relayd localhost
server_ext "$TMP/echo.ext" echo localhost
printf '%s\n' "extendedKeyUsage=clientAuth" "basicConstraints=CA:FALSE" "keyUsage=digitalSignature" > "$TMP/client.ext"

issue relayd "/CN=relayd" "$TMP/relayd.ext"
issue echo "/CN=echo" "$TMP/echo.ext"
# Client identity is the CN (or a URI SAN such as a SPIFFE ID); the
# relay takes it from the verified certificate.
issue relayd-client "/CN=relayd-client" "$TMP/client.ext"
issue echo-client "/CN=echo-client" "$TMP/client.ext"

# --- Device token issuer (host only). The platform signs short-lived
# device tokens with issuer.key (locally: echo -mode token); relayd holds
# only the public key set. Like ca.key, issuer.key is never mounted into a
# container or committed: whoever holds it can sign in as any user.
"$OPENSSL" genpkey -algorithm ED25519 -out "$OUT/issuer.key"
# An Ed25519 SubjectPublicKeyInfo ends with the 32-byte raw key, which a
# JWK carries base64url-encoded.
x="$("$OPENSSL" pkey -in "$OUT/issuer.key" -pubout -outform DER | tail -c 32 | "$OPENSSL" base64 -A | tr '+/' '-_' | tr -d '=')"
printf '{"keys":[{"kty":"OKP","crv":"Ed25519","kid":"dev-1","use":"sig","alg":"EdDSA","x":"%s"}]}\n' "$x" >"$OUT/issuer.jwks.json"

# Remove the shared server certificate older versions of this script made.
rm -f "$OUT/server.crt" "$OUT/server.key"
chmod 600 "$OUT"/*.key
# Leaf certificates and the CA certificate are public; readable so a
# non-root container user can read its read-only mounts.
chmod 644 "$OUT"/*.crt "$OUT/issuer.jwks.json"
rm -f "$OUT"/*.srl

"$OPENSSL" verify -CAfile "$OUT/ca.crt" "$OUT/relayd.crt" "$OUT/echo.crt" "$OUT/relayd-client.crt" "$OUT/echo-client.crt"
echo "gen-certs: wrote $OUT (valid $DAYS days)"
echo "gen-certs: CA key $OUT/ca.key and token key $OUT/issuer.key stay on this host. Never mount them into a container or commit them."
ls -l "$OUT"
