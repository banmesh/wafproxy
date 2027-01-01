#!/usr/bin/env bash
# End-to-end test of check mode behind a real Traefik, without Docker.
# Needs go, curl and a Traefik v3 binary: TRAEFIK=/path/to/traefik ./run.sh
# Uses local ports 8000, 8080, 8081, 8082 and 9001. See README.md.
set -euo pipefail
dir=$(cd "$(dirname "$0")" && pwd)
traefik=${TRAEFIK:-traefik}
command -v "$traefik" >/dev/null || { echo "traefik not found, set TRAEFIK" >&2; exit 2; }
tmp=$(mktemp -d)
pids=()
cleanup() { kill "${pids[@]}" 2>/dev/null || true; wait 2>/dev/null || true; rm -rf "$tmp"; }
trap cleanup EXIT

(cd "$dir/../.." && go build -o "$tmp/wafproxy" ./cmd/wafproxy)
(cd "$dir/backend" && go build -o "$tmp/backend" .)
"$tmp/backend" >"$tmp/backend.log" 2>&1 & pids+=($!)
WAFPROXY_CHECK_ADDR=127.0.0.1:8082 "$tmp/wafproxy" -config "$dir/config.json" >"$tmp/waf.log" 2>&1 & pids+=($!)
"$traefik" --entryPoints.web.address=127.0.0.1:8000 --providers.file.filename="$dir/traefik.yml" \
  --global.checkNewVersion=false --global.sendAnonymousUsage=false >"$tmp/traefik.log" 2>&1 & pids+=($!)

req() { curl -s --noproxy 127.0.0.1 -o /dev/null -w '%{http_code}' -H 'Host: app.test' "$@"; }
for _ in $(seq 50); do [ "$(req http://127.0.0.1:8000/ || true)" = 200 ] && break; sleep 0.2; done

fail=0
expect() {
  local name=$1 want=$2 got; shift 2
  got=$(req "$@" || true)
  if [ "$got" = "$want" ]; then echo "ok   $name $got"; else echo "FAIL $name: got $got, want $want"; fail=1; fi
}
u=http://127.0.0.1:8000
sqli="$u/?q=1%27%20OR%20%271%27=%271"
{ printf 'a='; head -c 900000 /dev/zero | tr '\0' a; } >"$tmp/big"
{ printf 'a='; head -c 2000000 /dev/zero | tr '\0' a; } >"$tmp/huge"

expect clean-get 200 "$u/"
expect sqli 403 "$sqli"
expect clean-post 200 -d a=b "$u/f"
expect xss-post 403 -d 'x=%3Cscript%3Ealert(1)%3C/script%3E' "$u/f"
expect large-body 200 --data-binary "@$tmp/big" "$u/u"
expect over-maxBodySize 401 --data-binary "@$tmp/huge" "$u/u"
expect spoofed-headers 403 -H 'X-Forwarded-For: 1.2.3.4' -H 'X-Forwarded-Uri: /ok' "$sqli"
if grep -q '"ip":"1.2.3.4"' "$tmp/waf.log"; then echo "FAIL spoofed client IP logged"; fail=1; else echo "ok   client IP not spoofable"; fi
exit $fail
