# Performance testing

Load tests for wafproxy using [hey](https://github.com/rakyll/hey).

Run these against a test backend, not production.

## Setup

```bash
export WAF=http://10.0.0.184:18080/     # through wafproxy
export DIRECT=http://10.0.0.184:8282/   # straight to the backend
export VHOST=app.test                       # a configured route
export CT=application/x-www-form-urlencoded

# 10 KB POST body
head -c 10235 /dev/zero | tr '\0' 'a' | sed 's/^/data=/' > body.txt
```

- Always pass `-T "$CT"` through wafproxy. `hey` defaults to `text/html`, which CRS rule 920420 blocked with 403 in our setup.
- The `DIRECT` port bypasses the WAF. Expose it only while testing.
- Check the status code distribution in every run. A run full of 403 or 404 measures the wrong path.
- If a CrowdSec bouncer is active, whitelist the load-testing machine.

## Smoke test

```bash
# expect 200
curl -i -H "Host: $VHOST" "$WAF"

# expect 403 with 941xxx rule IDs in the log
curl -i -H "Host: $VHOST" "${WAF}?q=<script>alert(1)</script>"
tail -n 1 /var/log/wafproxy/events.log    # on the wafproxy host
```

## Latency (one request at a time)

```bash
hey -n 2000 -c 1 -host "$VHOST" -T "$CT" "$DIRECT"
hey -n 2000 -c 1 -host "$VHOST" -T "$CT" "$WAF"
```

The difference between the medians is the overhead of the extra hop, WAF included.

## Request body inspection

```bash
hey -n 200 -c 1 -m POST -D body.txt -T "$CT" "$DIRECT"
hey -n 200 -c 1 -m POST -D body.txt -host "$VHOST" -T "$CT" "$WAF"
```

## Throughput

```bash
for c in 10 50 100 200; do
  echo "== direct c=$c"
  hey -z 30s -c $c -host "$VHOST" -T "$CT" "$DIRECT" | grep -E -A10 'Requests/sec|Status code'
  echo "== wafproxy c=$c"
  hey -z 30s -c $c -host "$VHOST" -T "$CT" "$WAF" | grep -E -A10 'Requests/sec|Status code'
done
```

## While a test runs (wafproxy host)

```bash
nproc
docker stats
```

CrowdSec parses the log lines and competes for CPU. To measure wafproxy alone:

```bash
docker stop crowdsec    # run the test, then:
docker start crowdsec
```

## Check the machine

```bash
grep -q -w sse4_1 /proc/cpuinfo && echo "SSE4.1 ok" || echo "no SSE4.1"
```

Without SSE4.1 on amd64, wazero (used by `coraza-wasilibs`) falls back to its interpreter.

## Baseline results (2026-12-29)

Test VM: 2 vCPU KVM, x86_64, no SSE4.1. Use these to compare builds, not to size production.

| Test | Req/s | Median | 99% | Status |
|---|---|---|---|---|
| Direct, `-c 100` | 2479 | 3.4 ms | 44 ms | 200 |
| wafproxy, `-c 100` | 1645 | 59 ms | 118 ms | 200 |
| wafproxy, blocked, `-c 100` | 1295 | 74 ms | 216 ms | 403 |
| Direct, `-c 1` | 5705 | 0.2 ms | 0.4 ms | 200 |
| wafproxy, `-c 1` | 1048 | 0.8 ms | 3.6 ms | 200 |
| wafproxy, 10 KB POST, `-c 1` | 15.7 | 63 ms | 71 ms | 200 |
| wafproxy, 10 KB POST, `-c 1`, wasilibs | 3.7 | 271 ms | 288 ms | 200 |
