# WAFProxy
Reverse proxy with Coraza and the OWASP Core Rule Set, one rule engine per app.

## Run
```bash
go mod tidy  # once; commit go.sum
go test ./...
mkdir -p logs && sudo chown 65532:65532 logs
docker compose up -d --build
```

Edit `config/config.json` first. Point your Traefik service at `http://wafproxy:8080`.
- mode: detect logs only, block rejects. Start with detect.
- trusted_proxies: the subnet of the proxy in front. Forwarding headers from other peers are ignored.
- rules: optional per-app Coraza directive file (relative to the config). For example, `SecRuleRemoveById 930120 911100` removes both rules; separate IDs with spaces, not commas. The mode always wins over the file.
- log_allowed: optional per-app boolean; when true, emit an `action:"allow"` event with the matching rule ID when a Coraza `allow` rule matches. It does not log clean pass-through requests.
- log_exclusions: optional per-app boolean; when true and the rules file contains `SecRuleRemoveById`, log every request for that app with an `excluded_rule_ids` field listing the configured exclusions. These are configuration details, not evidence that those rules matched or caused the request to pass; this can produce high log volume.
- Reload: docker compose kill -s HUP wafproxy. A bad config keeps the old one; the reload outcome is emitted as an event.
- Health: GET :8081/healthz returns ok. Separate listener so it never shadows an app path.
- Events: one JSON line per matched request, blocked request, error, unknown host, and operational transition (startup, reload).


## Samples

`config/config.json`

```json
{
  "trusted_proxies": [],
  "apps": [
    { "host": "app.test", "backend": "http://backend:8282", "mode": "block", "rules": "" },
    { "host": "wordpress.test", "backend": "http://wordpress:80", "mode": "block", "rules": "" },
    { "host": "juice-shop.test", "backend": "http://juice-shop:3000", "mode": "block", "rules": "" },
    { "host": "pocket-id.test", "backend": "http://pocket-id:1411", "mode": "block", "rules": "" },
    { "host": "nextcloud.test", "backend": "http://nextcloud:80", "mode": "block", "rules": "nextcloud.conf", "log_allowed": true, "log_exclusions": true }
  ]
}
```
`config/app.conf` (default)
```text
# Per-app exclusions and rules (IDs 1-99999). The mode comes from config.json.
# SecRuleRemoveById 920350
```

`config/nextcloud.conf` (nextcloud test example - not production ready)

```text
#config/nextcloud.conf
# Per-app exclusions and rules (IDs 1-99999). The mode comes from config.json.
# SecRuleRemoveById 920350
# Nextcloud: exclude CRS rule 930120
SecRuleRemoveById 930120
SecRuleRemoveById 911100 920420 932235 941100 941130
SecRuleRemoveById 920270 921150 932130 933135 933180 942290
#SecRule REMOTE_ADDR "^10\.0\.0\.197$" "id:101,phase:1,log,auditlog,allow"
```
For available directives, see the [Coraza documentation](https://coraza.io/docs).
Plugins can be loaded from the filesystem. The per-app `plugins` field accepts an array of glob patterns; relative patterns resolve against `config.json`. The root Compose file mounts the host's `plugins` directory at `/plugins`, so the example uses that container path. For Nextcloud, see the [Nextcloud CRS exclusions plugin](https://github.com/coreruleset/nextcloud-rule-exclusions-plugin).

```json
{
  "apps": [
    {
      "host": "nextcloud.example",
      "backend": "http://nextcloud:80",
      "mode": "block",
      "plugins": ["/plugins/nextcloud-rule-exclusions/*.conf"]
    }
  ]
}
```
Plugins are staged by filename suffix:

The CRS plugin convention:

| Suffix |	Stage	| Why |
|-|-|-|
|*-config.conf|	before CRS rules	| overrides crs-setup defaults (tx.allowed_* etc.) |
|*-before.conf|	before CRS rules	| ctl/setvar must run before CRS rules evaluate |
|*-after.conf|	after CRS rules	| load-time SecRuleRemoveById needs CRS already parsed |
|anything else|	before CRS rules	| safe default |

## Event schema
Standard event:"waf" line:
```json
{"action":"block","blocked":true,"bytes_in":0,"duration_ms":0,"event":"waf","host":"juice-shop.test","ip":"10.0.0.132","method":"GET","mode":"block","request_id":"da2e548f71c9dd8e","rule_ids":",932170,","status":403,"ts":"2026-12-29T22:45:25Z","uri":"/sysinfo.pl"}
```
- action: pass | detect | allow | block | error | noroute (unknown host 404). `excluded_rule_ids`, when present, lists disabled rules configured for the app; it does not mean they matched.
- blocked: true only when the WAF rejected the request; in this example rule 932170 blocked the request and the proxy returned 403. In mode:"detect", matches log with blocked:false and the backend status.
- uri: query parameter names kept, values dropped, rendered ?name=&other= so redacted params can't be mistaken for empty ones. Path is logged verbatim — don't put secrets or PII in URL paths.
- request_id: propagated as `X-Request-ID` to the backend and returned to the client. Client-supplied IDs are accepted if they contain at most 128 printable ASCII characters without spaces; otherwise, a new ID is generated.
- duration_ms: time spent in Coraza Inspect, reported in whole milliseconds (short inspections can be 0).
- bytes_in: body bytes fed to Coraza (capped at 128 KiB); this GET had no request body.
- Operational events use event:"startup" / event:"reload" with action:"ok" or "error".


## Debug mode
`WAFPROXY_DEBUG=true` emits every request, not just matches/blocks, and adds all_rule_ids (unfiltered), rule_messages (truncated to 200 chars), and error when present. High volume — 1000 req/s produces ~86M lines/day. Debug messages can include matched payload snippets; treat debug logs as sensitive.

## EVENT_LOG file
JSON lines are written to both stdout and EVENT_LOG (if set). Rotation is built-in:

- `EVENT_LOG_MAX_BYTES` (default 104857600 = 100 MiB; 0 disables rotation). When exceeded, the active file is renamed to .1 and .1….N-1 shift up.
- `EVENT_LOG_MAX_FILES` (default 5; 0 truncates the active file instead of rotating).

Only one process may write to EVENT_LOG. If you scale horizontally, give each instance its own file or rotate externally.

## Tuning
All via env; invalid values log a warning and fall back to defaults. Defaults target heavy connection counts.

| Var	                              | Default | 	Purpose                                                                    |
|----------------------------------|:-------:|----------------------------------------------------------------------------|
| WAFPROXY_MAX_IDLE_CONNS	          |    0	    | Global idle connection cap; 0 = none                                       |
| WAFPROXY_MAX_IDLE_CONNS_PER_HOST	 |   256   | Default is 256 — a low value here causes new-connection storms under load |
| WAFPROXY_MAX_CONNS_PER_HOST      |    	0    | Per-host total cap; 0 = unlimited                                          |
| WAFPROXY_IDLE_CONN_TIMEOUT       |   	90s	   | Close idle upstream conns after this                                       |
| WAFPROXY_RESPONSE_HEADER_TIMEOUT |   	30s	   | Abandon upstream that never sends headers                                  |

The upstream Transport and the 32 KiB copy-buffer sync.Pool are process-wide singletons: connection reuse survives SIGHUP and all apps share one pool. Transport env is read once at startup; changing it requires a container restart.

## [CrowdSec](https://crowdsec.net)
The main Compose file runs `wafproxy` only. The repository includes an optional CrowdSec acquisition, parser, and scenario under `crowdsec/`; see `test/docker-compose.yaml` for the mounts used by the integration test.

- `crowdsec/acquis.d/wafproxy.yaml` tails `/var/log/wafproxy/events.log` and labels the source `wafproxy`.
- `crowdsec/parsers/s01-parse/wafproxy.yaml` parses `event:"waf"` records and maps the request to CrowdSec metadata: `service=http`, `log_type=http_access-log`, `source_ip` from `ip`, `http_status` from `status`, `http_path` from `uri`, `http_verb` from `method`, `target_fqdn` from `host`, and `waf_blocked` from `blocked`.
- `local/wafproxy-blocked` matches `service=http` and `waf_blocked=true`, grouped by source IP. It has capacity 3, a 30-second leak speed, and a 5-minute blackhole; a single blocked request is logged by the WAF but does not by itself reach the scenario threshold.
- CrowdSec decisions do not enforce themselves. Add a compatible bouncer to act on those decisions; WAF block mode itself rejects a triggering request immediately, as shown by the sample 403.

```bash
cscli explain --file /var/log/wafproxy/events.log --type wafproxy -v
cscli alerts list
cscli decisions list
```
## Limits
- Only requests are inspected, not responses.
- Only the first 128 KiB of a body is inspected; the rest passes through. SecRequestBodyLimitAction ProcessPartial means oversized payloads are not rejected, only partially scanned. If backends accept large uploads, decide whether that matches your policy.
- WebSocket traffic is not inspected after the upgrade.
- Plain HTTP on :8080; terminate TLS in front. MaxHeaderBytes is 64 KiB.
- No overall read/write timeout on the proxy (it would cut uploads and streams); ReadHeaderTimeout: 10s mitigates Slowloris on headers.
- Coraza can amplify memory on malformed bodies; concurrent large malformed POSTs are the main OOM risk. mem_limit: 256m in compose is a starting point — measure before trusting it.
- EVENT_LOG is a single file; concurrent instances must each use their own path.

## Docs
- [Traefik ForwardAuth](docs/traefik-forwardauth.md)
- [Configs](docs/configs.md)
- [Perfomance](docs/performance.md)
- [Test](test/README.md)
- [Backend](docs/backend.md)

## Docker Images
- [mp0185/wafproxy:latest](https://hub.docker.com/r/mp0185/wafproxy)
## License
MIT — see [LICENSE](LICENSE).

[Coraza](https://github.com/corazawaf/coraza) — License: [Apache-2.0](https://github.com/corazawaf/coraza/blob/master/LICENSE).