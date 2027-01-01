# WAFProxy integration test
Integration test stack for WAFProxy with Coraza and the OWASP Core Rule Set.

## Running the Test
```bash
mkdir -p test/logs
sudo chown 65532:65532 test/logs          # wafproxy writes as 65532
cd test
docker compose up -d
docker compose logs --tail 100 crowdsec
```
Run the setup from the repository root. The remaining commands below assume the current directory is `test/`.

## Verify end-to-end
1. Clean request passes through to the backend
```bash
curl -i -H "Host: app.test" http://localhost:18080/
# HTTP/1.1 200 OK
# hello-from-backend
```

2. Malicious request is blocked
```bash
curl -i -H "Host: app.test" --data-urlencode "q=<script>alert(1)</script>" -G http://localhost:18080/
# HTTP/1.1 403 Forbidden
```

3. The event actually landed in the log
```bash
tail -n1 logs/events.log
# {"event":"waf","ts":"...","ip":"172.x.0.1","host":"app.test","method":"GET",
#  "uri":"/?q=","mode":"block","action":"block","blocked":true,"status":403,
#  "rule_ids":",941100,","duration_ms":2,"bytes_in":0,"request_id":"..."}
```

4. CrowdSec parsed it
```bash
docker compose exec crowdsec cscli explain --file /var/log/wafproxy/events.log --type wafproxy -v
# should show evt.Meta.log_type = http_access-log and evt.Meta.source_ip = 172.x.0.1
```

5. Alert and decision fire after the three-event capacity is reached

Send three blocked requests close together to ensure the scenario reaches capacity:

```bash
for i in 1 2 3; do
  curl -s -o /dev/null -H "Host: app.test" --data-urlencode "q=<script>alert(1)</script>" -G http://localhost:18080/
done
docker compose exec crowdsec cscli alerts list
docker compose exec crowdsec cscli decisions list
# LOCAL  local/wafproxy-blocked  172.x.0.1  ban  4m59s
```
The scenario in `test/crowdsec/scenarios/wafproxy-blocked.yaml` has capacity 3, a 30-second leak speed, and a 5-minute decision duration.

## juice-shop

The test Compose stack starts OWASP Juice Shop at `http://localhost:3000` for direct access. To send requests through `wafproxy` instead, use the configured `juice-shop.test` host:

```bash
curl -i -H "Host: juice-shop.test" http://localhost:18080/
```

Direct access on port `3000` bypasses the WAF; port `18080` exercises the proxy route in block mode.


## Notes
 - No bouncer in the stack — for testing, cscli decisions list is the verification. Actually enforcing decisions needs a bouncer (nginx/traefik/firewall); the firewall bouncer needs NET_ADMIN + iptables, which is messy in compose. Add a bouncer once detection is confirmed.
 - GID alignment: the test Compose file defaults CrowdSec's `GID` to 1000, while wafproxy creates `events.log` as `65532:65532` with mode `0640`. Set `GID=65532` in `test/.env` or grant the CrowdSec container read access another way; check `docker compose logs crowdsec` for permission errors.
 - Detect mode won't fire: switch config.json to "mode": "detect" and you'll see blocked:false events — the leaky scenario won't match. That's expected; it's a separate scenario if you want detect-mode alerting.
 - Action-specific scenarios: the test parser maps `blocked` but not `action`. To build scenarios for detect-mode matches or other actions, add a mapping for the event's `action` field and filter on it.
 - Collections: the test Compose file installs `crowdsecurity/base-http-scenarios` and `crowdsecurity/http-cve`; the local WAF parser and scenario are mounted separately.

## CrowdSec SSH Administration  ([crowdsec-ssh](https://github.com/banmesh/crowdsec-ssh))
- A small Debian 13 (Trixie) SSH administration container for managing Docker and an existing CrowdSec container remotely.
- Testing only; do not expose this in public environments.

## Testing WAFProxy with Kali Linux

Kali Linux tools documentation: [Kali-Linux](https://github.com/aw-junaid/Kali-Linux).
Coraza documentation: [Coraza docs](https://coraza.io/docs).


Use this material only for authorized testing; do not use it for malicious or unauthorized activity.