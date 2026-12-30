# WAFProxy 
Reverse proxy with Coraza and the OWASP Core Rule Set Test.

## Running the Test
```bash
sudo chown 65532:65532 test/logs          # wafproxy writes as 65532
cd test && docker compose up -d
docker compose logs -f crowdsec
```

# Verify end-to-end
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
tail -n1 test/logs/events.log
# {"event":"waf","ts":"...","ip":"172.x.0.1","host":"app.test","method":"GET",
#  "uri":"/?q=","mode":"block","action":"block","blocked":true,"status":403,
#  "rule_ids":",941100,","duration_ms":2,"bytes_in":0,"request_id":"..."}
```

4. CrowdSec parsed it
```bash
docker compose exec crowdsec cscli explain --file /var/log/wafproxy/events.log --type json -v
# should show evt.Meta.log_type = wafproxy, evt.Meta.source_ip = 172.x.0.1
```

5. Alert fires (one blocked event → one alert)

```bash
docker compose exec crowdsec cscli alerts list
```

6. Decision fires after capacity is reached

Send two more blocked requests (capacity is 2):

```bash
for i in 1 2; do
  curl -s -o /dev/null -H "Host: app.test" --data-urlencode "q=<script>alert(1)</script>" -G http://localhost:18080/
done
docker compose exec crowdsec cscli decisions list
# LOCAL  local/wafproxy-blocked  172.x.0.1  ban  4m59s
```
if alerts list is populated but decisions list is empty, you're below capacity — send more or lower capacity to 1.

## juice-shop

The test Compose stack starts OWASP Juice Shop at `http://localhost:3000` for direct access. To send requests through `wafproxy` instead, use the configured `juice-shop.test` host:

```bash
curl -i -H "Host: juice-shop.test" http://localhost:18080/
```

Direct access on port `3000` bypasses the WAF; port `18080` exercises the proxy route in block mode.


## Notes
 - No bouncer in the stack — for testing, cscli decisions list is the verification. Actually enforcing decisions needs a bouncer (nginx/traefik/firewall); the firewall bouncer needs NET_ADMIN + iptables, which is messy in compose. Add a bouncer once detection is confirmed.
 - UID alignment: crowdsec runs as the UID/GID you set (default 1000). Since wafproxy writes events.log as 65532 with mode 0640, either set crowdsec's UID/GID to 65532 (as above) or make the file world-readable. Getting this wrong shows up as crowdsec silently ignoring the file — check docker compose logs crowdsec for permission errors.
 - Detect mode won't fire: switch config.json to "mode": "detect" and you'll see blocked:false events — the leaky scenario won't match. That's expected; it's a separate scenario if you want detect-mode alerting.
 - Multiple apps: the parser hardcodes wafproxy as log_type. If you later add apps with different modes, key scenarios on evt.Meta.waf_action (populated from action) instead of blocked.
 - COLLECTIONS: "": the stock image ships crowdsecurity/linux by default; we're only adding a custom parser and scenario, so no extra collections are needed.

## CrowdSec SSH Administration  ([crowdsec-ssh](https://github.com/banmesh/crowdsec-ssh))
- A small Debian 13 (Trixie) SSH administration container for managing Docker and an existing CrowdSec container remotely.
- Use only for testing purposes only. Do not use this in public environments.

## Testing WAFProxy with Kali Linux

Kali Linux Tools Documentation [https://github.com/aw-junaid/Kali-Linux](https://github.com/aw-junaid/Kali-Linux)
Coraza Documentation [coraza docs](https://coraza.io/docs).


Please note use this for testing purposes only. Do not use this for any malicious or unauthorized activities.