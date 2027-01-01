# wafproxy with Traefik forwardAuth

Traefik asks wafproxy about each request and proxies to the app itself.

```
client -> Traefik --allowed--> app
             |
             +--check--> wafproxy :8082 (200 allow, 403 block)
```

Traefik sends the requested hostname as `X-Forwarded-Host`. wafproxy uses it to pick the entry in `config.json`, so one middleware serves all apps.

## 1. Compose

Assumes Traefik already runs with the Docker provider on an external network called `proxy`.

```yaml
services:
  wafproxy:
    build: ./wafproxy
    environment:
      WAFPROXY_CHECK_ADDR: ":8082"
    healthcheck:
      test: ["CMD-SHELL", "wget -qO- http://127.0.0.1:8081/healthz || exit 1"]
      interval: 30s
      timeout: 5s
      retries: 3
      start_period: 10s
    volumes:
      - ./config:/etc/wafproxy:ro
    networks: [proxy]
    labels:
      traefik.enable: "true"
      traefik.http.middlewares.waf.forwardauth.address: http://wafproxy:8082
      traefik.http.middlewares.waf.forwardauth.trustForwardHeader: "false"
      traefik.http.middlewares.waf.forwardauth.forwardBody: "true"
      traefik.http.middlewares.waf.forwardauth.maxBodySize: "1048576"
      traefik.http.middlewares.waf.forwardauth.authResponseHeaders: X-Request-ID

  blog:
    image: your-blog-image
    networks: [proxy]
    labels:
      traefik.enable: "true"
      traefik.http.routers.blog.rule: Host(`blog.example.com`)
      traefik.http.routers.blog.middlewares: waf

networks:
  proxy:
    external: true
```

Add your usual entrypoint and TLS labels to the router.

## 2. `../config/config.json`

Find the network's subnet and put it in `trusted_proxies`:

```bash
docker network inspect proxy -f '{{range .IPAM.Config}}{{.Subnet}} {{end}}'
```

```json
{
  "trusted_proxies": ["172.18.0.0/16"],
  "apps": [
    { "host": "blog.example.com", "forward_auth": true, "mode": "detect" },
    { "host": "cloud.example.com", "forward_auth": true, "mode": "block", "rules": "nextcloud.conf", "plugins": ["/plugins/nextcloud-rule-exclusions/*.conf"] },
    { "host": "*", "forward_auth": true, "mode": "detect" }
  ]
}
```

Start in `detect`, review the events, then switch to `block`.

## 3. Test

```bash
docker compose up -d --build
curl -i -G --data-urlencode 'q=<script>alert(1)</script>' https://blog.example.com/
docker compose logs --tail 20 wafproxy
```

The event shows `"host":"blog.example.com"`. In `detect` the request passes, in `block` it gets 403.

## Troubleshooting

| Symptom | Likely cause |
|---|---|
| Every request 403, log says `check: untrusted peer` | Traefik's subnet is missing from `trusted_proxies`. |
| 404 for one host | No entry for it and no `*`, or the Traefik router does not match. |
| 401 on uploads | Body is larger than `maxBodySize`, also in `detect` mode. |
| 500 on every request | Traefik cannot reach `wafproxy:8082`: check `WAFPROXY_CHECK_ADDR` and the network. |
| No events | Router lacks the `waf` middleware, or the requests were clean (not logged by default). |

## Limits

- Responses are not inspected.
- Only the first 128 KiB of a body is inspected.
- WebDAV apps (Nextcloud, ownCloud) need rule exceptions and large uploads, so proxy mode suits them better.
