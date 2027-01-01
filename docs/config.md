# wafproxy `config.json`

Lists the trusted proxies and one entry per protected host.

## Example

```json
{
  "trusted_proxies": ["172.18.0.0/16"],
  "apps": [
    { "host": "cloud.example.com", "forward_auth": true, "mode": "block", "rules": "nextcloud.conf", "plugins": ["/plugins/nextcloud-rule-exclusions/*.conf"] },
    { "host": "blog.example.com", "forward_auth": true, "mode": "block", "rules": "wordpress.conf" },
    { "host": "app.example.com", "backend": "http://app:3000", "mode": "block",
      "rules": "app.conf", "check_rules": "app-forwardauth.conf" },
    { "host": "*", "forward_auth": true, "mode": "detect", "rules": "app.conf" },
    { "host": "dev.example.com", "forward_auth": true, "mode": "block" },
  ]
}
```

```
config/
├── config.json
├── app.conf
├── app-forwardauth.conf
├── nextcloud.conf
└── wordpress.conf
```

```
plugins/nextcloud-rule-exclusions/
├── nextcloud-rule-exclusions-before.conf
└── nextcloud-rule-exclusions-config.conf
```

## Top level

| Key | Meaning |
|---|---|
| `trusted_proxies` | Networks in CIDR form (a single IPv4 address as `/32`, or IPv6 address as `/128`) whose `X-Forwarded-For` is trusted. For forwardAuth, Traefik's network must be listed, or checks return 403. |
| `apps` | List of hosts, at least one. |

## App entry

| Key | Required | Meaning |
|---|---|---|
| `host` | yes | Hostname without port, or `"*"` for every unlisted host. No duplicates, no patterns such as `*.example.com`. |
| `mode` | yes | `detect` logs only, `block` rejects. Overrides `SecRuleEngine` in rule files. |
| `backend` | unless `forward_auth` | `http://` or `https://` URL that proxy mode sends requests to. |
| `forward_auth` | no | `true`: forwardAuth only, no backend. Proxy mode answers 404 for this host. |
| `rules` | no | Rule file, loaded after the Core Rule Set. Path relative to the folder of `config.json`. |
| `check_rules` | no | Extra rule file for forwardAuth only, loaded after `rules`. |
| `log_allowed` | no | Log when a Coraza `allow` rule matches. |
| `log_exclusions` | no | Log every request with the list of `SecRuleRemoveById` IDs. Can produce many log lines. |

Unknown keys are rejected.

## Which rules apply

| Request | Rule files |
|---|---|
| Proxy mode (`:8080`) | `rules` |
| forwardAuth, with `check_rules` | `rules`, then `check_rules` |
| forwardAuth, without `check_rules` | `rules` |

- An exact host wins over `*` and does not inherit the `*` entry's files.
- Without `*`, wafproxy returns 404 for unlisted hosts; forwardAuth does not send those requests to the backend.
- Separation is by host, not by path.
- Do not define the same rule ID in both `rules` and `check_rules`.

## Rule file example (`nextcloud.conf`)

```
# WebDAV needs methods such as PUT and PROPFIND
SecRuleRemoveById 911100
```

Run in `detect` first and add further exceptions from the log.

## Apply changes

Send `SIGHUP` to reload the config and rule files:

```bash
docker compose kill -s HUP wafproxy
docker compose logs --tail 20 wafproxy
```

If the reload fails, the log says why and the old config stays active.
