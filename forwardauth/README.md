# forwardAuth end-to-end test

Runs wafproxy in check mode behind a real Traefik, without Docker.

```
client -> Traefik :8000 --allowed--> backend :9001
             |
             +--check--> wafproxy :8082 (200 allow, 403 block)
```

## Requirements
- Go (version from the repository's `go.mod`)
- A Traefik v3 binary ([releases](https://github.com/traefik/traefik/releases)); tested with 3.8.2
- bash and curl
- Free local ports 8000, 8080, 8081, 8082 and 9001

## Run
```bash
TRAEFIK=/path/to/traefik ./run.sh
```
The script builds wafproxy and the backend, starts all three processes, runs the checks and stops them again. Exit code 0 means all passed, 1 a failed check, 2 Traefik not found.

## Files
| File | Purpose |
|---|---|
| `run.sh` | Build, start, check, clean up |
| `traefik.yml` | Traefik dynamic config with the `forwardAuth` middleware |
| `config.json` | wafproxy config: one `"*"` entry with `forward_auth` in block mode |
| `backend/` | Debug echo app, a separate Go module (standard library only) |

## Checks
| Name | Expected | Shows |
|---|:---:|---|
| clean-get, clean-post | 200 | Normal requests reach the backend |
| sqli, xss-post | 403 | Query and body are inspected |
| large-body | 200 | A 900 kB body passes |
| over-maxBodySize | 401 | Traefik rejects bodies above `maxBodySize` (1 MiB) |
| spoofed-headers | 403 | Client-sent `X-Forwarded-*` headers are ignored |
| client IP not spoofable | - | The forged IP does not appear in the event log |

## Backend on its own
```bash
cd backend
go test ./...
go run . -addr 127.0.0.1:9001 -debug
```
By default it answers with one line: method, body size and whether `X-Request-ID` arrived. With `-debug` it echoes the request: method, URI, headers and the first 2 KiB of the body. Bodies above 1 MiB get 413 in both modes.

| Option | Effect |
|---|---|
| `-debug` | Echo mode, needed for the three options below |
| `-text` | First line of the response |
| `?status=503` | Set the response code |
| `?delay=2s` | Wait before answering (max 1 minute), to test timeouts |

As a container:
```bash
cd backend && docker build -t debug-backend .
docker run --rm -p 127.0.0.1:9001:8080 debug-backend -debug
```
The `debug` service in `test/docker-compose.yaml` uses this backend for local testing.

It echoes cookies and `Authorization` headers, so use it for testing only and never expose it.

## Test the backend

```bash
B=http://127.0.0.1:9001

# Echo a GET with a custom header
curl -i -H 'X-Test: 1' "$B/hello?a=b"

# POST body
curl -i -d 'user=test' "$B/login"

# Force a status code
curl -i "$B/?status=503"

# Delay, and show the time taken
curl -i -w 'time: %{time_total}s\n' "$B/?delay=2s"

# Body over 1 MiB, expect 413
head -c 2000000 /dev/zero | curl -i --data-binary @- "$B/upload"
```

## Notes
- Large uploads and WebDAV (Nextcloud, ownCloud) need care; this test does not cover them. See the [configuration guide](../docs/config.md) for rule-file examples.
- Run the backend tests from `backend/`: `go test ./...` in the repository root skips nested modules.

For setup with Traefik labels and the limits of check mode, see [wafproxy with Traefik forwardAuth](../docs/traefik-forwardauth.md).
