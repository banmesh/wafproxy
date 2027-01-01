# ForwardAuth test backend

This standalone Go HTTP server is a small test target for the forwardAuth flow and proxy behavior. It reports whether requests reach the backend and can optionally echo request details for local debugging. It is not intended for production use.

## Run locally

From this directory:

```bash
go test ./...
go run . -addr 127.0.0.1:9001
```

By default, requests receive a one-line response containing the configured text, the number of request-body bytes read, and whether an `X-Request-ID` header was received. For example, a request with no body and no request ID returns:

```text
hello-from-backend 0 rid=false
```

## Options

| Option | Default | Description |
|---|---|---|
| `-addr` | `127.0.0.1:9001` | Address for the main HTTP server. |
| `-text` | `hello-from-backend` | Text at the start of the response. |
| `-health-addr` | `:8081` | Address for the health server, which responds `ok`. |
| `-debug` | `false` | Echo request details in the response; see the security warning below. |

The main server accepts bodies up to 1 MiB. Larger bodies receive `413 Request Entity Too Large`.

## Debug mode

Enable debug mode when running locally:

```bash
go run . -addr 127.0.0.1:9001 -debug
```

The response includes the request method, URI, protocol, host, remote address, headers, body size, and up to the first 2 KiB of the body. The backend reads and counts the rest of the body, subject to the 1 MiB limit. It also logs the method, path, host, response status, and body size; query values and headers are not included in those log lines.

In debug mode, `?status=503` selects a response status from 200 through 599, and `?delay=2s` delays the response before the request body is read. Delays are capped at one minute. These query options are ignored unless debug mode is enabled.

```bash
B=http://127.0.0.1:9001
curl -i -H 'X-Test: 1' "$B/hello?a=b"
curl -i -d 'user=test' "$B/login"
curl -i "$B/?status=503"
curl -i -w 'time: %{time_total}s\n' "$B/?delay=2s"
```

**Security:** Debug responses echo all request headers, including cookies and authorization credentials, and include the request URI and part of the body. Use debug mode only with trusted test traffic, and never expose this backend to untrusted users.

## Build and run as a container

Build from this directory. The image listens on port `8080`; the health server listens on `8081` inside the container.

```bash
docker build -t debug-backend .
docker run --rm -p 127.0.0.1:9001:8080 debug-backend -debug
```

The `debug` service in `../test/docker-compose.yaml` runs this image for local integration testing. See the [ForwardAuth test guide](../README.md) for the full test setup.