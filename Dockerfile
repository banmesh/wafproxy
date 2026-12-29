# syntax=docker/dockerfile:1

FROM golang:1.27.5-alpine AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/wafproxy ./cmd/wafproxy

FROM alpine:3.25.1
LABEL org.opencontainers.image.title="WAF-Proxy"
LABEL org.opencontainers.image.description="Golang Proxy with build in Coraza WAF"
LABEL org.opencontainers.image.vendor="itxworks | banmesh"

RUN apk upgrade --no-cache \
    && adduser -D -u 65532 -g 65532 nonroot && mkdir -p /var/log/wafproxy && chown 65532:65532 /var/log/wafproxy
COPY --from=build /out/wafproxy /wafproxy
USER nonroot:nonroot
EXPOSE 8080
HEALTHCHECK CMD wget -qO- http://127.0.0.1:8081/healthz || exit 1
ENTRYPOINT ["/wafproxy"]
