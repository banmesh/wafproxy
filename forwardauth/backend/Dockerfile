# syntax=docker/dockerfile:1
FROM golang:1.27.5-alpine AS build
WORKDIR /src
COPY go.mod *.go ./
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/backend .

FROM alpine:3.25.1

ARG BUILD_DATE
ARG VCS_REF
ARG VERSION

LABEL org.opencontainers.image.title="WAFProxy Backend" \
      org.opencontainers.image.description="Golang WAFProxy Backend" \
      org.opencontainers.image.vendor="itxworks | banmesh" \
      org.opencontainers.image.authors="Michael Pap" \
      org.opencontainers.image.created="${BUILD_DATE}" \
      org.opencontainers.image.revision="${VCS_REF}" \
      org.opencontainers.image.version="${VERSION}"

RUN apk upgrade --no-cache

COPY --from=build /out/backend /backend
USER 65532:65532
EXPOSE 8080
HEALTHCHECK CMD wget -qO- http://127.0.0.1:8081/healthz || exit 1
ENTRYPOINT ["/backend", "-addr=:8080"]
