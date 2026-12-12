FROM golang:1.27.4-alpine@sha256:70bd7ddea8b6cbe5d6943cde279d6b67feb10cc924fb9100d1d8757c1575b280 AS builder

WORKDIR /app

RUN apk add --no-cache git ca-certificates

COPY go.mod go.sum ./
RUN GOWORK=off go mod download

COPY . .

ARG VERSION=dev
ARG BUILD_TIME=unknown

# One image, four services (docs/design.md §15): the AS, the two split
# ingestion/verifier services, and the ingress router. Which one a given
# container runs is picked at `docker run`/deploy time via CMD, e.g.
# `docker run ghcr.io/sirosfoundation/siros-status-service:latest ingestion-service`.
# The fifth binary, healthcheck, is the image's HEALTHCHECK.
RUN for cmd in as ingestion-service verifier-service ingress-router healthcheck; do \
      CGO_ENABLED=0 GOOS=linux GOWORK=off go build -trimpath \
        -ldflags="-s -w -X main.Version=${VERSION} -X main.BuildTime=${BUILD_TIME}" \
        -o /out/$cmd ./cmd/$cmd || exit 1; \
    done

# The runtime image is FROM scratch: it has no libc and no dynamic
# loader, so refuse to ship a binary that names an ELF interpreter.
RUN if scanelf -qi /out/* | grep -q .; then \
      scanelf -i /out/*; echo "dynamically linked binary in /out" >&2; exit 1; \
    fi

# Everything the runtime image holds besides the binaries: the CA bundle
# for outbound TLS (AS JWKS, shard backends, rediss://, the trust PDP),
# a passwd/group entry for the non-root user, and a world-writable /tmp.
# Nothing else is needed: Go's resolver reads /etc/hosts before DNS when
# /etc/nsswitch.conf is absent, and the container runtime supplies
# /etc/hosts and /etc/resolv.conf.
RUN mkdir -p /rootfs/etc/ssl/certs /rootfs/tmp && \
    cp /etc/ssl/certs/ca-certificates.crt /rootfs/etc/ssl/certs/ && \
    echo 'statuslist:x:1000:1000::/nonexistent:/sbin/nologin' > /rootfs/etc/passwd && \
    echo 'statuslist:x:1000:' > /rootfs/etc/group && \
    chmod 1777 /rootfs/tmp

FROM scratch

COPY --from=builder /rootfs/ /
COPY --from=builder /out/ /usr/local/bin/

ENV PATH=/usr/local/bin

USER 1000:1000

EXPOSE 8080

# Requires HTTP_ADDR to be set in the container's env (e.g. ":8080"):
# the four binaries default to different ports when unset (8080-8083) so
# they can coexist during local dev, which a static HEALTHCHECK can't
# know about. A real deployment sets HTTP_ADDR explicitly per service
# anyway (every fly.*.toml does, and Fly runs its own /healthz checks).
HEALTHCHECK --interval=30s --timeout=3s --start-period=10s --retries=3 \
    CMD ["/usr/local/bin/healthcheck"]

# No default CMD: the deployer names which of the four binaries this
# container runs, e.g. `ingestion-service`.
