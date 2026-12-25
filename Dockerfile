# --- Build stage ---
# Pin base images by digest for reproducible builds.
FROM golang:1.25-alpine@sha256:5caaf1cca9dc351e13deafbc3879fd4754801acba8653fa9540cea125d01a71f AS builder

RUN apk add --no-cache git

WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download

COPY . .
RUN CGO_ENABLED=0 go build -ldflags="-s -w -X main.Version=$(git describe --tags --always --dirty 2>/dev/null || echo dev)" \
    -o /flowlens ./cmd/flowlens/

# --- Runtime stage ---
FROM alpine:3.21@sha256:c3f8e73fdb79deaebaa2037150150191b9dcbfba68b4a46d70103204c53f4709

# OCI image labels (https://github.com/opencontainers/image-spec/blob/main/annotations.md).
LABEL org.opencontainers.image.title="FlowLens" \
      org.opencontainers.image.description="Lightweight NetFlow/IPFIX/sFlow collector, analyzer, and web dashboard" \
      org.opencontainers.image.url="https://github.com/darkace1998/FlowLens" \
      org.opencontainers.image.source="https://github.com/darkace1998/FlowLens" \
      org.opencontainers.image.documentation="https://github.com/darkace1998/FlowLens/blob/main/README.md" \
      org.opencontainers.image.licenses="Apache-2.0"

RUN apk add --no-cache ca-certificates tzdata

# Run as non-root user for security.
RUN addgroup -S flowlens && adduser -S flowlens -G flowlens

WORKDIR /app

COPY --from=builder /flowlens /app/flowlens
COPY configs/flowlens.yaml /app/configs/flowlens.yaml
# Static assets are embedded into the binary via //go:embed in internal/web.
# No need to copy the static/ directory at runtime.

# Ensure the non-root user can write to data directories.
RUN mkdir -p /app/data /app/captures && chown -R flowlens:flowlens /app

USER flowlens

EXPOSE 2055/udp 4739/udp 6343/udp 8080/tcp

# Liveness probe: hit the /healthz endpoint every 30 seconds, over HTTPS when
# built-in TLS is enabled. Override it if you change the port in web.listen.
HEALTHCHECK --interval=30s --timeout=3s --start-period=5s --retries=3 \
  CMD wget -qO- http://127.0.0.1:8080/healthz \
    || wget -qO- --no-check-certificate https://127.0.0.1:8080/healthz \
    || exit 1

ENTRYPOINT ["/app/flowlens"]
CMD ["configs/flowlens.yaml"]
