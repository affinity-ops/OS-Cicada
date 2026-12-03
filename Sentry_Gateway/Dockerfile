# ── Build Stage ──
FROM golang:1.26-alpine AS builder

RUN apk add --no-cache git

WORKDIR /build
COPY go.mod go.sum ./
RUN go mod download

COPY . .
RUN CGO_ENABLED=0 GOOS=linux go build -ldflags="-s -w" -o /cicada-sentry ./cmd/sentry/

# ── Runtime Stage ──
FROM alpine:3.20

RUN apk add --no-cache ca-certificates tzdata \
    && addgroup -S -g 10001 cicada \
    && adduser -D -S -u 10001 -G cicada cicada

WORKDIR /app
COPY --from=builder /cicada-sentry .
COPY migrations/ ./migrations/
COPY active_migrations/ ./active_migrations/
COPY entrypoint.sh ./entrypoint.sh
RUN chmod +x ./entrypoint.sh \
    && mkdir -p /data /var/run/cicada \
    && chown -R cicada:cicada /app /data /var/run/cicada

USER cicada

EXPOSE 8080

HEALTHCHECK --interval=15s --timeout=3s --start-period=5s \
  CMD wget -qO- http://localhost:8080/health || exit 1

ENTRYPOINT ["./entrypoint.sh"]
