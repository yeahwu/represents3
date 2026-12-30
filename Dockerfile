FROM --platform=$BUILDPLATFORM golang:1.27-alpine AS builder

# Filled in by BuildKit; a default here would override the requested platform.
ARG TARGETOS
ARG TARGETARCH
ARG TARGETVARIANT
ARG VERSION=dev
ARG COMMIT=none
ARG BUILD_TIME=unknown

WORKDIR /src

COPY go.mod go.sum ./
RUN go mod download

COPY *.go ./

RUN GOARM_VAL="$(printf '%s' "$TARGETVARIANT" | sed 's/^v//')" && \
    CGO_ENABLED=0 GOOS="${TARGETOS}" GOARCH="${TARGETARCH}" GOARM="${GOARM_VAL}" \
    go build -trimpath \
    -ldflags="-s -w -X main.version=${VERSION} -X main.commit=${COMMIT} -X main.buildTime=${BUILD_TIME}" \
    -o /out/represents3 .

FROM alpine:3.24

RUN apk add --no-cache ca-certificates tzdata \
    && addgroup -S -g 10001 app \
    && adduser -S -u 10001 -G app app

WORKDIR /app

COPY --from=builder /out/represents3 /app/represents3
RUN mkdir -p /app/cert-cache && chown -R app:app /app && chmod 0700 /app/cert-cache

USER app

ENV CERT_CACHE_DIR=/app/cert-cache
ENV LISTEN_HTTP=:8080
ENV LISTEN_HTTPS=:8443

EXPOSE 8080 8443
VOLUME ["/app/cert-cache"]

ENTRYPOINT ["/app/represents3"]
