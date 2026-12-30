# represents3

English | [简体中文](README.zh-CN.md)

A lightweight, high-performance HTTPS forward proxy written in Go, supporting both **HTTP/2** and **HTTP/1.1**.

- **HTTP/2 & HTTP/1.1 proxy** — multiplexed `CONNECT` tunnels, plain HTTP forwarding, and WebSocket support
- **Automatic HTTPS** — zero-config Let's Encrypt certificates with auto-renewal (works on `:443` alone or with `:80`)
- **Anti-probing** — returns a plain `404` to direct scans instead of leaking proxy headers
- **Built-in security** — Basic Auth with brute-force rate limiting, plus private/internal IP blocking (SSRF protection)
- **Fast & low-overhead** — tuned for high-latency links with pooled buffers, large HTTP/2 windows, and MPTCP support
- **Easy deployment** — single static binary with `.env` config, Docker, and systemd support

## CLI Options

```bash
./represents3 --version
./represents3 --config /etc/represents3/env
```

Process environment variables take precedence over values defined in `--config`; within the file, the last definition of a key wins.

## Configuration Variables

Copy the example configuration:

```bash
cp .env.example .env
```

| Variable | Default | Description |
| :--- | :--- | :--- |
| `PROXY_DOMAINS` | *(required)* | Certificate & self-host domain(s), comma-separated |
| `PROXY_USER` / `PROXY_PASS` | *(required\*)* | Basic Auth credentials (required unless `ALLOW_NO_AUTH=true`) |
| `ALLOW_NO_AUTH` | `false` | Explicitly allow running without authentication |
| `ALLOW_PRIVATE_IPS` | `false` | Allow dialing loopback/private/link-local upstream IPs |
| `ACME_EMAIL` | *(empty)* | Contact email for Let's Encrypt (do **not** use `@example.com`) |
| `ACME_STAGING` | `false` | Use Let's Encrypt staging directory (certificates are cached separately in `CERT_CACHE_DIR/staging`) |
| `CERT_CACHE_DIR` | `./cert-cache` | Directory to cache issued TLS certificates |
| `LISTEN_HTTP` | `:80` | ACME HTTP-01 listen address (`off` to disable and rely on TLS-ALPN-01) |
| `LISTEN_HTTPS` | `:443` | HTTPS forward proxy listen address |
| `UPSTREAM_DIAL_TIMEOUT` | `10s` | Upstream TCP dial timeout |
| `TUNNEL_IDLE_TIMEOUT` | `1h` | Bidirectional tunnel idle timeout (`0` to disable); an HTTP/1.1 tunnel whose client has finished sending is closed after 2 minutes of silence regardless |
| `MAX_CONCURRENT_TUNNELS` | `4096` | Maximum concurrent active proxy tunnels and HTTP streams |
| `LOG_LEVEL` | `info` | Log level (`debug` \| `info` \| `warn` \| `error`); routine TLS handshake failures from scanners are logged at `debug` |
| `LOG_FORMAT` | `text` | Log format (`text` \| `json`) |
| `LOG_SOURCE` | `false` | Include source file and line in logs |

## Build & Run Locally

```bash
go test ./...
go build
./represents3 --config .env
```

Or with Make:

```bash
make tidy
make test
make build
./represents3 --version
./represents3 --config .env
```

Or pass variables inline:

```bash
PROXY_DOMAINS=proxy.yourdomain.com PROXY_USER=proxyuser PROXY_PASS='your-strong-password' ./represents3
```

## Install with Script (Linux)

Generates node configs ready to import into Quantumult X, Surge / Loon, and Clash / Mihomo.

Requires a Linux server with systemd, root access, and a domain whose DNS points to the server:

```bash
curl -fsSL -O https://raw.githubusercontent.com/yeahwu/represents3/main/install.sh && bash install.sh
```

## Run with Docker

```bash
cp .env.example .env
# Edit .env with your real PROXY_DOMAINS and credentials
docker compose up -d --build
```

Inside the container, the proxy listens on `:8080` / `:8443` (mapped to host `80:8080` and `443:8443`) and persists certificates in a named volume (`cert_cache`).

## Deploy with systemd

```bash
make build
make service-install
sudo vim /etc/represents3/env
make service-enable
make service-start
make service-status
```

The systemd unit runs as an unprivileged `represents3` user with `CAP_NET_BIND_SERVICE` and stores certificates in `/var/lib/represents3/cert-cache`.

## Client Verification

```bash
# HTTPS target over HTTP/2 proxy
curl -v --proxy-http2 -x https://proxyuser:your-strong-password@proxy.yourdomain.com:443 https://example.com

# HTTPS target over HTTP/1.1 proxy
curl -v --proxy-http1.1 -x https://proxyuser:your-strong-password@proxy.yourdomain.com:443 https://example.com
```
