# represents3

A high-performance, Go-based HTTPS forward proxy supporting both **HTTP/2** and **HTTP/1.1**:

- **HTTP/2 & HTTP/1.1 `CONNECT` tunnels** (multiplexed streams on H2, zero-extra-copy hijacked tunnels on H1)
- Standard HTTP forward-proxy requests (`GET http://...`) with streaming/SSE flush & trailer support
- Constant-time Basic Authentication (`Proxy-Authorization`) + per-IP brute-force rate limiting
- **SSRF & DNS-rebinding protection** (blocks loopback, RFC1918 private, link-local, and CGNAT IPs by default)
- **Anti-probing camouflage** (returns plain `404` for direct origin scans without exposing `407 Proxy-Authenticate`)
- Automatic Let's Encrypt certificates via `autocert` (**TLS-ALPN-01** on `:443` + **HTTP-01** on `:80`)
- Pooled 32KB buffers (`sync.Pool`), bidirectional idle timeout, concurrency cap, and graceful tunnel draining
- Built-in `--config` / `-c` `.env` file loader and `--version` / `-v` version output

## CLI Options

```bash
./represents3 --version
./represents3 --config /etc/represents3/env
```

Process environment variables take precedence over values defined in `--config`.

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
| `ACME_STAGING` | `false` | Use Let's Encrypt staging directory |
| `CERT_CACHE_DIR` | `./cert-cache` | Directory to cache issued TLS certificates |
| `LISTEN_HTTP` | `:80` | ACME HTTP-01 listen address (`off` to disable and rely on TLS-ALPN-01) |
| `LISTEN_HTTPS` | `:443` | HTTPS forward proxy listen address |
| `UPSTREAM_DIAL_TIMEOUT` | `10s` | Upstream TCP dial timeout |
| `TUNNEL_IDLE_TIMEOUT` | `5m` | Bidirectional tunnel idle timeout (`0` to disable) |
| `MAX_CONCURRENT_TUNNELS` | `4096` | Maximum concurrent `CONNECT` tunnels |
| `LOG_LEVEL` | `info` | Log level (`debug` \| `info` \| `warn` \| `error`) |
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

The systemd unit runs as an unprivileged `represents3` user with `CAP_NET_BIND_SERVICE` and stores certificates in `/var/lib/represents3`.

## Client Verification

```bash
# HTTPS target over HTTP/2 proxy
curl -v --proxy-http2 -x https://proxyuser:your-strong-password@proxy.yourdomain.com:443 https://example.com

# HTTPS target over HTTP/1.1 proxy
curl -v --proxy-http1.1 -x https://proxyuser:your-strong-password@proxy.yourdomain.com:443 https://example.com
```
