# represents3

[English](README.md) | 简体中文

用 Go 编写的轻量、高性能 HTTPS 正向代理，同时支持 **HTTP/2** 和 **HTTP/1.1**。

- **HTTP/2 与 HTTP/1.1 代理** — 支持多路复用的 `CONNECT` 隧道、普通 HTTP 转发和 WebSocket
- **自动 HTTPS** — 自动申请并续签 Let's Encrypt 证书，无需额外配置（只开 `:443` 即可，也可配合 `:80`）
- **防主动探测** — 直接扫描只会得到普通的 `404`，不会暴露代理响应头
- **内置安全防护** — Basic Auth 认证并限制暴力破解，默认禁止访问内网/私有 IP（SSRF 防护）
- **快速、低开销** — 针对高延迟线路调优，使用缓冲池、大尺寸 HTTP/2 窗口，并支持 MPTCP
- **部署简单** — 单个静态二进制文件，支持 `.env` 配置、Docker 和 systemd

## 命令行选项

```bash
./represents3 --version
./represents3 --config /etc/represents3/env
```

进程环境变量优先于 `--config` 文件中的值；文件内同一个变量出现多次时，以最后一次为准。

## 配置变量

复制示例配置：

```bash
cp .env.example .env
```

| 变量 | 默认值 | 说明 |
| :--- | :--- | :--- |
| `PROXY_DOMAINS` | *（必填）* | 用于申请证书和识别本机的域名，多个用逗号分隔 |
| `PROXY_USER` / `PROXY_PASS` | *（必填\*）* | Basic Auth 用户名和密码（除非设置 `ALLOW_NO_AUTH=true`，否则必填） |
| `ALLOW_NO_AUTH` | `false` | 明确允许无认证运行 |
| `ALLOW_PRIVATE_IPS` | `false` | 允许连接环回、私有和链路本地地址的上游 |
| `ACME_EMAIL` | *（空）* | Let's Encrypt 联系邮箱（**不要**使用 `@example.com`） |
| `ACME_STAGING` | `false` | 使用 Let's Encrypt 测试环境（证书单独缓存在 `CERT_CACHE_DIR/staging`） |
| `CERT_CACHE_DIR` | `./cert-cache` | TLS 证书缓存目录 |
| `LISTEN_HTTP` | `:80` | ACME HTTP-01 验证的监听地址（设为 `off` 则关闭，只使用 TLS-ALPN-01） |
| `LISTEN_HTTPS` | `:443` | HTTPS 正向代理的监听地址 |
| `UPSTREAM_DIAL_TIMEOUT` | `10s` | 连接上游的 TCP 超时时间 |
| `TUNNEL_IDLE_TIMEOUT` | `1h` | 隧道双向空闲超时时间（`0` 表示不限制）；HTTP/1.1 客户端结束发送后，隧道静默满 2 分钟即关闭，不受此项影响 |
| `MAX_CONCURRENT_TUNNELS` | `4096` | 同时活跃的代理隧道和 HTTP 流的总数上限 |
| `LOG_LEVEL` | `info` | 日志级别（`debug` \| `info` \| `warn` \| `error`）；扫描器造成的常见 TLS 握手失败只记录在 `debug` 级别 |
| `LOG_FORMAT` | `text` | 日志格式（`text` \| `json`） |
| `LOG_SOURCE` | `false` | 在日志中包含源文件名和行号 |

## 本地编译与运行

```bash
go test ./...
go build
./represents3 --config .env
```

或使用 Make：

```bash
make tidy
make test
make build
./represents3 --version
./represents3 --config .env
```

也可以直接在命令行传入变量：

```bash
PROXY_DOMAINS=proxy.yourdomain.com PROXY_USER=proxyuser PROXY_PASS='your-strong-password' ./represents3
```

## 脚本安装（Linux）

安装后会生成节点配置，可直接导入 Quantumult X、Surge / Loon 和 Clash / Mihomo。

需要一台使用 systemd 的 Linux 服务器、root 权限，以及一个已解析到该服务器的域名：

```bash
curl -fsSL -O https://raw.githubusercontent.com/yeahwu/represents3/main/install.sh && bash install.sh
```

## 使用 Docker 运行

```bash
cp .env.example .env
# 编辑 .env，填入真实的 PROXY_DOMAINS 和用户名、密码
docker compose up -d --build
```

容器内代理监听 `:8080` / `:8443`（对应宿主机端口映射 `80:8080` 和 `443:8443`），证书保存在命名卷 `cert_cache` 中。

## 使用 systemd 部署

```bash
make build
make service-install
sudo vim /etc/represents3/env
make service-enable
make service-start
make service-status
```

systemd 服务以非特权用户 `represents3` 运行，仅授予 `CAP_NET_BIND_SERVICE` 权限，证书保存在 `/var/lib/represents3/cert-cache`。

## 客户端验证

```bash
# 通过 HTTP/2 代理访问 HTTPS 目标
curl -v --proxy-http2 -x https://proxyuser:your-strong-password@proxy.yourdomain.com:443 https://example.com

# 通过 HTTP/1.1 代理访问 HTTPS 目标
curl -v --proxy-http1.1 -x https://proxyuser:your-strong-password@proxy.yourdomain.com:443 https://example.com
```
