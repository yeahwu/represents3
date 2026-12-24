#!/bin/bash
#
# represents3 one-click install & management script
# Project: https://github.com/yeahwu/represents3
# Features: high-performance HTTPS forward proxy written in Go (HTTP/2 & HTTP/1.1 CONNECT, automatic ACME certificates, anti-probing and SSRF protection)
#

set -euo pipefail

RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
CYAN='\033[0;36m'
PLAIN='\033[0m'

# ===================== Global variables =====================
INSTALL_DIR="/usr/local/bin"
CONFIG_DIR="/etc/represents3"
DATA_DIR="/var/lib/represents3"
SERVICE_NAME="represents3"
SERVICE_USER="represents3"
BINARY_NAME="represents3"
REPO="yeahwu/represents3"
API_URL="https://api.github.com/repos/${REPO}/releases/latest"
TMP_DIR=""

# ===================== Cleanup hook =====================
cleanup() {
    if [[ -n "${TMP_DIR:-}" && -d "$TMP_DIR" ]]; then
        rm -rf "$TMP_DIR"
    fi
}
trap cleanup EXIT

# ===================== Helper functions =====================
info()  { echo -e "${GREEN}[INFO]${PLAIN} $*"; }
warn()  { echo -e "${YELLOW}[WARN]${PLAIN} $*"; }
error() { echo -e "${RED}[ERROR]${PLAIN} $*" >&2; }

# Interactive read that also works when piped (curl ... | sudo bash)
prompt_read() {
    local prompt="$1"
    local __var="$2"
    local input=""
    if [[ -t 0 ]]; then
        read -rp "$prompt" input || return 1
    elif [[ -r /dev/tty ]]; then
        read -rp "$prompt" input </dev/tty || return 1
    else
        return 1
    fi
    printf -v "$__var" '%s' "$input"
}

check_root() {
    if [[ $EUID -ne 0 ]]; then
        error "Please run this script as root (e.g. sudo bash $0)!"
        exit 1
    fi
}

check_systemd() {
    if ! command -v systemctl &>/dev/null || [[ ! -d /run/systemd/system ]]; then
        error "systemd is not available in this environment; cannot manage the service!"
        exit 1
    fi
}

get_os() {
    local os
    os=$(uname -s | tr '[:upper:]' '[:lower:]')
    case "$os" in
        linux) echo "linux" ;;
        *)
            error "Unsupported OS: ${os} (this script only supports Linux + systemd)"
            exit 1
            ;;
    esac
}

get_arch() {
    local arch
    arch=$(uname -m)
    case "$arch" in
        x86_64|amd64)  echo "amd64" ;;
        aarch64|arm64) echo "arm64" ;;
        armv7l)        echo "armv7" ;;
        armv6l)        echo "armv6" ;;
        i386|i686)     echo "386"   ;;
        *)
            error "Unsupported architecture: ${arch}"
            exit 1
            ;;
    esac
}

get_installed_version() {
    if [[ -x "${INSTALL_DIR}/${BINARY_NAME}" ]]; then
        local out
        out=$("${INSTALL_DIR}/${BINARY_NAME}" --version 2>/dev/null || true)
        if [[ -n "$out" ]]; then
            printf '%s' "$out" | awk '{print $2}'
            return 0
        fi
        printf 'unknown'
    else
        printf 'not installed'
    fi
}

# Safely read a value from the config file (handles an export prefix, single/double quotes, and inline comments after whitespace)
get_env_val() {
    local key="$1"
    local file="${CONFIG_DIR}/env"
    [[ -r "$file" ]] || return 0

    local line raw val
    line=$(grep -E "^(export[[:space:]]+)?${key}=" "$file" | tail -n 1 || true)
    [[ -n "$line" ]] || return 0

    raw="${line#*=}"
    val="${raw#"${raw%%[![:space:]]*}"}"

    if [[ "${val:0:1}" == '"' ]]; then
        local i=1 len=${#val} ch out=""
        while (( i < len )); do
            ch="${val:i:1}"
            if [[ "$ch" == '\' ]] && (( i + 1 < len )); then
                (( i++ ))
                case "${val:i:1}" in
                    n) out+=$'\n' ;;
                    r) out+=$'\r' ;;
                    t) out+=$'\t' ;;
                    *) out+="${val:i:1}" ;;
                esac
            elif [[ "$ch" == '"' ]]; then
                printf '%s' "$out"
                return 0
            else
                out+="$ch"
            fi
            (( i++ ))
        done
    fi
    if [[ "$val" =~ ^\'([^\']*)\'([[:space:]]*#.*)?$ ]]; then
        printf '%s' "${BASH_REMATCH[1]}"
        return 0
    fi

    # Only strip inline # comments preceded by whitespace; keep any # inside the password
    val=$(printf '%s' "$raw" | sed -E 's/[[:space:]]+#.*$//; s/^[[:space:]]+//; s/[[:space:]]+$//')
    printf '%s' "$val"
}

validate_domains() {
    local input="$1"
    local d
    local IFS=','
    read -ra domains <<< "$input"
    [[ ${#domains[@]} -gt 0 ]] || return 1
    for d in "${domains[@]}"; do
        if [[ ! "$d" =~ ^[A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?)+$ ]]; then
            return 1
        fi
        # The last label must contain a letter; this rejects IPv4 addresses, which ACME TLS does not support
        if [[ ! "${d##*.}" =~ [A-Za-z] ]]; then
            return 1
        fi
        if [[ "${d,,}" == "example.com" || "${d,,}" == *.example.com ]]; then
            return 1
        fi
    done
    return 0
}

# Same reserved domains as the binary, which refuses to start with them
validate_email() {
    local email="$1" domain
    [[ "$email" =~ ^[^@]+@[^@]+\.[^@]+$ ]] || return 1
    domain="${email##*@}"
    domain="${domain,,}"
    while [[ "$domain" == *. ]]; do domain="${domain%.}"; done
    [[ ! "$domain" =~ (^|\.)example\.(com|org|net)$ ]]
}

validate_port() {
    local p="$1"
    [[ "$p" =~ ^[0-9]{1,5}$ ]] && (( 10#$p >= 1 && 10#$p <= 65535 ))
}

extract_port() {
    local addr="$1"
    [[ -z "$addr" || "${addr,,}" == "off" ]] && return 0
    printf '%s' "${addr##*:}"
}

port_conflict_detail() {
    local port="$1"
    command -v ss &>/dev/null || return 0
    ss -tlnp "sport = :${port}" 2>/dev/null | grep -v '^State' | grep -v "\"${BINARY_NAME}\"" || true
}

check_ports() {
    command -v ss &>/dev/null || return 0

    local listen_http listen_https p port conflict
    local ports=()

    listen_http=$(get_env_val "LISTEN_HTTP")
    listen_https=$(get_env_val "LISTEN_HTTPS")

    p=$(extract_port "${listen_http:-:80}")
    [[ -n "$p" ]] && ports+=("$p")

    p=$(extract_port "${listen_https:-:443}")
    [[ -n "$p" ]] && ports+=("$p")

    (( ${#ports[@]} > 0 )) || return 0

    for port in "${ports[@]}"; do
        conflict=$(port_conflict_detail "$port")
        if [[ -n "$conflict" ]]; then
            warn "Port ${port} is already in use by another process; the service may fail to start or certificate issuance may fail:"
            echo "$conflict"
        fi
    done
}

ensure_service_user_and_dirs() {
    if ! getent group "$SERVICE_USER" &>/dev/null && ! grep -q "^${SERVICE_USER}:" /etc/group 2>/dev/null; then
        groupadd --system "$SERVICE_USER"
    fi
    if ! id -u "$SERVICE_USER" &>/dev/null; then
        local nologin_shell="/usr/sbin/nologin"
        [[ -x "$nologin_shell" ]] || nologin_shell="/sbin/nologin"
        [[ -x "$nologin_shell" ]] || nologin_shell="/bin/false"
        useradd --system --gid "$SERVICE_USER" --no-create-home --shell "$nologin_shell" "$SERVICE_USER"
        info "Created dedicated system user: ${SERVICE_USER}"
    fi

    install -d -m 0750 -o root -g "$SERVICE_USER" "$CONFIG_DIR"
    install -d -m 0700 -o "$SERVICE_USER" -g "$SERVICE_USER" "$DATA_DIR"
    install -d -m 0700 -o "$SERVICE_USER" -g "$SERVICE_USER" "${DATA_DIR}/cert-cache"

    # Fix ownership of files left by older versions: the cert directory is read/write for the service user; the config file is owned by root and read-only for the service group (0640)
    chown -R "${SERVICE_USER}:${SERVICE_USER}" "$DATA_DIR"
    if [[ -f "${CONFIG_DIR}/env" ]]; then
        chown "root:${SERVICE_USER}" "${CONFIG_DIR}/env"
        chmod 0640 "${CONFIG_DIR}/env"
    fi
}

# ===================== Dependency installation =====================
install_dependencies() {
    if command -v curl &>/dev/null; then
        return 0
    fi

    info "curl not found, installing dependencies..."
    if command -v apt-get &>/dev/null; then
        apt-get update
        apt-get install -y curl ca-certificates
    elif command -v dnf &>/dev/null; then
        dnf install -y curl ca-certificates
    elif command -v yum &>/dev/null; then
        yum install -y curl ca-certificates
    elif command -v pacman &>/dev/null; then
        pacman -Sy --needed --noconfirm curl ca-certificates
    else
        error "Unrecognized package manager; please install curl and ca-certificates manually and try again"
        exit 1
    fi
}

# ===================== Get latest version =====================
get_latest_version() {
    local effective_url version=""

    # Prefer getting the tag from the 302 redirect of releases/latest, to avoid GitHub API rate limits
    effective_url=$(curl -fsSL -o /dev/null -w '%{url_effective}' "https://github.com/${REPO}/releases/latest" 2>/dev/null || true)
    if [[ "$effective_url" == *"/releases/tag/"* ]]; then
        version="${effective_url##*/releases/tag/}"
        version="${version%%[?#]*}"
    fi

    # Fall back to the GitHub API
    if [[ -z "$version" ]]; then
        local api_resp
        api_resp=$(curl -fsSL "$API_URL" 2>/dev/null || true)
        if [[ -n "$api_resp" ]]; then
            if command -v jq &>/dev/null; then
                version=$(printf '%s' "$api_resp" | jq -r '.tag_name // empty' || true)
            else
                version=$(set +o pipefail; printf '%s' "$api_resp" | sed -nE 's/.*"tag_name"[[:space:]]*:[[:space:]]*"([^"]+)".*/\1/p' | head -n 1)
            fi
        fi
    fi

    printf '%s' "$version"
}

# ===================== Download and install binary =====================
download_and_install() {
    local os arch version asset_name base_url download_url sums_url tmp_bin tmp_sums ver_out

    os=$(get_os)
    arch=$(get_arch)

    info "Detected system: ${os}/${arch}"
    info "Fetching the latest release version..."

    version=$(get_latest_version)
    if [[ -z "$version" ]]; then
        error "Could not get the latest version; check your network connection or whether GitHub rate limiting was triggered"
        exit 1
    fi

    info "Target version: ${version}"

    asset_name="${BINARY_NAME}-${version}-${os}-${arch}"
    base_url="https://github.com/${REPO}/releases/download/${version}"
    download_url="${base_url}/${asset_name}"
    sums_url="${base_url}/SHA256SUMS.txt"

    install -d -m 0755 "$INSTALL_DIR"
    TMP_DIR=$(mktemp -d "${INSTALL_DIR}/.${BINARY_NAME}-tmp.XXXXXX")
    tmp_bin="${TMP_DIR}/${asset_name}"
    tmp_sums="${TMP_DIR}/SHA256SUMS.txt"

    local curl_opts=(-fL)
    if [[ -t 1 ]]; then
        curl_opts+=(--progress-bar)
    else
        curl_opts+=(-sS)
    fi

    info "Download URL: ${download_url}"
    if ! curl "${curl_opts[@]}" -o "$tmp_bin" "$download_url" || [[ ! -s "$tmp_bin" ]]; then
        error "Download failed! Check your network or confirm that ${asset_name} exists in the release"
        exit 1
    fi

    # Every release includes SHA256SUMS.txt; never install an unverified binary
    if ! command -v sha256sum &>/dev/null; then
        error "sha256sum not found; please install coreutils and try again"
        exit 1
    fi
    if ! curl -fsSL -o "$tmp_sums" "$sums_url" || [[ ! -s "$tmp_sums" ]]; then
        error "Could not download SHA256SUMS.txt, so the binary cannot be verified; installation aborted! Please try again later"
        exit 1
    fi
    info "Verifying SHA-256 checksum..."
    if ! (cd "$TMP_DIR" && awk -v f="$asset_name" '$2 == f || $2 == "*" f { print; found=1 } END { exit !found }' SHA256SUMS.txt | sha256sum -c - --status); then
        error "SHA-256 verification of the binary failed; installation aborted!"
        exit 1
    fi
    info "SHA-256 verification passed"

    chmod 0755 "$tmp_bin"

    # Self-test that the binary runs on the current architecture
    if ver_out=$("$tmp_bin" --version 2>/dev/null); then
        info "Binary self-test passed: ${ver_out}"
    else
        error "Binary self-test failed (possible architecture mismatch or corrupted file); installation aborted!"
        exit 1
    fi

    # Atomically replace the running binary with mv within the same directory
    mv -f "$tmp_bin" "${INSTALL_DIR}/${BINARY_NAME}"
    rm -rf "$TMP_DIR"
    TMP_DIR=""

    info "Binary installed to: ${INSTALL_DIR}/${BINARY_NAME}"
}

# ===================== Configuration file =====================
configure() {
    info "Configuring represents3..."
    ensure_service_user_and_dirs

    if [[ -f "${CONFIG_DIR}/env" ]]; then
        local overwrite=""
        prompt_read "Existing config file ${CONFIG_DIR}/env found. Regenerate and overwrite it? [y/N]: " overwrite || overwrite=""
        if [[ ! "$overwrite" =~ ^[Yy]$ ]]; then
            info "Keeping existing config file: ${CONFIG_DIR}/env"
            return 0
        fi
    fi

    echo ""
    echo -e "${CYAN}========== Configure HTTPS Forward Proxy ==========${PLAIN}"
    echo ""

    # 1. Domain input and validation (example.com is not allowed)
    local domain=""
    while true; do
        prompt_read "Enter the domain(s) whose DNS points to this server (separate multiple domains with commas): " domain || exit 1
        domain=$(printf '%s' "$domain" | tr -d '[:space:]' | sed -E 's#^[Hh][Tt][Tt][Pp][Ss]?://##; s#/+$##')
        if [[ -n "$domain" ]] && validate_domains "$domain"; then
            break
        fi
        warn "Invalid domain format (example.com is not allowed); please try again (e.g. proxy.yourdomain.com)"
    done

    # 2. HTTPS listen port (non-443 ports supported; port 80 is not allowed; checks whether the port is in use)
    local https_port="" port_conflict=""
    while true; do
        prompt_read "Enter the HTTPS proxy listen port [press Enter for default 443]: " https_port || exit 1
        https_port=$(printf '%s' "$https_port" | tr -d '[:space:]')
        https_port="${https_port:-443}"
        if ! validate_port "$https_port"; then
            warn "Invalid port; please enter an integer between 1 and 65535"
            continue
        fi
        https_port=$((10#$https_port))
        if [[ "$https_port" == "80" ]]; then
            warn "The HTTPS proxy port cannot be 80 (port 80 is used for ACME HTTP-01 validation); please choose another port"
            continue
        fi
        port_conflict=$(port_conflict_detail "$https_port")
        if [[ -n "$port_conflict" ]]; then
            warn "Port ${https_port} is currently in use by another process:"
            echo "$port_conflict"
            local use_occupied=""
            prompt_read "Use port ${https_port} anyway? [y/N]: " use_occupied || use_occupied=""
            if [[ ! "$use_occupied" =~ ^[Yy]$ ]]; then
                continue
            fi
        fi
        break
    done

    # 3. ACME HTTP-01 option (on port 443, TLS-ALPN-01 works without port 80; non-443 ports must rely on port 80 for certificates)
    local listen_http=":80" conflict_80=""
    conflict_80=$(port_conflict_detail "80")
    if [[ "$https_port" == "443" ]]; then
        if [[ -n "$conflict_80" ]]; then
            warn "Port 80 is in use by another process; disabling port 80 by default (certificates will be issued via TLS-ALPN-01 on 443 only):"
            echo "$conflict_80"
            local force_http80=""
            prompt_read "Force listening on port 80 anyway? [y/N]: " force_http80 || force_http80=""
            if [[ ! "$force_http80" =~ ^[Yy]$ ]]; then
                listen_http="off"
            fi
        else
            local disable_http80=""
            prompt_read "Enable port 80 to assist certificate validation? (choose n if port 80 is in use; certificates will be issued via TLS-ALPN-01 on 443 only) [Y/n]: " disable_http80 || disable_http80=""
            if [[ "$disable_http80" =~ ^[Nn]$ ]]; then
                listen_http="off"
            fi
        fi
    else
        if [[ -n "$conflict_80" ]]; then
            error "Non-443 port (${https_port}) requires port 80 for certificate issuance, but port 80 is currently in use:"
            echo "$conflict_80"
            error "Please free port 80, or switch to port 443 and try again!"
            exit 1
        fi
        info "Using non-443 port (${https_port}); Let's Encrypt certificate validation will be done via port 80"
        warn "Make sure your firewall / cloud security group allows inbound public TCP 80 and TCP ${https_port}"
    fi

    # 4. ACME contact email (empty by default, to avoid rejection caused by an invalid email)
    local acme_email=""
    while true; do
        prompt_read "Enter a Let's Encrypt notification email [recommended: press Enter to leave empty]: " acme_email || exit 1
        acme_email=$(printf '%s' "$acme_email" | tr -d '[:space:]')
        if [[ -z "$acme_email" ]]; then
            break
        fi
        if validate_email "$acme_email"; then
            break
        fi
        warn "Invalid email format or reserved example.com/.org/.net domain used; re-enter it or press Enter to leave empty"
    done

    # Fixed username + random 16-character password
    local proxy_user="represents3"
    local proxy_pass
    proxy_pass=$(set +o pipefail; LC_ALL=C tr -dc 'A-Za-z0-9' </dev/urandom | head -c 16)

    # Create the file with 0640 (root:represents3, read-only isolation) before writing, so credentials are never briefly exposed
    install -m 0640 -o root -g "$SERVICE_USER" /dev/null "${CONFIG_DIR}/env"
    cat > "${CONFIG_DIR}/env" <<EOF
# represents3 configuration file
# Generated automatically by the install script at $(date '+%Y-%m-%d %H:%M:%S')

# Required: certificate and proxy domain(s); separate multiple domains with commas
PROXY_DOMAINS=${domain}

# Basic Auth credentials (set both, or leave both empty)
PROXY_USER=${proxy_user}
PROXY_PASS='${proxy_pass}'

# Security settings
ALLOW_NO_AUTH=false
ALLOW_PRIVATE_IPS=false

# ACME / Let's Encrypt settings (leave empty or use a real email; never use @example.com)
ACME_EMAIL=${acme_email}
ACME_STAGING=false
CERT_CACHE_DIR=${DATA_DIR}/cert-cache

# Listen addresses (LISTEN_HTTP=off disables port 80; validation via TLS-ALPN-01 on 443 only)
LISTEN_HTTP=${listen_http}
LISTEN_HTTPS=:${https_port}

# Connection and concurrency tuning
UPSTREAM_DIAL_TIMEOUT=10s
TUNNEL_IDLE_TIMEOUT=5m
MAX_CONCURRENT_TUNNELS=4096

# Logging: LOG_LEVEL=debug|info|warn|error, LOG_FORMAT=text|json
LOG_LEVEL=info
LOG_FORMAT=text
LOG_SOURCE=false
EOF

    info "Config file written to: ${CONFIG_DIR}/env"
}

# ===================== systemd service =====================
write_service_unit() {
    local script_dir="" local_unit=""
    if [[ -n "${BASH_SOURCE[0]:-}" && -f "${BASH_SOURCE[0]}" ]]; then
        script_dir=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
        local_unit="${script_dir}/systemd/${SERVICE_NAME}.service"
    fi
    if [[ -n "$local_unit" && -f "$local_unit" && "$SERVICE_USER" == "represents3" && "$DATA_DIR" == "/var/lib/represents3" && "$INSTALL_DIR" == "/usr/local/bin" && "$CONFIG_DIR" == "/etc/represents3" ]]; then
        install -m 0644 "$local_unit" "/etc/systemd/system/${SERVICE_NAME}.service"
        return 0
    fi
    cat > "/etc/systemd/system/${SERVICE_NAME}.service" <<EOF
[Unit]
Description=represents3 HTTPS Forward Proxy (HTTP/2 & HTTP/1.1)
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=${SERVICE_USER}
Group=${SERVICE_USER}
WorkingDirectory=${DATA_DIR}
ExecStart=${INSTALL_DIR}/${BINARY_NAME} --config ${CONFIG_DIR}/env

StateDirectory=${SERVICE_NAME}
StateDirectoryMode=0700

AmbientCapabilities=CAP_NET_BIND_SERVICE
CapabilityBoundingSet=CAP_NET_BIND_SERVICE

LimitNOFILE=1048576
KillSignal=SIGTERM
TimeoutStopSec=20s

Restart=on-failure
RestartSec=5s

NoNewPrivileges=true
PrivateTmp=true
ProtectSystem=strict
ProtectHome=true

StandardOutput=journal
StandardError=journal

[Install]
WantedBy=multi-user.target
EOF
}

install_service() {
    info "Configuring systemd service..."
    ensure_service_user_and_dirs
    check_ports
    write_service_unit

    systemctl daemon-reload
    systemctl enable "$SERVICE_NAME"
    systemctl restart "$SERVICE_NAME"

    sleep 2
    if systemctl is-active --quiet "$SERVICE_NAME"; then
        info "Service started successfully!"
    else
        warn "The service may have failed to start; check the logs: journalctl -u ${SERVICE_NAME} -n 50 --no-pager"
    fi
}

# ===================== Status information =====================
urlencode() {
    local LC_ALL=C s="$1" i c
    for (( i = 0; i < ${#s}; i++ )); do
        c="${s:i:1}"
        case "$c" in
            [A-Za-z0-9.~_-]) printf '%s' "$c" ;;
            *) printf '%%%02X' "'$c" ;;
        esac
    done
}

escape_dquote() {
    local s="$1"
    s="${s//\\/\\\\}"
    s="${s//\"/\\\"}"
    printf '%s' "$s"
}

quote_csv_field() {
    local s="$1"
    if [[ "$s" =~ [,\"[:space:]#\;] ]]; then
        printf '"%s"' "$(escape_dquote "$s")"
    else
        printf '%s' "$s"
    fi
}

show_info() {
    local ver domain primary_domain proxy_user proxy_pass listen_https listen_http port tag
    local url_user url_pass yaml_user yaml_pass csv_user csv_pass

    ver=$(get_installed_version)
    domain=$(get_env_val "PROXY_DOMAINS")
    primary_domain="${domain%%,*}"
    proxy_user=$(get_env_val "PROXY_USER")
    proxy_pass=$(get_env_val "PROXY_PASS")
    listen_https=$(get_env_val "LISTEN_HTTPS")
    listen_http=$(get_env_val "LISTEN_HTTP")
    port=$(extract_port "${listen_https:-:443}")
    port="${port:-443}"
    tag=$(set +o pipefail; LC_ALL=C tr -dc 'a-z0-9' </dev/urandom | head -c 6)

    url_user=$(urlencode "$proxy_user")
    url_pass=$(urlencode "$proxy_pass")
    yaml_user=$(escape_dquote "$proxy_user")
    yaml_pass=$(escape_dquote "$proxy_pass")
    csv_user=$(quote_csv_field "$proxy_user")
    csv_pass=$(quote_csv_field "$proxy_pass")

    echo ""
    echo -e "${CYAN}================================================${PLAIN}"
    echo -e "${CYAN}  represents3 HTTPS Forward Proxy Configuration${PLAIN}"
    echo -e "${CYAN}================================================${PLAIN}"
    echo ""
    echo -e "  Version:      ${GREEN}${ver}${PLAIN}"
    echo -e "  Domain:       ${GREEN}${domain}${PLAIN}"
    echo -e "  HTTPS port:   ${GREEN}${port}${PLAIN} (HTTP/2 & HTTP/1.1)"
    echo -e "  ACME port 80: ${GREEN}${listen_http:-:80}${PLAIN}"
    # Print credentials with %s: echo -e would interpret backslashes in them
    printf '  Username:     %b%s%b\n' "$GREEN" "$proxy_user" "$PLAIN"
    printf '  Password:     %b%s%b\n' "$GREEN" "$proxy_pass" "$PLAIN"
    echo ""
    echo -e "  ${YELLOW}Quantumult X node config:${PLAIN}"
    printf '%s\n' "  http=${primary_domain}:${port}, username=${csv_user}, password=${csv_pass}, over-tls=true, tls-verification=true, tls-host=${primary_domain}, udp-relay=false, tls13=true, tag=${tag}"
    echo ""
    echo -e "  ${YELLOW}Surge / Loon node config:${PLAIN}"
    printf '%s\n' "  ${tag} = https, ${primary_domain}, ${port}, ${csv_user}, ${csv_pass}, sni=${primary_domain}, tls13=true"
    echo ""
    echo -e "  ${YELLOW}Clash / Mihomo node config:${PLAIN}"
    printf '%s\n' "  - { name: \"${tag}\", type: http, server: \"${primary_domain}\", port: ${port}, username: \"${yaml_user}\", password: \"${yaml_pass}\", tls: true, sni: \"${primary_domain}\" }"
    echo ""
    echo -e "  ${YELLOW}Command-line HTTP/2 connectivity test:${PLAIN}"
    echo -e "  curl -I --proxy-http2 -x 'https://${url_user}:${url_pass}@${primary_domain}:${port}' https://www.cloudflare.com"
    echo ""
    echo -e "  ${YELLOW}Common management commands:${PLAIN}"
    echo -e "  systemctl status  ${SERVICE_NAME}      # Check status"
    echo -e "  systemctl restart ${SERVICE_NAME}      # Restart service"
    echo -e "  systemctl stop    ${SERVICE_NAME}      # Stop service"
    echo -e "  journalctl -u ${SERVICE_NAME} -f       # View logs"
    echo -e "  vim ${CONFIG_DIR}/env                   # Edit config"
    echo ""
    echo -e "${CYAN}================================================${PLAIN}"
    echo ""
}

# ===================== Uninstall =====================
uninstall() {
    info "Uninstalling represents3..."

    systemctl stop "$SERVICE_NAME" 2>/dev/null || true
    systemctl disable "$SERVICE_NAME" 2>/dev/null || true
    rm -f "/etc/systemd/system/${SERVICE_NAME}.service"
    systemctl daemon-reload 2>/dev/null || true

    rm -f "${INSTALL_DIR}/${BINARY_NAME}"

    local del_config=""
    prompt_read "Delete the config file, certificate cache and dedicated system user? [y/N]: " del_config || del_config=""
    if [[ "$del_config" =~ ^[Yy]$ ]]; then
        rm -rf "$CONFIG_DIR"
        rm -rf "$DATA_DIR"
        if id -u "$SERVICE_USER" &>/dev/null; then
            userdel "$SERVICE_USER" 2>/dev/null || true
        fi
        if getent group "$SERVICE_USER" &>/dev/null; then
            groupdel "$SERVICE_USER" 2>/dev/null || true
        fi
        info "Config file, certificate cache and system user deleted"
    else
        info "Kept the config file (${CONFIG_DIR}/env) and certificate cache (${DATA_DIR})"
    fi

    info "Uninstall complete!"
}

# ===================== Update =====================
update() {
    if [[ ! -f "/etc/systemd/system/${SERVICE_NAME}.service" ]]; then
        error "No installed ${SERVICE_NAME} service found; please install it first"
        exit 1
    fi

    local cur_ver latest_ver
    cur_ver=$(get_installed_version)
    info "Currently installed version: ${cur_ver}"

    install_dependencies
    latest_ver=$(get_latest_version)
    if [[ -n "$latest_ver" && "$cur_ver" == "$latest_ver" ]]; then
        local force=""
        prompt_read "Already on the latest version (${cur_ver}). Re-download, overwrite and refresh the service unit anyway? [y/N]: " force || force=""
        if [[ ! "$force" =~ ^[Yy]$ ]]; then
            info "Update cancelled"
            return 0
        fi
    fi

    download_and_install
    # Also refresh user permissions and the new systemd unit (for a smooth upgrade from the old v1.0.0)
    ensure_service_user_and_dirs
    write_service_unit
    systemctl daemon-reload
    systemctl restart "$SERVICE_NAME"

    sleep 2
    if systemctl is-active --quiet "$SERVICE_NAME"; then
        info "Updated and restarted successfully! Current version: $(get_installed_version)"
    else
        warn "The service failed to start after the update; check: journalctl -u ${SERVICE_NAME} -n 50 --no-pager"
    fi
}

# ===================== Main menu =====================
start_menu() {
    while true; do
        [[ -t 1 ]] && clear || true
        echo -e "${CYAN} ================================================== ${PLAIN}"
        echo -e "${CYAN}  represents3 - HTTPS Forward Proxy Management Script${PLAIN}"
        echo -e "${CYAN}  Project: https://github.com/yeahwu/represents3${PLAIN}"
        echo -e "${CYAN}  Current version: $(get_installed_version)${PLAIN}"
        echo -e "${CYAN}  Systems: Ubuntu / Debian / CentOS / RHEL / Arch${PLAIN}"
        echo -e "${CYAN} ================================================== ${PLAIN}"
        echo ""
        echo -e " ${GREEN}1.${PLAIN} Install represents3"
        echo -e " ${GREEN}2.${PLAIN} Update represents3"
        echo -e " ${GREEN}3.${PLAIN} Uninstall represents3"
        echo -e " ${GREEN}4.${PLAIN} Show service status"
        echo -e " ${GREEN}5.${PLAIN} Show configuration"
        echo -e " ${GREEN}6.${PLAIN} Restart service"
        echo -e " ${GREEN}7.${PLAIN} View live logs"
        echo -e " ${GREEN}0.${PLAIN} Exit"
        echo ""

        local num=""
        prompt_read "Enter a number [0-7]: " num || exit 0

        case "$num" in
            1)
                check_root
                check_systemd
                install_dependencies
                download_and_install
                configure
                install_service
                show_info
                break
                ;;
            2)
                check_root
                check_systemd
                update
                break
                ;;
            3)
                check_root
                check_systemd
                uninstall
                break
                ;;
            4)
                check_systemd
                systemctl status "$SERVICE_NAME" --no-pager || true
                break
                ;;
            5)
                check_root
                if [[ -f "${CONFIG_DIR}/env" ]]; then
                    show_info
                else
                    error "Config file not found; please install first"
                fi
                break
                ;;
            6)
                check_root
                check_systemd
                systemctl restart "$SERVICE_NAME"
                sleep 2
                if systemctl is-active --quiet "$SERVICE_NAME"; then
                    info "Service restarted"
                else
                    warn "The service is not healthy after restart; please check the logs"
                fi
                systemctl status "$SERVICE_NAME" --no-pager || true
                break
                ;;
            7)
                check_root
                check_systemd
                journalctl -u "$SERVICE_NAME" -f
                break
                ;;
            0)
                exit 0
                ;;
            *)
                error "Please enter a valid number [0-7]"
                sleep 1
                ;;
        esac
    done
}

# Support running subcommands directly (e.g. ./install.sh install | update | uninstall | status | info | restart | log)
case "${1:-}" in
    install)
        check_root
        check_systemd
        install_dependencies
        download_and_install
        configure
        install_service
        show_info
        ;;
    update)
        check_root
        check_systemd
        update
        ;;
    uninstall)
        check_root
        check_systemd
        uninstall
        ;;
    status)
        check_systemd
        systemctl status "$SERVICE_NAME" --no-pager || true
        ;;
    info)
        check_root
        [[ -f "${CONFIG_DIR}/env" ]] && show_info || { error "Config file not found; please install first"; exit 1; }
        ;;
    restart)
        check_root
        check_systemd
        systemctl restart "$SERVICE_NAME"
        systemctl status "$SERVICE_NAME" --no-pager || true
        ;;
    log|logs)
        check_root
        check_systemd
        journalctl -u "$SERVICE_NAME" -f
        ;;
    "")
        start_menu
        ;;
    *)
        echo "Usage: $0 [install|update|uninstall|status|info|restart|log]"
        exit 1
        ;;
esac
