#!/usr/bin/env bash
set -euo pipefail

# YNet2 One-Click Linux Server Installer
# Usage:
#   curl -fsSL https://raw.githubusercontent.com/whypuss/ynet2/main/install.sh | sudo bash
#   curl -fsSL https://raw.githubusercontent.com/whypuss/ynet2/main/install.sh | sudo PORT=8443 MODE=hybrid bash

REPO="whypuss/ynet2"
INSTALL_DIR="/usr/local/bin"
CONF_DIR="/etc/ynet2"
PORT="${PORT:-443}"
MODE="${MODE:-hybrid}"
UP_MBPS="${UP_MBPS:-0}"
MASQ="${MASQ:-}"

if [[ "${EUID}" -ne 0 ]]; then
  echo "[ynet2] Please run as root (sudo bash)." >&2
  exit 1
fi

ARCH="$(uname -m)"
case "$ARCH" in
  x86_64|amd64)   GOARCH="amd64" ;;
  aarch64|arm64)  GOARCH="arm64" ;;
  *)
    echo "[ynet2] Unsupported arch: $ARCH" >&2
    exit 1
    ;;
esac

echo "[ynet2] Installing YNet2 (linux-${GOARCH})..."
mkdir -p "${CONF_DIR}"

LATEST_URL="https://github.com/${REPO}/releases/latest/download/ynet2-linux-${GOARCH}"
if ! curl -fsSL "${LATEST_URL}" -o "${INSTALL_DIR}/ynet2.tmp"; then
  echo "[ynet2] Release binary not found yet; attempting local Go build..."
  if ! command -v go >/dev/null 2>&1; then
    echo "[ynet2] Neither release binary nor Go toolchain available." >&2
    exit 1
  fi
  TMPDIR="$(mktemp -d)"
  trap 'rm -rf "$TMPDIR"' EXIT
  git clone --depth=1 "https://github.com/${REPO}.git" "$TMPDIR/ynet2"
  (cd "$TMPDIR/ynet2" && CGO_ENABLED=0 go build -ldflags="-s -w" -o "${INSTALL_DIR}/ynet2.tmp" ./cmd/ynet2)
fi
chmod +x "${INSTALL_DIR}/ynet2.tmp"
mv "${INSTALL_DIR}/ynet2.tmp" "${INSTALL_DIR}/ynet2"

# Generate or reuse token
if [[ -f "${CONF_DIR}/token" ]]; then
  TOKEN="$(cat "${CONF_DIR}/token")"
else
  TOKEN="$("${INSTALL_DIR}/ynet2" keygen)"
  echo "${TOKEN}" > "${CONF_DIR}/token"
  chmod 600 "${CONF_DIR}/token"
fi

# Generate or reuse self-signed ECDSA cert + pinSHA256
if [[ ! -f "${CONF_DIR}/cert.pem" || ! -f "${CONF_DIR}/key.pem" ]]; then
  openssl ecparam -name prime256v1 -genkey -noout -out "${CONF_DIR}/key.pem" >/dev/null 2>&1
  openssl req -new -x509 -key "${CONF_DIR}/key.pem" -out "${CONF_DIR}/cert.pem" -days 3650 -subj "/CN=localhost" >/dev/null 2>&1
  chmod 600 "${CONF_DIR}/key.pem"
fi
PIN_SHA256="$(openssl x509 -in "${CONF_DIR}/cert.pem" -outform der | sha256sum | awk '{print $1}')"

# Tune Linux kernel buffers + BBR if available
sysctl -w net.core.rmem_max=16777216 >/dev/null 2>&1 || true
sysctl -w net.core.wmem_max=16777216 >/dev/null 2>&1 || true
sysctl -w net.ipv4.tcp_congestion_control=bbr >/dev/null 2>&1 || true

EXEC_CMD="${INSTALL_DIR}/ynet2 server -listen :${PORT} -token ${TOKEN} -cert ${CONF_DIR}/cert.pem -key ${CONF_DIR}/key.pem -mode ${MODE} -up-mbps ${UP_MBPS}"
if [[ -n "${MASQ}" ]]; then
  EXEC_CMD="${EXEC_CMD} -masquerade ${MASQ}"
fi

cat > /etc/systemd/system/ynet2.service <<EOF
[Unit]
Description=YNet2 Zero-Work Hybrid Proxy Server
After=network.target

[Service]
Type=simple
ExecStart=${EXEC_CMD}
Restart=always
RestartSec=2
LimitNOFILE=1048576

[Install]
WantedBy=multi-user.target
EOF

systemctl daemon-reload
systemctl enable --now ynet2

PUB_IP="$(curl -4 -fsSL --max-time 3 https://api.ipify.org 2>/dev/null || hostname -I | awk '{print $1}')"
HOST_TAG="$(hostname -s 2>/dev/null || echo ynet2)"
SHARE_URI="ynet2://${TOKEN}@${PUB_IP}:${PORT}/?mode=${MODE}&pinSHA256=${PIN_SHA256}#${HOST_TAG}"

echo ""
echo "============================================================"
echo "  YNet2 Server Installed & Running!"
echo "============================================================"
echo "  Port      : ${PORT} (TCP + UDP)"
echo "  Mode      : ${MODE}"
echo "  PinSHA256 : ${PIN_SHA256}"
echo "  Share URI :"
echo "  ${SHARE_URI}"
echo "============================================================"
