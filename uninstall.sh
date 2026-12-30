#!/usr/bin/env bash
# 停止并移除 AI-Shield 服务，保留 /opt/ai-shield 数据与日志
set -euo pipefail
[ "$(id -u)" -eq 0 ] || { echo "请用 root 运行"; exit 1; }
systemctl disable --now ai-shield || true
rm -f /etc/systemd/system/ai-shield.service
systemctl daemon-reload
echo "已停止 AI-Shield；配置与日志仍保留在 ${SHIELD_DIR:-/opt/ai-shield}，nginx 里的 include 与 proxy_pass 需手工还原。"
