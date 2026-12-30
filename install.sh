#!/usr/bin/env bash
# AI-Shield 安装脚本（Linux + systemd + nginx）
# 拓扑：公网 -> nginx(TLS/deny.conf) -> AI-Shield(127.0.0.1:8080) -> 原 Web 应用(127.0.0.1:8081)
set -euo pipefail
SRC="$(cd "$(dirname "$0")" && pwd)"
DEST="${SHIELD_DIR:-/opt/ai-shield}"

command -v node >/dev/null || { echo "需要 Node.js 16+"; exit 1; }
[ "$(id -u)" -eq 0 ] || { echo "请用 root 运行（需要写 systemd 与 nginx 配置）"; exit 1; }

mkdir -p "$DEST/logs" "$DEST/public"
cp "$SRC/shield.js" "$SRC/config.json" "$DEST/"
cp "$SRC/public/index.html" "$DEST/public/"
chmod 755 "$DEST/shield.js"
chmod 600 "$DEST/config.json" 2>/dev/null || true

cat >/etc/systemd/system/ai-shield.service <<EOF
[Unit]
Description=AI-Shield local proxy for AI attack-agent detection
After=network.target

[Service]
Type=simple
WorkingDirectory=$DEST
ExecStart=/usr/bin/env node $DEST/shield.js
Restart=always
RestartSec=2
NoNewPrivileges=true
LimitNOFILE=65535

[Install]
WantedBy=multi-user.target
EOF

systemctl daemon-reload
systemctl enable --now ai-shield
sleep 1
systemctl --no-pager status ai-shield || true

TOKEN=$(node -e "console.log(require('$DEST/config.json').adminToken || '')")
echo
echo "============================================================"
echo " AI-Shield 已安装到 $DEST"
echo " 看板（仅本机）: http://127.0.0.1:9090/__shield/"
echo " 看板令牌      : $TOKEN"
echo " 日志目录      : $DEST/logs"
echo "============================================================"
echo
echo "接下来两步："
echo "1) 把原 Web 应用改到 127.0.0.1:8081（或改 config.json 的 backendPort）"
echo "2) 参考 nginx.example.conf：在 nginx server{} 顶部 include $DEST/logs/deny.conf;"
echo "   并把 location / 改为 proxy_pass http://127.0.0.1:8080;"
echo "   同时把 config.json 里的 trustProxy 设为 true（trustedProxies 保留 127.0.0.1）"
echo "   然后 nginx -t && systemctl reload nginx"
