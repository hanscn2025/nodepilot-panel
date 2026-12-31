#!/usr/bin/env bash
# NodePilot agent 安装 / 更新
#   curl -fsSL https://<面板域名>/install.sh | bash -s -- <令牌>
# 只更新 agent 程序（不改令牌）：
#   curl -fsSL https://<面板域名>/install.sh | bash -s -- --update <面板地址>
set -euo pipefail
[[ $EUID -eq 0 ]] || { echo "请用 root 运行"; exit 1; }
command -v systemctl >/dev/null || { echo "需要 systemd 的系统（Debian / Ubuntu / CentOS / Rocky / Alma）"; exit 1; }
case "$(uname -m)" in x86_64|amd64|aarch64|arm64) ;; *) echo "不支持的 CPU 架构：$(uname -m)"; exit 1;; esac
need=()
for c in curl python3 openssl ss; do command -v $c >/dev/null || need+=("$c"); done
if (( ${#need[@]} )); then
  echo "安装依赖：${need[*]}"
  # 只装缺的：RHEL 9 系自带 curl-minimal，再装 curl 会冲突
  if command -v apt-get >/dev/null; then
    export DEBIAN_FRONTEND=noninteractive
    apt-get update -qq || echo "软件源没有全部更新成功，继续尝试安装"      # 某个第三方源失效、系统已停止维护时也能装
    apt-get install -y -qq ca-certificates "${need[@]/#ss/iproute2}" >/dev/null
  elif command -v dnf >/dev/null; then dnf install -y -q ca-certificates "${need[@]/#ss/iproute}"
  elif command -v yum >/dev/null; then yum install -y -q ca-certificates "${need[@]/#ss/iproute}"
  else echo "缺少 ${need[*]}，请先手动安装"; exit 1; fi
  for c in curl python3 openssl ss; do command -v $c >/dev/null || { echo "依赖安装失败：$c"; exit 1; }; done
fi

if [[ "${1:-}" == "--update" ]]; then
  PANEL="${2:?缺少面板地址}"
else
  TOKEN="${1:?用法：bash install.sh <令牌> [面板地址]}"
  PANEL="${2:-__PANEL__}"
fi
PANEL="${PANEL%/}"
[[ "$PANEL" == https://* ]] || { echo "面板地址不对：$PANEL"; exit 1; }

mkdir -p /opt/nodepilot /etc/nodepilot /var/lib/nodepilot
chmod 700 /etc/nodepilot
# xray 不用 root 跑：单独的系统用户，只能读状态目录里的 xray 配置和证书（agent 的令牌在 /etc/nodepilot，读不到）
id np-xray >/dev/null 2>&1 || useradd --system --no-create-home --shell "$(command -v nologin || echo /bin/false)" np-xray
chown root:np-xray /var/lib/nodepilot && chmod 750 /var/lib/nodepilot
for f in xray.json cf.key hy2.key; do
  [[ -f /var/lib/nodepilot/$f ]] && chown root:np-xray /var/lib/nodepilot/$f && chmod 640 /var/lib/nodepilot/$f
done
curl -fsSL "$PANEL/agent.py" -o /opt/nodepilot/agent.py.new
python3 -m py_compile /opt/nodepilot/agent.py.new
mv /opt/nodepilot/agent.py.new /opt/nodepilot/agent.py

if [[ -n "${TOKEN:-}" ]]; then
  umask 077
  printf '{"panel": "%s", "token": "%s"}\n' "$PANEL" "$TOKEN" > /etc/nodepilot/agent.json
elif [[ -f /etc/nodepilot/agent.json ]]; then
  # 升级时顺便改成这次给的面板地址（面板换域名后，在 VPS 上跑一次升级命令即可）
  python3 - "$PANEL" <<'PY'
import json, sys
p = "/etc/nodepilot/agent.json"
c = json.load(open(p))
if c.get("panel") != sys.argv[1]:
    c["panel"] = sys.argv[1]
    json.dump(c, open(p, "w"))
    print("面板地址已改为", sys.argv[1])
PY
fi

XRAY_UNIT_OLD=$(cat /etc/systemd/system/nodepilot-xray.service 2>/dev/null || true)
cat > /etc/systemd/system/nodepilot-xray.service <<'EOF'
[Unit]
Description=NodePilot xray
After=network-online.target
[Service]
ExecStart=/opt/nodepilot/np-xray run -c /var/lib/nodepilot/xray.json
User=np-xray
Group=np-xray
AmbientCapabilities=CAP_NET_BIND_SERVICE
CapabilityBoundingSet=CAP_NET_BIND_SERVICE
NoNewPrivileges=true
ProtectSystem=strict
ProtectHome=true
PrivateTmp=true
Restart=on-failure
RestartSec=3
LimitNOFILE=65535
[Install]
WantedBy=multi-user.target
EOF

cat > /etc/systemd/system/nodepilot-agent.service <<'EOF'
[Unit]
Description=NodePilot agent
After=network-online.target
Wants=network-online.target
[Service]
Environment=LC_ALL=C.UTF-8
ExecStart=/usr/bin/python3 -u /opt/nodepilot/agent.py
Restart=always
RestartSec=10
[Install]
WantedBy=multi-user.target
EOF

systemctl daemon-reload
systemctl enable nodepilot-xray >/dev/null 2>&1 || true
# 只有服务文件变了才重启 xray：平时升级 agent 不让用户断线（配置有变化时 agent 自己会重启它）
if [[ "$XRAY_UNIT_OLD" != "$(cat /etc/systemd/system/nodepilot-xray.service)" ]] && systemctl is-active --quiet nodepilot-xray; then
  systemctl restart nodepilot-xray
fi
systemctl enable --now nodepilot-agent >/dev/null
systemctl restart nodepilot-agent
echo "NodePilot agent 已安装并启动。查看日志：journalctl -u nodepilot-agent -f"
