#!/bin/sh
set -e
UUID="${XRAY_UUID:-}"
# Fail closed: never serve VLESS with a known zero UUID.
if [ -z "$UUID" ] || [ "$UUID" = "00000000-0000-0000-0000-000000000000" ]; then
  echo "XRAY_UUID missing" >&2; exit 1
fi
cat > /tmp/xray-config.json <<EOF2
{
  "log": {"loglevel": "warning"},
  "inbounds": [{
    "port": 8081,
    "protocol": "vless",
    "settings": {"clients": [{"id": "$UUID"}], "decryption": "none"},
    "streamSettings": {"network": "ws", "wsSettings": {"path": "/vless"}}
  }],
  "outbounds": [{"protocol": "freedom"}]
}
EOF2
/usr/bin/presence &
if [ -n "${WALLCORE_SECRET:-}" ]; then /usr/bin/wallcore-server -http :8083 & fi
/usr/bin/xray run -c /tmp/xray-config.json &
exec /usr/bin/caddy run --config /Caddyfile --adapter caddyfile
