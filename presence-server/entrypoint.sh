#!/bin/sh
set -e
UUID="${XRAY_UUID:-00000000-0000-0000-0000-000000000000}"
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
/usr/bin/xray run -c /tmp/xray-config.json &
exec /usr/bin/caddy run --config /Caddyfile --adapter caddyfile
