FROM caddy:2-alpine AS caddy
FROM teddysun/xray:latest
COPY --from=caddy /usr/bin/caddy /usr/bin/caddy
COPY presence /usr/bin/presence
COPY wallcore-server /usr/bin/wallcore-server
COPY entrypoint.sh /entrypoint.sh
COPY Caddyfile /Caddyfile
RUN chmod +x /entrypoint.sh /usr/bin/presence /usr/bin/wallcore-server
ENTRYPOINT ["/entrypoint.sh"]
