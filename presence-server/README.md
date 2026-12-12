# WallWeb presence (online count)

Tiny Go counter deployed inside the existing free Stackap project
`wallweb-0721` (1 free app slot, shared with its xray) at
`https://wallweb-0721.stackap.com/presence`.

- `POST /presence {"id":"<64 hex sha256 of random install id>"}`
  -> `{"online":N}`; id kept in memory only, 90s TTL.
- `GET /presence` -> `{"online":N}` without registering.
- No IP/name/history stored or logged. App heartbeats every 30s
  only while the home screen is visible.

Build: `CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -ldflags='-s -w' -o presence main.go`
then tar.gz {Dockerfile,Caddyfile,entrypoint.sh,presence} and
POST to Stackap `/v1/projects/wallweb-0721/deployments?allow_undo=1`
with the account token. XRAY_UUID env stays server-side, so the
xray config on the same host keeps working. A panel redeploy of
that project would overwrite this (panel template has no presence).
