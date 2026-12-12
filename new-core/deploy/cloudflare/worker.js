// WallCore public permanent endpoint on Cloudflare Workers.
// Farham 2026-12-13: connect to a special public permanent server,
// not our free hosts, not configs. Workers = permanent, public,
// global anycast, free tier. Exit country is wherever Cloudflare
// egresses (measured per connection, never claimed as a country).
// Same W1 wire + HMAC handshake as the Go core; TCP streams via
// cloudflare:sockets, DNS UDP via DoH (Workers has no UDP sockets).
import { connect } from 'cloudflare:sockets';
import { FrameParser, encodeFrame, parseAddr, FrameOpen, FrameData, FrameClose, FrameUDP, FramePing, FramePong } from './codec.js';

const MAX_STREAMS = 64;
async function hmac(secret, a, b) {
  const key = await crypto.subtle.importKey('raw', new TextEncoder().encode(secret), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
  const msg = new Uint8Array(a.length + b.length); msg.set(a); msg.set(b, a.length);
  return new Uint8Array(await crypto.subtle.sign('HMAC', key, msg));
}
const eq = (a, b) => a.length === b.length && a.every((v, i) => v === b[i]);

export default {
  async fetch(req, env) {
    const url = new URL(req.url);
    if (url.pathname === '/') return new Response('WallCore\n', { headers: { 'content-type': 'text/plain' } });
    if (url.pathname !== '/wallcore') return new Response('not found', { status: 404 });
    if (req.headers.get('Upgrade') !== 'websocket') return new Response('websocket required', { status: 426 });
    if (!env.WALLCORE_SECRET) return new Response('not configured', { status: 503 });
    const pair = new WebSocketPair(), [client, server] = Object.values(pair);
    server.accept();
    handle(server, env.WALLCORE_SECRET).catch(() => { try { server.close(1011); } catch {} });
    return new Response(null, { status: 101, webSocket: client });
  }
};

async function handle(ws, secret) {
  const send = f => { try { ws.send(encodeFrame(f)); } catch {} };
  const streams = new Map(), pending = new Map();
  let authed = false, hsBuf = new Uint8Array(0);
  const nonce = crypto.getRandomValues(new Uint8Array(32));
  ws.send(nonce);
  const parser = new FrameParser();
  const queue = [];
  let wake; const nextMsg = () => queue.length ? Promise.resolve(queue.shift()) : new Promise(r => wake = r);
  ws.addEventListener('message', e => { const d = new Uint8Array(e.data); if (wake) { const w = wake; wake = null; w(d); } else queue.push(d); });
  const closed = new Promise(r => ws.addEventListener('close', () => r(null)));
  while (true) {
    const chunk = await Promise.race([nextMsg(), closed]);
    if (!chunk) break;
    if (!authed) {
      const b = new Uint8Array(hsBuf.length + chunk.length); b.set(hsBuf); b.set(chunk, hsBuf.length); hsBuf = b;
      if (hsBuf.length < 64) continue;
      const clientNonce = hsBuf.slice(0, 32), got = hsBuf.slice(32, 64), rest = hsBuf.slice(64);
      if (!eq(got, await hmac(secret, nonce, clientNonce))) { ws.close(1008, 'bad proof'); return; }
      ws.send(await hmac(secret, clientNonce, nonce));
      authed = true;
      if (rest.length) queue.unshift(rest);
      continue;
    }
    for (const f of parser.push(chunk)) {
      if (f.type === FramePing) send({ type: FramePong, stream: f.stream });
      else if (f.type === FrameOpen) {
        if (streams.size >= MAX_STREAMS) { send({ type: FrameClose, stream: f.stream }); continue; }
        openStream(f, streams, pending, send);
      } else if (f.type === FrameData) {
        const s = streams.get(f.stream);
        if (s) s.writer.write(f.data).catch(() => {});
        else pending.set(f.stream, [...(pending.get(f.stream) || []), f.data]);
      } else if (f.type === FrameClose) {
        const s = streams.get(f.stream); streams.delete(f.stream);
        if (s) { s.writer.close().catch(() => {}); s.socket.close().catch(() => {}); }
      } else if (f.type === FrameUDP) {
        dnsOverHttps(f, send).catch(() => {});
      }
    }
  }
  for (const s of streams.values()) s.socket.close().catch(() => {});
}

async function openStream(f, streams, pending, send) {
  try {
    const { hostname, port } = parseAddr(f.addr);
    const socket = connect({ hostname, port });
    const writer = socket.writable.getWriter();
    streams.set(f.stream, { socket, writer });
    for (const q of pending.get(f.stream) || []) await writer.write(q);
    pending.delete(f.stream);
    const reader = socket.readable.getReader();
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      for (let o = 0; o < value.length; o += 32768)
        send({ type: FrameData, stream: f.stream, data: value.slice(o, o + 32768) });
    }
  } catch { /* dial/read failure -> close frame below */ }
  streams.delete(f.stream);
  send({ type: FrameClose, stream: f.stream });
}

async function dnsOverHttps(f, send) {
  const { port } = parseAddr(f.addr);
  if (port !== 53) return; // Workers: no UDP; only DNS is relayed, via DoH
  const r = await fetch('https://cloudflare-dns.com/dns-query', {
    method: 'POST', headers: { 'content-type': 'application/dns-message', accept: 'application/dns-message' }, body: f.data
  });
  if (r.ok) send({ type: FrameUDP, addr: f.addr, data: new Uint8Array(await r.arrayBuffer()) });
}
