/**
 * atur traffic relay — Cloudflare Worker.
 *
 * Not the DNS worker. This one carries bytes:
 *   GET  /health          liveness, no secrets
 *   GET  /ws              WebSocket multiplex (fast path, no base64)
 *   POST /fetch or POST / encrypted HTTP fetch (GAS hop + fallback)
 *
 * Secret: RELAY_KEY = same base64 32-byte AES-256-GCM key as atur-dns.
 * Deploy on a custom domain (Orange Cloud). *.workers.dev is often blocked.
 *
 * WebSocket frames (one binary message = one frame):
 *   1 OPEN   u32be id, u16be hostLen, host, u16be port
 *   2 DATA   u32be id, payload
 *   3 CLOSE  u32be id
 *   4 READY  u32be id, u16be code   (server → client, 0 = connected)
 *
 * POST body is AES-GCM (12-byte nonce || ciphertext), same layout as the DNS
 * worker. JSON `{ "d": "<base64>" }` is accepted only so Apps Script can hop
 * without a second encoding inside the ciphertext.
 */

import { connect } from "cloudflare:sockets";

/** TCP sessions for the Apps Script hop (same isolate). */
const pipes = new Map();

const MAX_STREAMS = 64;
const MAX_FRAME = 64 * 1024;
const FETCH_BODY_CAP = 8 * 1024 * 1024;
const CACHE_TTL_MAX = 3600;
const CACHE_TTL_STATIC = 300;

const SKIP_REQ = new Set([
  "connection",
  "proxy-connection",
  "keep-alive",
  "transfer-encoding",
  "upgrade",
  "te",
  "trailer",
  "host",
  "content-length",
  "proxy-authorization",
  "x-forwarded-for",
  "x-real-ip",
  "forwarded",
  "via",
  "cf-connecting-ip",
]);

export default {
  async fetch(request, env, ctx) {
    const url = new URL(request.url);

    if (request.method === "GET" && url.pathname === "/health") {
      return Response.json(
        { ok: true, proxy: "atur-relay-1", ws: true, fetch: true },
        { headers: { "cache-control": "no-store" } },
      );
    }

    if (!env.RELAY_KEY) {
      return new Response("relay unavailable", { status: 503 });
    }

    if (
      request.headers.get("upgrade") === "websocket" &&
      (url.pathname === "/ws" || url.pathname === "/")
    ) {
      if (!keyOk(env.RELAY_KEY, request.headers.get("x-relay-key"))) {
        return new Response("unauthorized", { status: 401 });
      }
      return acceptTunnel();
    }

    if (request.method === "POST" && (url.pathname === "/fetch" || url.pathname === "/")) {
      return handleFetch(request, env, ctx);
    }

    return new Response("not found", { status: 404 });
  },
};

function acceptTunnel() {
  const pair = new WebSocketPair();
  const client = pair[0];
  const server = pair[1];
  server.accept();

  /** @type {Map<number, {writer: WritableStreamDefaultWriter, chain: Promise<void>}>} */
  const streams = new Map();

  server.addEventListener("message", (event) => {
    const bytes = event.data instanceof ArrayBuffer
      ? new Uint8Array(event.data)
      : new Uint8Array(event.data.buffer || event.data);
    onFrame(server, streams, bytes).catch(() => {});
  });

  const shutdown = () => {
    for (const [id, st] of streams) {
      streams.delete(id);
      st.writer.close().catch(() => {});
    }
  };
  server.addEventListener("close", shutdown);
  server.addEventListener("error", shutdown);

  return new Response(null, { status: 101, webSocket: client });
}

async function onFrame(ws, streams, bytes) {
  if (bytes.length < 5 || bytes.length > 5 + MAX_FRAME) return;
  const id = readU32(bytes, 1);
  const op = bytes[0];

  if (op === 1) {
    if (streams.size >= MAX_STREAMS) {
      ws.send(readyFrame(id, 1));
      return;
    }
    if (bytes.length < 9) return;
    const hostLen = (bytes[5] << 8) | bytes[6];
    const hostEnd = 7 + hostLen;
    if (hostEnd + 2 > bytes.length) return;
    const host = new TextDecoder().decode(bytes.subarray(7, hostEnd));
    const port = (bytes[hostEnd] << 8) | bytes[hostEnd + 1];
    if (!port || blockedTarget(host)) {
      ws.send(readyFrame(id, 1));
      return;
    }
    try {
      const socket = connect({ hostname: host, port });
      const writer = socket.writable.getWriter();
      streams.set(id, { writer, chain: Promise.resolve() });
      ws.send(readyFrame(id, 0));
      pumpDown(ws, streams, id, socket.readable);
    } catch {
      streams.delete(id);
      ws.send(readyFrame(id, 1));
    }
    return;
  }

  const st = streams.get(id);
  if (!st) return;

  if (op === 2) {
    const payload = bytes.slice(5);
    st.chain = st.chain
      .then(() => st.writer.write(payload))
      .catch(() => {
        streams.delete(id);
        try { ws.send(closeFrame(id)); } catch { /* closed */ }
      });
    return;
  }

  if (op === 3) {
    streams.delete(id);
    st.writer.close().catch(() => {});
  }
}

async function pumpDown(ws, streams, id, readable) {
  const reader = readable.getReader();
  try {
    while (streams.has(id)) {
      const { done, value } = await reader.read();
      if (done) break;
      let off = 0;
      while (off < value.byteLength) {
        const end = Math.min(off + 16384, value.byteLength);
        ws.send(dataFrame(id, value.subarray(off, end)));
        off = end;
      }
    }
  } catch {
    /* peer closed */
  } finally {
    streams.delete(id);
    try { reader.releaseLock(); } catch { /* already released */ }
    try { ws.send(closeFrame(id)); } catch { /* ws gone */ }
  }
}

async function handleFetch(request, env, ctx) {
  const raw = new Uint8Array(await request.arrayBuffer());
  if (raw.length > FETCH_BODY_CAP + 64) {
    return new Response("payload too large", { status: 413 });
  }

  let asJson = false;
  let blob = raw;
  const ctype = request.headers.get("content-type") || "";
  if (ctype.includes("application/json")) {
    asJson = true;
    try {
      const obj = JSON.parse(new TextDecoder().decode(raw));
      blob = base64ToBytes(obj.d);
    } catch {
      return new Response("bad request", { status: 400 });
    }
  }

  const keyBytes = base64ToBytes(env.RELAY_KEY);
  const plain = await decrypt(blob, keyBytes);
  if (!plain) return new Response("unauthorized", { status: 401 });

  // 0xA7 = TCP pipe frame (Apps Script hop). Anything else is an HTTP fetch.
  if (plain[0] === 0xa7) {
    const out = await pipeExchange(plain.subarray(1));
    return seal(out, keyBytes, asJson);
  }

  const parsed = parseFetchPlain(plain);
  if (!parsed) return new Response("bad request", { status: 400 });
  if (blockedTarget(parsed.hostname)) {
    return seal(encodeFetchResult(403, [], new Uint8Array()), keyBytes, asJson);
  }

  const cache = caches.default;
  const cacheKey = parsed.cacheable ? await cacheRequest(parsed.url, keyBytes) : null;
  if (cacheKey) {
    const hit = await cache.match(cacheKey);
    if (hit) {
      return seal(new Uint8Array(await hit.arrayBuffer()), keyBytes, asJson);
    }
  }

  const headers = new Headers();
  for (const [name, value] of parsed.headers) {
    if (!SKIP_REQ.has(name.toLowerCase())) headers.append(name, value);
  }

  let upstream;
  try {
    upstream = await fetch(parsed.url, {
      method: parsed.method,
      headers,
      body: parsed.body.byteLength && parsed.method !== "GET" && parsed.method !== "HEAD"
        ? parsed.body
        : undefined,
      redirect: "manual",
    });
  } catch (err) {
    const msg = new TextEncoder().encode(String(err));
    return seal(encodeFetchResult(502, [], msg), keyBytes, asJson);
  }

  const outHeaders = [];
  upstream.headers.forEach((value, name) => {
    const lower = name.toLowerCase();
    if (lower === "content-length" || lower === "content-encoding" || lower === "transfer-encoding") {
      return;
    }
    if (SKIP_REQ.has(lower)) return;
    outHeaders.push([name, value]);
  });

  const body = new Uint8Array(await upstream.arrayBuffer());
  const encoded = encodeFetchResult(upstream.status, outHeaders, body);
  const ttl = cacheKey ? cacheTtl(upstream, body.byteLength) : 0;
  if (cacheKey && ttl > 0) {
    const stored = new Response(encoded, {
      headers: { "cache-control": `public, max-age=${ttl}` },
    });
    // waitUntil is not passed in; put is still best-effort.
    ctx.waitUntil(cache.put(cacheKey, stored).catch(() => {}));
  }
  return seal(encoded, keyBytes, asJson);
}

async function pipeExchange(body) {
  if (body.length < 5) return pipeReady(0, 1, new Uint8Array());
  const op = body[0];
  const id = readU32(body, 1);

  if (op === 1) {
    if (body.length < 9 || pipes.has(id) || pipes.size >= MAX_STREAMS) {
      return pipeReady(id, 1, new Uint8Array());
    }
    const hostLen = (body[5] << 8) | body[6];
    const hostEnd = 7 + hostLen;
    if (hostEnd + 2 > body.length) return pipeReady(id, 1, new Uint8Array());
    const host = new TextDecoder().decode(body.subarray(7, hostEnd));
    const port = (body[hostEnd] << 8) | body[hostEnd + 1];
    if (!port || blockedTarget(host)) return pipeReady(id, 1, new Uint8Array());
    try {
      const socket = connect({ hostname: host, port });
      const writer = socket.writable.getWriter();
      const extra = body.subarray(hostEnd + 2);
      if (extra.length) await writer.write(extra);
      const st = attachPipe(socket, writer);
      pipes.set(id, st);
      const drained = await drainPipe(st, 350);
      return pipeReady(id, 0, drained);
    } catch {
      pipes.delete(id);
      return pipeReady(id, 1, new Uint8Array());
    }
  }

  const st = pipes.get(id);
  if (!st) return pipeReady(id, 1, new Uint8Array());

  if (op === 3) {
    pipes.delete(id);
    st.writer.close().catch(() => {});
    return pipeReady(id, 0, new Uint8Array());
  }

  if (op === 2) {
    const payload = body.subarray(5);
    if (payload.length) {
      const bytes = payload.slice();
      st.chain = st.chain.then(() => st.writer.write(bytes)).catch(() => {
        st.eof = true;
      });
      await st.chain;
    }
  }

  const drained = await drainPipe(st, op === 5 ? 400 : 200);
  if (st.eof) {
    pipes.delete(id);
    return pipeClose(id, drained);
  }
  return pipeBytes(id, drained);
}

function attachPipe(socket, writer) {
  const st = {
    writer,
    chain: Promise.resolve(),
    chunks: [],
    waiters: [],
    eof: false,
  };
  const reader = socket.readable.getReader();
  (async () => {
    try {
      while (true) {
        const { done, value } = await reader.read();
        if (done) break;
        st.chunks.push(value);
        wake(st);
      }
    } catch {
      /* reset */
    }
    st.eof = true;
    wake(st);
  })();
  return st;
}

function wake(st) {
  const waiters = st.waiters.splice(0);
  for (const fn of waiters) fn();
}

function drainPipe(st, ms) {
  if (st.chunks.length || st.eof) return Promise.resolve(takeChunks(st));
  return new Promise((resolve) => {
    const timer = setTimeout(() => resolve(takeChunks(st)), ms);
    st.waiters.push(() => {
      clearTimeout(timer);
      resolve(takeChunks(st));
    });
  });
}

function takeChunks(st) {
  const parts = st.chunks.splice(0);
  let n = 0;
  for (const p of parts) n += p.length;
  const out = new Uint8Array(n);
  let o = 0;
  for (const p of parts) {
    out.set(p, o);
    o += p.length;
  }
  return out;
}

function pipeReady(id, code, bytes) {
  const out = new Uint8Array(7 + bytes.length);
  out[0] = 4;
  writeU32(out, 1, id);
  out[5] = code >> 8;
  out[6] = code;
  out.set(bytes, 7);
  return out;
}

function pipeBytes(id, bytes) {
  const out = new Uint8Array(5 + bytes.length);
  out[0] = 2;
  writeU32(out, 1, id);
  out.set(bytes, 5);
  return out;
}

function pipeClose(id, bytes) {
  const out = pipeBytes(id, bytes);
  out[0] = 3;
  return out;
}

function writeU32(b, o, id) {
  b[o] = id >>> 24;
  b[o + 1] = id >>> 16;
  b[o + 2] = id >>> 8;
  b[o + 3] = id;
}

function parseFetchPlain(plain) {
  if (plain.length < 4 || plain[0] !== 1) return null;
  let o = 1;
  const methodLen = plain[o];
  o += 1;
  if (o + methodLen + 2 > plain.length) return null;
  const method = new TextDecoder().decode(plain.subarray(o, o + methodLen)).toUpperCase();
  o += methodLen;
  const urlLen = (plain[o] << 8) | plain[o + 1];
  o += 2;
  if (o + urlLen + 2 > plain.length) return null;
  const url = new TextDecoder().decode(plain.subarray(o, o + urlLen));
  o += urlLen;
  let hostname = "";
  try {
    const u = new URL(url);
    if (u.protocol !== "http:" && u.protocol !== "https:") return null;
    hostname = u.hostname;
  } catch {
    return null;
  }
  const hdrLen = (plain[o] << 8) | plain[o + 1];
  o += 2;
  if (o + hdrLen > plain.length) return null;
  const headers = [];
  const hdrEnd = o + hdrLen;
  let cacheable = method === "GET";
  while (o + 3 <= hdrEnd) {
    const nlen = plain[o];
    o += 1;
    if (o + nlen + 2 > hdrEnd) return null;
    const name = new TextDecoder().decode(plain.subarray(o, o + nlen));
    o += nlen;
    const vlen = (plain[o] << 8) | plain[o + 1];
    o += 2;
    if (o + vlen > hdrEnd) return null;
    const value = new TextDecoder().decode(plain.subarray(o, o + vlen));
    o += vlen;
    headers.push([name, value]);
    const lower = name.toLowerCase();
    if (
      lower === "authorization" ||
      lower === "cookie" ||
      lower === "range" ||
      lower === "cache-control" && /no-store|no-cache/i.test(value)
    ) {
      cacheable = false;
    }
  }
  return { method, url, hostname, headers, body: plain.subarray(hdrEnd), cacheable };
}

function encodeFetchResult(status, headers, body) {
  let hdrBytes = 0;
  const encoded = headers.map(([name, value]) => {
    const nb = new TextEncoder().encode(name);
    const vb = new TextEncoder().encode(value);
    hdrBytes += 1 + nb.length + 2 + vb.length;
    return [nb, vb];
  });
  const out = new Uint8Array(1 + 2 + 2 + hdrBytes + body.length);
  out[0] = 1;
  out[1] = status >> 8;
  out[2] = status;
  out[3] = hdrBytes >> 8;
  out[4] = hdrBytes;
  let o = 5;
  for (const [nb, vb] of encoded) {
    out[o++] = nb.length;
    out.set(nb, o);
    o += nb.length;
    out[o++] = vb.length >> 8;
    out[o++] = vb.length;
    out.set(vb, o);
    o += vb.length;
  }
  out.set(body, o);
  return out;
}

function cacheTtl(response, size) {
  if (response.status !== 200 || size > 1024 * 1024 || response.headers.has("set-cookie")) return 0;
  const cc = response.headers.get("cache-control") || "";
  if (/\b(?:private|no-store|no-cache)\b/i.test(cc)) return 0;
  const m = cc.match(/(?:s-maxage|max-age)\s*=\s*(\d+)/i);
  if (m) return Math.min(Number(m[1]), CACHE_TTL_MAX);
  const ct = (response.headers.get("content-type") || "").toLowerCase();
  if (
    ct.startsWith("image/") ||
    ct.startsWith("font/") ||
    ct.includes("javascript") ||
    ct.includes("text/css") ||
    ct.includes("wasm")
  ) {
    return CACHE_TTL_STATIC;
  }
  return 0;
}

async function cacheRequest(targetUrl, keyBytes) {
  const key = await crypto.subtle.importKey("raw", keyBytes, { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  const digest = new Uint8Array(
    await crypto.subtle.sign("HMAC", key, new TextEncoder().encode(targetUrl)),
  );
  return new Request(`https://atur-relay-cache.invalid/${bytesToHex(digest)}`);
}

async function seal(plain, keyBytes, asJson) {
  const encrypted = await encrypt(plain, keyBytes);
  if (!asJson) {
    return new Response(encrypted, {
      headers: { "content-type": "application/octet-stream", "cache-control": "no-store" },
    });
  }
  return Response.json(
    { d: bytesToBase64(encrypted) },
    { headers: { "cache-control": "no-store" } },
  );
}

function keyOk(expected, supplied) {
  if (!expected || !supplied || expected.length !== supplied.length) return false;
  let diff = 0;
  for (let i = 0; i < expected.length; i++) {
    diff |= expected.charCodeAt(i) ^ supplied.charCodeAt(i);
  }
  return diff === 0;
}

function blockedTarget(host) {
  const h = host.toLowerCase().replace(/\.$/, "");
  if (!h || h === "localhost" || h.endsWith(".local") || h === "metadata.google.internal") {
    return true;
  }
  const m = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(h);
  if (!m) return false;
  const a = Number(m[1]);
  const b = Number(m[2]);
  return (
    a === 0 ||
    a === 10 ||
    a === 127 ||
    (a === 169 && b === 254) ||
    (a === 172 && b >= 16 && b <= 31) ||
    (a === 192 && b === 168) ||
    a >= 224
  );
}

function readU32(b, o) {
  return ((b[o] << 24) | (b[o + 1] << 16) | (b[o + 2] << 8) | b[o + 3]) >>> 0;
}

function dataFrame(id, payload) {
  const out = new Uint8Array(5 + payload.length);
  out[0] = 2;
  out[1] = id >>> 24;
  out[2] = id >>> 16;
  out[3] = id >>> 8;
  out[4] = id;
  out.set(payload, 5);
  return out;
}

function closeFrame(id) {
  return new Uint8Array([3, id >>> 24, id >>> 16, id >>> 8, id]);
}

function readyFrame(id, code) {
  return new Uint8Array([4, id >>> 24, id >>> 16, id >>> 8, id, code >> 8, code]);
}

async function importKey(raw) {
  return crypto.subtle.importKey("raw", raw, "AES-GCM", false, ["encrypt", "decrypt"]);
}

async function decrypt(packet, rawKey) {
  if (packet.length < 28) return null;
  try {
    const key = await importKey(rawKey);
    const plain = await crypto.subtle.decrypt(
      { name: "AES-GCM", iv: packet.slice(0, 12) },
      key,
      packet.slice(12),
    );
    return new Uint8Array(plain);
  } catch {
    return null;
  }
}

async function encrypt(plain, rawKey) {
  const key = await importKey(rawKey);
  const nonce = crypto.getRandomValues(new Uint8Array(12));
  const cipher = new Uint8Array(
    await crypto.subtle.encrypt({ name: "AES-GCM", iv: nonce }, key, plain),
  );
  const out = new Uint8Array(12 + cipher.length);
  out.set(nonce, 0);
  out.set(cipher, 12);
  return out;
}

function base64ToBytes(b64) {
  const bin = atob(b64);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

function bytesToBase64(bytes) {
  let bin = "";
  const step = 0x8000;
  for (let i = 0; i < bytes.length; i += step) {
    bin += String.fromCharCode(...bytes.subarray(i, Math.min(i + step, bytes.length)));
  }
  return btoa(bin);
}

function bytesToHex(bytes) {
  let s = "";
  for (let i = 0; i < bytes.length; i++) s += bytes[i].toString(16).padStart(2, "0");
  return s;
}
