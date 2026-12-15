/**
 * atur-dns Cloudflare Worker — encrypted DNS relay
 *
 * IMPORTANT (Iran / filtered networks):
 *   *.workers.dev is often blocked. Bind a custom domain with Orange Cloud (proxied).
 *
 * Secret: RELAY_KEY = base64-encoded 32-byte AES-256-GCM key
 *   Generate: atur-proxy dns gen-key
 *
 * Endpoints:
 *   POST /              encrypted DNS query → encrypted answer (application/octet-stream)
 *   GET  /?subnet=1     client IPv4 /24 for ECS
 *   GET  /health        upstream scores (no secrets)
 */

const DOH_ENDPOINTS = [
  "https://cloudflare-dns.com/dns-query",
  "https://dns.google/dns-query",
  "https://dns.quad9.net/dns-query",
  "https://dns.adguard-dns.com/dns-query",
  "https://unfiltered.adguard-dns.com/dns-query",
  "https://anycast.uncensoreddns.org/dns-query",
];

const MAX_DNS_PACKET_BYTES = 4096;
const CACHE_TTL_SECONDS = 60;
const UPSTREAM_TIMEOUT_MS = 1800;
const RACE_COUNT = 3;
const RATE_LIMIT_MAX = 250;

/** @type {Map<string, {ok:number, fail:number, rtt:number}>} */
const scores = new Map();
/** @type {Map<string, {n:number, t:number}>} */
const throttle = new Map();

export default {
  async fetch(request, env) {
    const url = new URL(request.url);

    if (request.method === "GET" && url.pathname === "/health") {
      const body = JSON.stringify({
        ok: true,
        version: "atur-dns-1",
        scores: Object.fromEntries(scores),
      });
      return new Response(body, {
        headers: { "content-type": "application/json", "cache-control": "no-store" },
      });
    }

    if (request.method === "GET") {
      if (url.searchParams.get("subnet") !== "1")
        return new Response("not found", { status: 404 });
      const subnet = subnetForIp(request.headers.get("cf-connecting-ip"));
      if (!subnet) return new Response("subnet unavailable", { status: 503 });
      return new Response(`${subnet}\n`, {
        headers: {
          "content-type": "text/plain; charset=utf-8",
          "cache-control": "no-store",
        },
      });
    }

    if (request.method !== "POST")
      return new Response("not found", { status: 404 });

    const ip = request.headers.get("cf-connecting-ip") || "unknown";
    if (!allowRequest(ip)) return new Response("rate limited", { status: 429 });

    if (!env.RELAY_KEY) {
      console.error("RELAY_KEY secret is not configured");
      return new Response("relay unavailable", { status: 503 });
    }

    try {
      const encryptedQuery = new Uint8Array(await request.arrayBuffer());
      if (encryptedQuery.length > MAX_DNS_PACKET_BYTES + 28) {
        return new Response("payload too large", { status: 413 });
      }

      const relayKey = base64ToBytes(env.RELAY_KEY);
      const dnsQuery = await decodeFromRelay(encryptedQuery, relayKey);
      if (!isValidDnsQuery(dnsQuery))
        return new Response("bad request", { status: 400 });

      const cache = caches.default;
      const cacheRequest = await cacheRequestFor(dnsQuery, relayKey);
      let reply = await readCachedReply(cache, cacheRequest);
      if (!reply) {
        reply = await resolveUpstream(dnsQuery);
        await cacheReply(cache, cacheRequest, reply).catch((err) => {
          console.warn("relay cache write failed", err);
        });
      }

      const encryptedReply = await encodeForRelay(
        withTransactionId(reply, dnsQuery),
        relayKey,
      );
      return new Response(encryptedReply, {
        headers: { "content-type": "application/octet-stream" },
      });
    } catch (err) {
      console.error("worker relay failure", err);
      return new Response("upstream failed", { status: 502 });
    }
  },
};

function allowRequest(ip) {
  const now = Date.now();
  const windowMs = 60_000;
  let e = throttle.get(ip);
  if (!e || now - e.t > windowMs) {
    e = { n: 0, t: now };
  }
  e.n += 1;
  throttle.set(ip, e);
  if (throttle.size > 20_000) throttle.clear();
  return e.n <= RATE_LIMIT_MAX;
}

export function subnetForIp(value) {
  if (!value) return null;
  const parts = value.split(".");
  if (parts.length !== 4) return null;
  const octets = parts.map(Number);
  if (
    octets.some(
      (octet, index) =>
        !Number.isInteger(octet) ||
        octet < 0 ||
        octet > 255 ||
        String(octet) !== parts[index],
    )
  )
    return null;

  const [a, b, c] = octets;
  if (
    a === 0 ||
    a === 10 ||
    a === 127 ||
    (a === 100 && (b & 0xc0) === 0x40) ||
    (a === 169 && b === 254) ||
    (a === 172 && b >= 16 && b <= 31) ||
    (a === 192 && b === 0) ||
    (a === 192 && b === 168) ||
    (a === 198 && (b & 0xfe) === 18) ||
    (a === 192 && b === 0 && c === 2) ||
    (a === 198 && b === 51 && c === 100) ||
    (a === 203 && b === 0 && c === 113) ||
    a >= 224
  )
    return null;
  return `${a}.${b}.${c}.0/24`;
}

function isValidDnsQuery(packet) {
  if (!packet || packet.length < 12 || packet[2] & 0x80) return false;
  const qd = (packet[4] << 8) | packet[5];
  return qd === 1;
}

function pickEndpoints() {
  const ranked = DOH_ENDPOINTS.map((url) => {
    const s = scores.get(url) || { ok: 1, fail: 0, rtt: 500 };
    const score = s.ok / (s.ok + s.fail + 1) - s.rtt / 10000;
    return { url, score };
  }).sort((a, b) => b.score - a.score);
  return ranked.slice(0, RACE_COUNT).map((r) => r.url);
}

async function resolveUpstream(dnsQuery) {
  const chosen = pickEndpoints();
  const third =
    DOH_ENDPOINTS.find((u) => !chosen.includes(u)) || DOH_ENDPOINTS[0];
  try {
    return await Promise.any(chosen.map((u) => queryDoh(u, dnsQuery)));
  } catch {
    return queryDoh(third, dnsQuery);
  }
}

async function queryDoh(url, dnsQuery) {
  const controller = new AbortController();
  const timeout = setTimeout(() => controller.abort(), UPSTREAM_TIMEOUT_MS);
  const t0 = Date.now();
  try {
    const response = await fetch(url, {
      method: "POST",
      headers: {
        "content-type": "application/dns-message",
        accept: "application/dns-message",
      },
      body: dnsQuery,
      signal: controller.signal,
    });
    if (!response.ok) throw new Error(`upstream returned ${response.status}`);
    const reply = new Uint8Array(await response.arrayBuffer());
    if (!isCacheableReply(reply)) throw new Error("invalid upstream DNS response");
    bumpScore(url, true, Date.now() - t0);
    return reply;
  } catch (e) {
    bumpScore(url, false, Date.now() - t0);
    throw e;
  } finally {
    clearTimeout(timeout);
  }
}

function bumpScore(url, ok, rtt) {
  const s = scores.get(url) || { ok: 0, fail: 0, rtt: 500 };
  if (ok) {
    s.ok += 1;
    s.rtt = Math.round(s.rtt * 0.7 + rtt * 0.3);
  } else {
    s.fail += 1;
  }
  scores.set(url, s);
}

function isCacheableReply(packet) {
  if (!packet || packet.length < 12) return false;
  const flags = (packet[2] << 8) | packet[3];
  const isResponse = (flags & 0x8000) !== 0;
  const isTruncated = (flags & 0x0200) !== 0;
  const rcode = flags & 0x000f;
  return (
    isResponse &&
    !isTruncated &&
    rcode !== 2 &&
    !hasOnlyUnspecifiedAddresses(packet)
  );
}

function skipDnsName(packet, offset) {
  while (offset < packet.length) {
    const length = packet[offset];
    if (length === 0) return offset + 1;
    if ((length & 0xc0) === 0xc0)
      return offset + 2 <= packet.length ? offset + 2 : null;
    if ((length & 0xc0) !== 0 || offset + 1 + length > packet.length) return null;
    offset += 1 + length;
  }
  return null;
}

export function hasOnlyUnspecifiedAddresses(packet) {
  if (!packet || packet.length < 12) return false;
  const questionCount = (packet[4] << 8) | packet[5];
  const answerCount = (packet[6] << 8) | packet[7];
  let offset = 12;

  for (let i = 0; i < questionCount; i++) {
    const nameEnd = skipDnsName(packet, offset);
    if (nameEnd === null || nameEnd + 4 > packet.length) return false;
    offset = nameEnd + 4;
  }

  let addressCount = 0;
  for (let i = 0; i < answerCount; i++) {
    const nameEnd = skipDnsName(packet, offset);
    if (nameEnd === null || nameEnd + 10 > packet.length) return false;
    const type = (packet[nameEnd] << 8) | packet[nameEnd + 1];
    const length = (packet[nameEnd + 8] << 8) | packet[nameEnd + 9];
    const dataStart = nameEnd + 10;
    offset = dataStart + length;
    if (offset > packet.length) return false;
    if ((type === 1 && length === 4) || (type === 28 && length === 16)) {
      addressCount++;
      if (packet.slice(dataStart, offset).some((byte) => byte !== 0)) return false;
    }
  }
  return addressCount > 0;
}

async function cacheRequestFor(query, relayKey) {
  const canonical = query.slice();
  canonical[0] = 0;
  canonical[1] = 0;
  const key = await crypto.subtle.importKey(
    "raw",
    relayKey,
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"],
  );
  const digest = new Uint8Array(await crypto.subtle.sign("HMAC", key, canonical));
  return new Request(`https://relay-cache.invalid/v1/${bytesToHex(digest)}`);
}

async function readCachedReply(cache, request) {
  const cached = await cache.match(request);
  return cached ? new Uint8Array(await cached.arrayBuffer()) : null;
}

async function cacheReply(cache, request, reply) {
  const canonical = reply.slice();
  canonical[0] = 0;
  canonical[1] = 0;
  await cache.put(
    request,
    new Response(canonical, {
      headers: {
        "cache-control": `public, max-age=${CACHE_TTL_SECONDS}`,
        "content-type": "application/dns-message",
      },
    }),
  );
}

function withTransactionId(reply, query) {
  const out = reply.slice();
  out[0] = query[0];
  out[1] = query[1];
  return out;
}

async function importAesKey(rawKeyBytes) {
  return crypto.subtle.importKey("raw", rawKeyBytes, "AES-GCM", false, [
    "encrypt",
    "decrypt",
  ]);
}

async function decodeFromRelay(packet, rawKeyBytes) {
  if (packet.length < 28) return null;
  try {
    const key = await importAesKey(rawKeyBytes);
    const plaintext = await crypto.subtle.decrypt(
      { name: "AES-GCM", iv: packet.slice(0, 12) },
      key,
      packet.slice(12),
    );
    return new Uint8Array(plaintext);
  } catch {
    return null;
  }
}

async function encodeForRelay(plaintext, rawKeyBytes) {
  const key = await importAesKey(rawKeyBytes);
  const nonce = crypto.getRandomValues(new Uint8Array(12));
  const ciphertext = await crypto.subtle.encrypt(
    { name: "AES-GCM", iv: nonce },
    key,
    plaintext,
  );
  const out = new Uint8Array(12 + ciphertext.byteLength);
  out.set(nonce, 0);
  out.set(new Uint8Array(ciphertext), 12);
  return out;
}

function base64ToBytes(b64) {
  return Uint8Array.from(atob(b64), (char) => char.charCodeAt(0));
}

function bytesToHex(bytes) {
  return Array.from(bytes, (byte) => byte.toString(16).padStart(2, "0")).join("");
}
