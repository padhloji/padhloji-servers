// PadhloJi server portal: Cloudflare Worker
// Flow: page loads -> visitor solves Turnstile -> Worker verifies token server-side
// -> signed session cookie -> only then the server list + live status are served.
// links.txt lives inside the Worker (src/), never in public assets, so it can't be fetched directly.

import linksText from "./links.txt";

const SESSION_TTL = 30 * 60;        // seconds a verified visit lasts
const STATUS_CACHE_MS = 30 * 1000;  // probe each site at most every 30s per isolate
const PROBE_TIMEOUT_MS = 6000;
const enc = new TextEncoder();

const SEC_HEADERS = {
  "Cache-Control": "no-store",
  "X-Content-Type-Options": "nosniff",
  "X-Frame-Options": "DENY",
  "Referrer-Policy": "no-referrer",
  "X-Robots-Tag": "noindex, nofollow",
  "Content-Security-Policy":
    "default-src 'self'; " +
    "script-src 'self' 'unsafe-inline' https://challenges.cloudflare.com; " +
    "style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; " +
    "font-src https://fonts.gstatic.com; " +
    "img-src 'self' data:; " +
    "connect-src 'self'; " +
    "frame-src https://challenges.cloudflare.com; " +
    "base-uri 'none'; form-action 'none'; frame-ancestors 'none'",
};

/* ---------- helpers ---------- */

function json(data, status = 200, extra = {}) {
  return new Response(JSON.stringify(data), {
    status,
    headers: { "Content-Type": "application/json", ...SEC_HEADERS, ...extra },
  });
}

function parseLinks(text) {
  const out = [];
  for (const raw of text.split(/\r?\n/)) {
    const line = raw.trim();
    if (!line || line.startsWith("#")) continue;
    let name, url;
    if (line.includes("|")) [name, url] = line.split("|").map((s) => s.trim());
    else url = line;
    if (!url) continue;
    if (!/^https?:\/\//i.test(url)) url = "https://" + url;
    out.push({ name: name || `Server ${out.length + 1}`, url });
  }
  return out;
}

async function hmac(secret, message) {
  const key = await crypto.subtle.importKey(
    "raw", enc.encode(secret), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]
  );
  const sig = await crypto.subtle.sign("HMAC", key, enc.encode(message));
  let bin = "";
  for (const b of new Uint8Array(sig)) bin += String.fromCharCode(b);
  return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

function safeEqual(a, b) {
  if (a.length !== b.length) return false;
  let r = 0;
  for (let i = 0; i < a.length; i++) r |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return r === 0;
}

async function makeSession(env) {
  const exp = Math.floor(Date.now() / 1000) + SESSION_TTL;
  return `${exp}.${await hmac(env.SESSION_SECRET, String(exp))}`;
}

async function hasSession(request, env) {
  const cookie = request.headers.get("Cookie") || "";
  const match = cookie.split(";").map((c) => c.trim()).find((c) => c.startsWith("pj="));
  if (!match) return false;
  const [exp, sig] = match.slice(3).split(".");
  if (!exp || !sig || !/^\d+$/.test(exp)) return false;
  if (Number(exp) < Math.floor(Date.now() / 1000)) return false;
  return safeEqual(sig, await hmac(env.SESSION_SECRET, exp));
}

// Real browsers always send Sec-Fetch-Site on fetch(). Plain scripts/curl usually don't.
// This is only a speed bump; Turnstile is the real gate.
function looksLikeSameOriginBrowser(request) {
  return request.headers.get("Sec-Fetch-Site") === "same-origin";
}

/* ---------- live status ---------- */

async function probe(url) {
  const ctl = new AbortController();
  const timer = setTimeout(() => ctl.abort(), PROBE_TIMEOUT_MS);
  const t0 = Date.now();
  try {
    const res = await fetch(url, {
      redirect: "follow",
      signal: ctl.signal,
      headers: { "User-Agent": "PadhloJi-StatusCheck/1.0" },
    });
    res.body?.cancel();
    // Any answer below 500 means the server is up (403/405 from bot filters still counts as up).
    return { up: res.status < 500, ms: Date.now() - t0 };
  } catch {
    return { up: false };
  } finally {
    clearTimeout(timer);
  }
}

let statusCache = null;
async function getServers() {
  if (statusCache && Date.now() - statusCache.at < STATUS_CACHE_MS) return statusCache.data;
  const links = parseLinks(linksText);
  const data = await Promise.all(
    links.map(async (l) => ({ name: l.name, url: l.url, ...(await probe(l.url)) }))
  );
  statusCache = { at: Date.now(), data };
  return data;
}

/* ---------- routes ---------- */

async function handleVerify(request, env, url) {
  if (request.headers.get("Origin") !== url.origin) return json({ error: "bad origin" }, 403);
  if (!looksLikeSameOriginBrowser(request)) return json({ error: "forbidden" }, 403);

  let body;
  try { body = await request.json(); } catch { return json({ error: "bad request" }, 400); }
  const token = typeof body?.token === "string" ? body.token : "";
  if (!token || token.length > 2048) return json({ error: "bad request" }, 400);

  const form = new FormData();
  form.append("secret", env.TURNSTILE_SECRET);
  form.append("response", token);
  const ip = request.headers.get("CF-Connecting-IP");
  if (ip) form.append("remoteip", ip);

  let result;
  try {
    const r = await fetch("https://challenges.cloudflare.com/turnstile/v0/siteverify", {
      method: "POST",
      body: form,
    });
    result = await r.json();
  } catch {
    return json({ error: "verification unavailable" }, 502);
  }
  if (!result.success) return json({ error: "verification failed" }, 403);

  // Token must have been issued for this exact hostname (skipped for local dev).
  const isLocal = ["localhost", "127.0.0.1"].includes(url.hostname);
  if (!isLocal && result.hostname !== url.hostname) return json({ error: "wrong hostname" }, 403);

  const session = await makeSession(env);
  const secure = url.protocol === "https:" ? "; Secure" : "";
  return json(
    { servers: await getServers() },
    200,
    { "Set-Cookie": `pj=${session}; HttpOnly; SameSite=Strict; Path=/; Max-Age=${SESSION_TTL}${secure}` }
  );
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    const path = url.pathname;

    const missing = ["TURNSTILE_SITE_KEY", "TURNSTILE_SECRET", "SESSION_SECRET"].filter((k) => !env[k]);
    if (missing.length) {
      return new Response(`Not configured yet. Add these in the dashboard: ${missing.join(", ")}`, {
        status: 500,
        headers: SEC_HEADERS,
      });
    }

    // Page (site key injected here so it lives in one place: wrangler.jsonc)
    if ((path === "/" || path === "/index.html") && ["GET", "HEAD"].includes(request.method)) {
      const asset = await env.ASSETS.fetch(new Request(url.origin + "/"));
      const html = (await asset.text()).replaceAll("__TURNSTILE_SITE_KEY__", env.TURNSTILE_SITE_KEY || "");
      return new Response(request.method === "HEAD" ? null : html, {
        headers: { "Content-Type": "text/html; charset=utf-8", ...SEC_HEADERS },
      });
    }

    if (path === "/logo.png" && request.method === "GET") {
      const asset = await env.ASSETS.fetch(new Request(url.origin + "/logo.png"));
      const res = new Response(asset.body, asset);
      res.headers.set("Cache-Control", "public, max-age=86400");
      res.headers.set("X-Content-Type-Options", "nosniff");
      return res;
    }

    if (path === "/api/verify" && request.method === "POST") return handleVerify(request, env, url);

    if (path === "/api/servers" && request.method === "GET") {
      if (!looksLikeSameOriginBrowser(request)) return json({ error: "forbidden" }, 403);
      if (!(await hasSession(request, env))) return json({ error: "verification required" }, 401);
      return json({ servers: await getServers() });
    }

    return new Response("Not found", { status: 404, headers: SEC_HEADERS });
  },
};
