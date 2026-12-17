const crypto = require("crypto");

const OAUTH_SCOPES = ["mcp"];
const USED_CODES = new Set();

function b64url(buf) {
  return Buffer.from(buf).toString("base64").replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
}

function fromB64url(str) {
  let s = String(str || "").replace(/-/g, "+").replace(/_/g, "/");
  while (s.length % 4) s += "=";
  return Buffer.from(s, "base64");
}

function sha256Hex(input) {
  return crypto.createHash("sha256").update(String(input)).digest("hex");
}

function sha256Base64Url(input) {
  return b64url(crypto.createHash("sha256").update(String(input)).digest());
}

function safeEqual(a, b) {
  const ha = crypto.createHash("sha256").update(String(a)).digest();
  const hb = crypto.createHash("sha256").update(String(b)).digest();
  return ha.length === hb.length && crypto.timingSafeEqual(ha, hb);
}

function getSecret() {
  return String(process.env.SESSION_SECRET || process.env.OAUTH_SECRET || process.env.MCP_AUTH_TOKEN || "cmmgh-oauth-2.1-stateless-v1").trim();
}

function signStateless(payloadObj) {
  const secret = getSecret();
  if (!secret) throw new Error("SESSION_SECRET is not configured");
  const payload = b64url(JSON.stringify(payloadObj));
  const mac = b64url(crypto.createHmac("sha256", secret).update(payload).digest());
  return `${payload}.${mac}`;
}

function verifyStateless(token, expectedType = null) {
  const secret = getSecret();
  if (!secret || !token || typeof token !== "string") return null;
  const parts = token.split(".");
  if (parts.length !== 2 || !parts[0] || !parts[1]) return null;
  const expectedMac = b64url(crypto.createHmac("sha256", secret).update(parts[0]).digest());
  const a = Buffer.from(parts[1]);
  const b = Buffer.from(expectedMac);
  if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) return null;
  let data;
  try {
    data = JSON.parse(fromB64url(parts[0]).toString("utf8"));
  } catch {
    return null;
  }
  if (!data || typeof data !== "object") return null;
  if (expectedType && data.typ !== expectedType) return null;
  if (typeof data.exp === "number" && Date.now() > data.exp) return null;
  return data;
}

function isValidRedirectUri(uri) {
  if (typeof uri !== "string" || !uri.trim() || uri.length > 2048 || uri.includes("#")) return false;
  let u;
  try {
    u = new URL(uri);
  } catch {
    return false;
  }
  const proto = u.protocol.toLowerCase();
  if (proto === "https:") return true;
  if (proto === "http:") {
    return u.hostname === "localhost" || u.hostname === "127.0.0.1" || u.hostname === "[::1]";
  }
  if (/^[a-z][a-z0-9+.-]{1,31}:$/.test(proto)) {
    const blocked = new Set(["javascript:", "data:", "vbscript:", "file:", "blob:", "about:"]);
    return !blocked.has(proto);
  }
  return false;
}

function verifyPkceS256(verifier, challenge) {
  if (typeof verifier !== "string" || typeof challenge !== "string") return false;
  if (!/^[A-Za-z0-9._~-]{43,128}$/.test(verifier)) return false;
  if (!/^[A-Za-z0-9_-]{43,128}$/.test(challenge)) return false;
  const computed = sha256Base64Url(verifier);
  return safeEqual(computed, challenge);
}

function safeDecodeBasicField(s) {
  try {
    return decodeURIComponent(String(s).replace(/\+/g, " "));
  } catch {
    return String(s);
  }
}

function parseBasicAuth(req) {
  const auth = String(req.headers["authorization"] || "");
  if (!auth.toLowerCase().startsWith("basic ")) return { clientId: "", clientSecret: "" };
  try {
    const decoded = Buffer.from(auth.slice(6).trim(), "base64").toString("utf8");
    const idx = decoded.indexOf(":");
    if (idx === -1) return { clientId: safeDecodeBasicField(decoded), clientSecret: "" };
    return {
      clientId: safeDecodeBasicField(decoded.slice(0, idx)),
      clientSecret: safeDecodeBasicField(decoded.slice(idx + 1)),
    };
  } catch {
    return { clientId: "", clientSecret: "" };
  }
}

function getOrigin(req) {
  const envUrl = (process.env.PUBLIC_BASE_URL || "").trim().replace(/\/+$/, "");
  if (envUrl) return envUrl;
  const host = String(req.headers["x-forwarded-host"] || req.headers.host || "localhost").split(",")[0].trim();
  const isLocal = /^(localhost|127\.0\.0\.1|\[::1\])(:\d+)?$/i.test(host);
  const proto = String(req.headers["x-forwarded-proto"] || (isLocal ? "http" : "https")).split(",")[0].trim();
  return `${proto}://${host}`;
}

function sendJson(res, status, data, extraHeaders = {}) {
  res.writeHead(status, {
    "Content-Type": "application/json; charset=utf-8",
    "Cache-Control": "no-store",
    ...extraHeaders,
  });
  res.end(JSON.stringify(data));
}

function applyCors(req, res) {
  res.setHeader("Access-Control-Allow-Origin", "*");
  res.setHeader("Access-Control-Allow-Methods", "GET, POST, DELETE, OPTIONS");
  res.setHeader(
    "Access-Control-Allow-Headers",
    "Content-Type, Authorization, Mcp-Session-Id, MCP-Protocol-Version, Accept"
  );
  res.setHeader("Access-Control-Expose-Headers", "Mcp-Session-Id, WWW-Authenticate");
  if (req.method === "OPTIONS") {
    res.writeHead(204);
    res.end();
    return true;
  }
  return false;
}

async function readBodyRaw(req) {
  if (req.body !== undefined && req.body !== null) {
    if (typeof req.body === "string") return req.body;
    if (Buffer.isBuffer(req.body)) return req.body.toString("utf8");
    if (typeof req.body === "object") return req.body;
    return String(req.body);
  }
  const chunks = [];
  for await (const c of req) chunks.push(c);
  return Buffer.concat(chunks).toString("utf8");
}

async function readFormOrJson(req) {
  const ct = String(req.headers["content-type"] || "").toLowerCase();
  const raw = await readBodyRaw(req);
  if (raw && typeof raw === "object" && !Buffer.isBuffer(raw)) return raw;
  const text = String(raw || "");
  if (!text.trim()) return {};
  if (ct.includes("application/x-www-form-urlencoded")) {
    return Object.fromEntries(new URLSearchParams(text).entries());
  }
  try {
    return JSON.parse(text);
  } catch (err) {
    if (text.includes("=")) {
      return Object.fromEntries(new URLSearchParams(text).entries());
    }
    throw err;
  }
}

function verifyBearerAccessToken(req) {
  const auth = String(req.headers["authorization"] || "");
  if (!auth.startsWith("Bearer ")) return null;
  const token = auth.slice(7).trim();
  const claims = verifyStateless(token, "access");
  if (!claims || claims.sub !== "mr") return null;
  return claims;
}

function markCodeUsed(jti) {
  if (!jti) return false;
  if (USED_CODES.has(jti)) return false;
  USED_CODES.add(jti);
  if (USED_CODES.size > 10000) {
    const first = USED_CODES.values().next().value;
    USED_CODES.delete(first);
  }
  return true;
}


function matchesRedirectUri(registeredUris, candidateUri) {
  if (!Array.isArray(registeredUris) || typeof candidateUri !== "string" || !candidateUri) return false;
  if (registeredUris.includes(candidateUri)) return true;
  let cand;
  try { cand = new URL(candidateUri); } catch { return false; }
  const loop = new Set(["localhost", "127.0.0.1", "[::1]"]);
  if (cand.protocol === "http:" && loop.has(cand.hostname)) {
    for (const r of registeredUris) {
      try {
        const u = new URL(r);
        if (u.protocol === "http:" && loop.has(u.hostname) && u.pathname === cand.pathname) return true;
      } catch {}
    }
  }
  return false;
}

function resolveClient(clientId, expectedTyp, verifyFn, isValidUriFn) {
  const cid = String(clientId || "").trim();
  if (!cid) return null;
  const verified = verifyFn(cid, expectedTyp);
  if (verified) return verified;
  // Reject tampered signed tokens (which contain a dot signature)
  if (cid.includes(".")) return null;
  // Accept public / CIMD (https://...) clients that did not pre-register via DCR
  if (/^[A-Za-z0-9._:/~-]{1,256}$/.test(cid)) {
    let name = cid;
    if (cid.startsWith("https://")) {
      try { name = new URL(cid).hostname || "MCP Client"; } catch { name = "MCP Client"; }
    }
    return {
      typ: expectedTyp,
      name,
      uris: null,
      auth: "none",
      unregisteredPublic: true,
    };
  }
  return null;
}

module.exports = {
  matchesRedirectUri,
  resolveClient,
  OAUTH_SCOPES,
  b64url,
  sha256Hex,
  safeEqual,
  signStateless,
  verifyStateless,
  isValidRedirectUri,
  verifyPkceS256,
  parseBasicAuth,
  getOrigin,
  sendJson,
  applyCors,
  readFormOrJson,
  verifyBearerAccessToken,
  markCodeUsed,
};
