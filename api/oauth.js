const crypto = require("crypto");
const { sign, verify, parseCookies } = require("../lib/session");
const rateLimit = require("../lib/rateLimit");
const {
  OAUTH_SCOPES,
  b64url,
  sha256Hex,
  safeEqual,
  signStateless,
  verifyStateless,
  matchesRedirectUri,
  resolveClient,
  isValidRedirectUri,
  verifyPkceS256,
  parseBasicAuth,
  getOrigin,
  sendJson,
  applyCors,
  readFormOrJson,
  markCodeUsed,
} = require("../lib/oauth");

function renderAuthorizeHtml() {
  return `<!DOCTYPE html>
<html lang="uz">
<head>
<meta charset="UTF-8" />
<meta name="viewport" content="width=device-width, initial-scale=1" />
<title>CMMGH — OAuth 2.1 Ruxsat</title>
<style>
  :root { color-scheme: dark light; }
  body {
    font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif;
    background: #0f1115; color: #e6e6e6;
    display: flex; align-items: center; justify-content: center;
    min-height: 100vh; margin: 0; padding: 16px; box-sizing: border-box;
  }
  .card {
    background: #171a21; padding: 28px; border-radius: 14px;
    width: 100%; max-width: 400px; box-shadow: 0 8px 30px rgba(0,0,0,.4);
  }
  h1 { font-size: 18px; margin: 0 0 8px; color: #fff; }
  p { font-size: 13px; color: #a9adb8; margin: 0 0 18px; line-height: 1.45; }
  .client {
    background: #0f1115; border: 1px solid #2b2f3a; border-radius: 8px;
    padding: 10px 12px; font-size: 13px; margin-bottom: 16px; color: #58d68d;
  }
  label { display: block; font-size: 13px; margin: 12px 0 6px; color: #a9adb8; }
  input {
    width: 100%; padding: 10px 12px; border-radius: 8px; border: 1px solid #2b2f3a;
    background: #0f1115; color: #fff; font-size: 14px; box-sizing: border-box;
  }
  input:focus { outline: none; border-color: #4f8cff; }
  .btns { display: flex; gap: 10px; margin-top: 20px; }
  button {
    flex: 1; padding: 11px; border: none; border-radius: 8px;
    background: #2fae5a; color: #fff; font-size: 14px; font-weight: 600; cursor: pointer;
  }
  button.secondary { background: #2b2f3a; color: #e6e6e6; }
  button:disabled { opacity: .6; cursor: wait; }
  .err { margin-top: 12px; font-size: 13px; color: #ff6b6b; min-height: 18px; }
</style>
</head>
<body>
  <div class="card">
    <h1>CMMGH MCP ulanish ruxsati</h1>
    <p>Tashqi MCP mijoz uploads omboriga ulanmoqchi (OAuth 2.1 + PKCE).</p>
    <div class="client" id="clientInfo">Mijoz tekshirilmoqda...</div>
    <form id="authForm">
      <div id="loginFields">
        <label for="email">Email</label>
        <input id="email" name="email" type="email" autocomplete="username" />
        <label for="password">Parol</label>
        <input id="password" name="password" type="password" autocomplete="current-password" />
      </div>
      <div class="btns">
        <button type="button" class="secondary" id="denyBtn">Bekor qilish</button>
        <button type="submit" id="approveBtn">Ruxsat berish</button>
      </div>
      <div class="err" id="err"></div>
    </form>
  </div>
<script>
(async () => {
  const params = new URLSearchParams(window.location.search);
  const clientId = params.get("client_id") || "";
  const redirectUri = params.get("redirect_uri") || "";
  const state = params.get("state") || "";
  const scope = params.get("scope") || "mcp";
  const codeChallenge = params.get("code_challenge") || "";
  const codeChallengeMethod = params.get("code_challenge_method") || "S256";
  const infoEl = document.getElementById("clientInfo");
  const errEl = document.getElementById("err");
  const btn = document.getElementById("approveBtn");
  const denyBtn = document.getElementById("denyBtn");
  const loginFields = document.getElementById("loginFields");

  if (!clientId || !redirectUri || !codeChallenge || codeChallengeMethod !== "S256") {
    infoEl.textContent = "Noto'g'ri OAuth so'rov parametrlari.";
    btn.disabled = true;
    return;
  }

  try {
    const check = await fetch("/api/oauth/client?client_id=" + encodeURIComponent(clientId) + "&redirect_uri=" + encodeURIComponent(redirectUri));
    const cdata = await check.json();
    if (!check.ok || !cdata.valid) {
      infoEl.textContent = "Mijoz tasdiqlanmadi: " + (cdata.error_description || cdata.error || "xato");
      btn.disabled = true;
      return;
    }
    infoEl.textContent = "Mijoz: " + (cdata.client_name || clientId);
    if (cdata.logged_in) {
      loginFields.style.display = "none";
    }
  } catch {
    infoEl.textContent = "Mijoz: " + clientId;
  }

  denyBtn.addEventListener("click", () => {
    try {
      const u = new URL(redirectUri);
      u.searchParams.set("error", "access_denied");
      if (state) u.searchParams.set("state", state);
      window.location.href = u.toString();
    } catch {
      window.close();
    }
  });

  document.getElementById("authForm").addEventListener("submit", async (e) => {
    e.preventDefault();
    errEl.textContent = "";
    btn.disabled = true;
    try {
      const res = await fetch("/api/oauth/authorize-approve", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        credentials: "same-origin",
        body: JSON.stringify({
          client_id: clientId,
          redirect_uri: redirectUri,
          state,
          scope,
          code_challenge: codeChallenge,
          code_challenge_method: codeChallengeMethod,
          email: document.getElementById("email").value.trim(),
          password: document.getElementById("password").value,
        }),
      });
      const data = await res.json();
      if (!res.ok || !data.redirectUrl) {
        errEl.textContent = data.error_description || data.error || "Kirish rad etildi.";
        btn.disabled = false;
        return;
      }
      window.location.href = data.redirectUrl;
    } catch {
      errEl.textContent = "Server bilan bog'lanib bo'lmadi.";
      btn.disabled = false;
    }
  });
})();
</script>
</body>
</html>`;
}

module.exports = async function handler(req, res) {
  if (applyCors(req, res)) return;

  const url = new URL(req.url, "http://localhost");
  const route = url.searchParams.get("__route") || url.pathname;
  const origin = getOrigin(req);

  if (route === "/.well-known/oauth-protected-resource" || route.startsWith("/.well-known/oauth-protected-resource/")) {
    return sendJson(res, 200, {
      resource: `${origin}/mcp`,
      authorization_servers: [origin],
      scopes_supported: OAUTH_SCOPES,
      bearer_methods_supported: ["header"],
    });
  }

  if (
    route === "/.well-known/oauth-authorization-server" ||
    route.startsWith("/.well-known/oauth-authorization-server/") ||
    route === "/.well-known/openid-configuration" ||
    route.startsWith("/.well-known/openid-configuration/")
  ) {
    return sendJson(res, 200, {
      issuer: origin,
      authorization_endpoint: `${origin}/oauth/authorize`,
      token_endpoint: `${origin}/api/oauth/token`,
      registration_endpoint: `${origin}/api/oauth/register`,
      revocation_endpoint: `${origin}/api/oauth/revoke`,
      response_types_supported: ["code"],
      grant_types_supported: ["authorization_code", "refresh_token"],
      code_challenge_methods_supported: ["S256"],
      token_endpoint_auth_methods_supported: ["none", "client_secret_post", "client_secret_basic"],
      scopes_supported: OAUTH_SCOPES,
    });
  }

  if (route === "/api/oauth/register" || route === "/oauth/register") {
    if (req.method !== "POST") {
      return sendJson(res, 405, { error: "invalid_request", error_description: "Method not allowed" });
    }
    let body;
    try {
      body = await readFormOrJson(req);
    } catch {
      return sendJson(res, 400, { error: "invalid_client_metadata", error_description: "Invalid JSON body" });
    }
    const redirectUris = Array.isArray(body.redirect_uris) ? body.redirect_uris : [];
    if (!redirectUris.length || redirectUris.length > 10 || !redirectUris.every(isValidRedirectUri)) {
      return sendJson(res, 400, {
        error: "invalid_redirect_uri",
        error_description: "redirect_uris must contain 1..10 valid redirect URIs",
      });
    }
    let clientName = typeof body.client_name === "string" ? body.client_name.trim() : "";
    if (!clientName) {
      try {
        const u = new URL(redirectUris[0]);
        clientName = u.hostname ? `MCP Client (${u.hostname})` : "MCP Client";
      } catch {
        clientName = "MCP Client";
      }
    }
    clientName = clientName.slice(0, 120);

    const authMethod = ["none", "client_secret_post", "client_secret_basic"].includes(body.token_endpoint_auth_method)
      ? body.token_endpoint_auth_method
      : "none";
    const nowSec = Math.floor(Date.now() / 1000);
    const clientSecret = authMethod === "none" ? "" : `cmmgh_cs_${b64url(crypto.randomBytes(24))}`;
    const clientId = signStateless({
      typ: "client",
      name: clientName,
      uris: redirectUris,
      auth: authMethod,
      csh: clientSecret ? sha256Hex(clientSecret) : "",
      iat: nowSec,
    });

    const resp = {
      client_id: clientId,
      client_name: clientName,
      redirect_uris: redirectUris,
      grant_types: ["authorization_code", "refresh_token"],
      response_types: ["code"],
      token_endpoint_auth_method: authMethod,
      client_id_issued_at: nowSec,
    };
    if (clientSecret) {
      resp.client_secret = clientSecret;
      resp.client_secret_expires_at = 0;
    }
    return sendJson(res, 201, resp);
  }

  if (route === "/api/oauth/client") {
    const clientId = url.searchParams.get("client_id") || "";
    const redirectUri = url.searchParams.get("redirect_uri") || "";
    const client = resolveClient(clientId, "client", verifyStateless, isValidRedirectUri);
    if (!client || !isValidRedirectUri(redirectUri) || (!client.unregisteredPublic && !matchesRedirectUri(client.uris, redirectUri))) {
      return sendJson(res, 400, { valid: false, error: "invalid_client", error_description: "Unknown client_id or redirect_uri" });
    }
    const secret = process.env.SESSION_SECRET || "";
    const cookies = parseCookies(req);
    const sess = secret ? verify(cookies.cmmgh_session, secret) : null;
    return sendJson(res, 200, {
      valid: true,
      client_id: clientId,
      client_name: client.name || "MCP Client",
      logged_in: Boolean(sess),
    });
  }

  if (route === "/oauth/authorize" || route === "/oauth/authorize/") {
    res.writeHead(200, {
      "Content-Type": "text/html; charset=utf-8",
      "Cache-Control": "no-store",
    });
    return res.end(renderAuthorizeHtml());
  }

  if (route === "/api/oauth/authorize-approve") {
    if (req.method !== "POST") {
      return sendJson(res, 405, { error: "invalid_request", error_description: "Method not allowed" });
    }
    let body;
    try {
      body = await readFormOrJson(req);
    } catch {
      return sendJson(res, 400, { error: "invalid_request", error_description: "Invalid JSON body" });
    }
    const clientId = String(body.client_id || "");
    const redirectUri = String(body.redirect_uri || "");
    const state = String(body.state || "");
    const codeChallenge = String(body.code_challenge || "");
    const codeChallengeMethod = String(body.code_challenge_method || "");
    const client = resolveClient(clientId, "client", verifyStateless, isValidRedirectUri);
    if (!client || !isValidRedirectUri(redirectUri) || (!client.unregisteredPublic && !matchesRedirectUri(client.uris, redirectUri))) {
      return sendJson(res, 400, { error: "invalid_client", error_description: "Invalid client_id or redirect_uri" });
    }
    if (codeChallengeMethod !== "S256" || !/^[A-Za-z0-9_-]{43,128}$/.test(codeChallenge)) {
      return sendJson(res, 400, { error: "invalid_request", error_description: "S256 code_challenge required" });
    }

    const secret = process.env.SESSION_SECRET || "";
    const cookies = parseCookies(req);
    const existingSession = secret ? verify(cookies.cmmgh_session, secret) : null;

    if (!existingSession) {
      const { blocked, key, retryAfterMs } = rateLimit.check(req);
      if (blocked) {
        return sendJson(res, 429, { error: "too_many_attempts", error_description: `Retry after ${retryAfterMs}ms` });
      }
      const expectedEmail = process.env.LOGIN_EMAIL || "";
      const expectedPass = process.env.LOGIN_PASS || "";
      const email = String(body.email || "");
      const password = String(body.password || "");
      const emailOk = expectedEmail && email.length > 0 && safeEqual(email, expectedEmail);
      const passOk = expectedPass && password.length > 0 && safeEqual(password, expectedPass);
      if (!emailOk || !passOk) {
        rateLimit.registerFailure(key);
        return sendJson(res, 401, { error: "access_denied", error_description: "Email yoki parol noto'g'ri" });
      }
      rateLimit.registerSuccess(key);
      if (secret) {
        const sessTok = sign({ sub: "mr", exp: Date.now() + 30 * 60 * 1000 }, secret);
        const isProd = process.env.VERCEL === "1";
        res.setHeader(
          "Set-Cookie",
          [
            `cmmgh_session=${sessTok}`,
            "Path=/",
            "HttpOnly",
            "SameSite=Strict",
            "Max-Age=1800",
            isProd ? "Secure" : "",
          ]
            .filter(Boolean)
            .join("; ")
        );
      }
    }

    const code = signStateless({
      typ: "code",
      jti: b64url(crypto.randomBytes(16)),
      cid: clientId,
      uri: redirectUri,
      cc: codeChallenge,
      scope: "mcp",
      sub: "mr",
      exp: Date.now() + 5 * 60 * 1000,
    });
    const out = new URL(redirectUri);
    out.searchParams.set("code", code);
    if (state) out.searchParams.set("state", state);
    return sendJson(res, 200, { code, redirectUrl: out.toString() });
  }

  if (route === "/api/oauth/token" || route === "/oauth/token") {
    if (req.method !== "POST") {
      return sendJson(res, 405, { error: "invalid_request", error_description: "Method not allowed" });
    }
    let body;
    try {
      body = await readFormOrJson(req);
    } catch {
      return sendJson(res, 400, { error: "invalid_request", error_description: "Invalid request body" });
    }
    const basic = parseBasicAuth(req);
    const clientId = String(basic.clientId || body.client_id || "");
    const clientSecret = String(basic.clientSecret || body.client_secret || "");
    const client = resolveClient(clientId, "client", verifyStateless, isValidRedirectUri);
    if (!client) {
      return sendJson(res, 401, { error: "invalid_client", error_description: "Invalid client_id" });
    }
    if (client.auth !== "none") {
      if (!clientSecret || !safeEqual(sha256Hex(clientSecret), client.csh || "")) {
        return sendJson(res, 401, { error: "invalid_client", error_description: "Invalid client_secret" });
      }
    }

    const grantType = String(body.grant_type || "");
    if (grantType === "authorization_code") {
      const code = String(body.code || "");
      const redirectUri = String(body.redirect_uri || "");
      const codeVerifier = String(body.code_verifier || "");
      const claims = verifyStateless(code, "code");
      if (!claims || claims.cid !== clientId || !matchesRedirectUri([claims.uri], redirectUri)) {
        return sendJson(res, 400, { error: "invalid_grant", error_description: "Invalid or expired authorization code" });
      }
      if (!markCodeUsed(claims.jti)) {
        return sendJson(res, 400, { error: "invalid_grant", error_description: "Authorization code already used" });
      }
      if (!verifyPkceS256(codeVerifier, claims.cc)) {
        return sendJson(res, 400, { error: "invalid_grant", error_description: "PKCE verification failed" });
      }
      const expiresIn = 3600;
      const accessToken = signStateless({
        typ: "access",
        sub: "mr",
        cid: clientId,
        scope: "mcp",
        exp: Date.now() + expiresIn * 1000,
      });
      const refreshToken = signStateless({
        typ: "refresh",
        sub: "mr",
        cid: clientId,
        scope: "mcp",
        exp: Date.now() + 30 * 24 * 3600 * 1000,
      });
      return sendJson(res, 200, {
        access_token: accessToken,
        token_type: "Bearer",
        expires_in: expiresIn,
        refresh_token: refreshToken,
        scope: "mcp",
      });
    }

    if (grantType === "refresh_token") {
      const rt = String(body.refresh_token || "");
      const claims = verifyStateless(rt, "refresh");
      if (!claims || (clientId && claims.cid !== clientId) || claims.sub !== "mr") {
        return sendJson(res, 400, { error: "invalid_grant", error_description: "Invalid or expired refresh_token" });
      }
      const expiresIn = 3600;
      const accessToken = signStateless({
        typ: "access",
        sub: "mr",
        cid: clientId,
        scope: "mcp",
        exp: Date.now() + expiresIn * 1000,
      });
      const newRefreshToken = signStateless({
        typ: "refresh",
        sub: "mr",
        cid: clientId,
        scope: "mcp",
        exp: Date.now() + 30 * 24 * 3600 * 1000,
      });
      return sendJson(res, 200, {
        access_token: accessToken,
        token_type: "Bearer",
        expires_in: expiresIn,
        refresh_token: newRefreshToken,
        scope: "mcp",
      });
    }

    return sendJson(res, 400, { error: "unsupported_grant_type", error_description: "Supported: authorization_code, refresh_token" });
  }

  if (route === "/api/oauth/revoke" || route === "/oauth/revoke") {
    return sendJson(res, 200, { ok: true });
  }

  return sendJson(res, 404, { error: "not_found" });
};
