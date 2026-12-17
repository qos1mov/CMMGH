const { describe, it, before, after } = require("node:test");
const assert = require("node:assert/strict");
const http = require("node:http");
const crypto = require("node:crypto");

process.env.SESSION_SECRET = "test-cmmgh-session-secret-123456";
process.env.LOGIN_EMAIL = "owner@example.com";
process.env.LOGIN_PASS = "super-secret-pass";
process.env.MCP_AUTH_TOKEN = "legacy-static-token-should-fail";
delete process.env.PUBLIC_BASE_URL;

const oauthHandler = require("../api/oauth");
const mcpHandler = require("../api/mcp");

let server;
let baseUrl;

before(async () => {
  server = http.createServer(async (req, res) => {
    const u = new URL(req.url, "http://localhost");
    if (u.pathname === "/mcp" || u.pathname === "/api/mcp") {
      return mcpHandler(req, res);
    }
    return oauthHandler(req, res);
  });
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  const { port } = server.address();
  baseUrl = `http://127.0.0.1:${port}`;
});

after(() => server.close());

describe("CMMGH OAuth 2.1 + PKCE", () => {
  it("rejects legacy static token and returns 401 with WWW-Authenticate resource_metadata", async () => {
    const res = await fetch(`${baseUrl}/mcp?MCP_AUTH_TOKEN=legacy-static-token-should-fail`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Authorization: "Bearer legacy-static-token-should-fail",
      },
      body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/list" }),
    });
    assert.equal(res.status, 401);
    const www = res.headers.get("www-authenticate") || "";
    assert.ok(www.includes(`${baseUrl}/.well-known/oauth-protected-resource`));
  });

  it("completes DCR (without client_name) + PKCE S256 + single-use code + refresh + MCP call", async () => {
    const prm = await (await fetch(`${baseUrl}/.well-known/oauth-protected-resource`)).json();
    assert.equal(prm.resource, `${baseUrl}/mcp`);

    const asm = await (await fetch(`${baseUrl}/.well-known/oauth-authorization-server`)).json();
    assert.equal(asm.token_endpoint, `${baseUrl}/api/oauth/token`);

    const regRes = await fetch(asm.registration_endpoint, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ redirect_uris: ["https://claude.ai/api/mcp/auth_callback"] }),
    });
    assert.equal(regRes.status, 201);
    const client = await regRes.json();
    assert.ok(client.client_id);
    assert.ok(client.client_name.includes("claude.ai"));

    const verifier = crypto.randomBytes(32).toString("base64url");
    const challenge = crypto.createHash("sha256").update(verifier).digest("base64url");

    const appRes = await fetch(`${baseUrl}/api/oauth/authorize-approve`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        client_id: client.client_id,
        redirect_uri: "https://claude.ai/api/mcp/auth_callback",
        state: "st1",
        code_challenge: challenge,
        code_challenge_method: "S256",
        email: "owner@example.com",
        password: "super-secret-pass",
      }),
    });
    assert.equal(appRes.status, 200);
    const { code } = await appRes.json();
    assert.ok(code);

    const tokRes = await fetch(asm.token_endpoint, {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({
        grant_type: "authorization_code",
        client_id: client.client_id,
        redirect_uri: "https://claude.ai/api/mcp/auth_callback",
        code,
        code_verifier: verifier,
      }),
    });
    assert.equal(tokRes.status, 200);
    const tokens = await tokRes.json();
    assert.ok(tokens.access_token);
    assert.ok(tokens.refresh_token);

    // Replay code fails
    const replay = await fetch(asm.token_endpoint, {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({
        grant_type: "authorization_code",
        client_id: client.client_id,
        redirect_uri: "https://claude.ai/api/mcp/auth_callback",
        code,
        code_verifier: verifier,
      }),
    });
    assert.equal(replay.status, 400);

    // Refresh works
    const refRes = await fetch(asm.token_endpoint, {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({
        grant_type: "refresh_token",
        client_id: client.client_id,
        refresh_token: tokens.refresh_token,
      }),
    });
    assert.equal(refRes.status, 200);
    const refTokens = await refRes.json();

    // MCP call succeeds
    const mcpRes = await fetch(`${baseUrl}/mcp`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Authorization: `Bearer ${refTokens.access_token}`,
      },
      body: JSON.stringify({ jsonrpc: "2.0", id: 2, method: "tools/list" }),
    });
    assert.equal(mcpRes.status, 200);
    const mcpData = await mcpRes.json();
    assert.equal(mcpData.result.tools.length, 3);
  });
});

it("accepts Vercel pre-parsed req.body object on /api/oauth/token form-urlencoded", async () => {
    const dcr = await fetch(`${baseUrl}/api/oauth/register`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ redirect_uris: ["https://claude.ai/api/mcp/auth_callback"] }),
    });
    const client = await dcr.json();
    const verifier = "verifier-vercel-form-body-pre-parsed-12345678901234567890";
    const challenge = crypto.createHash("sha256").update(verifier).digest("base64url");
    const { signStateless } = require("../lib/oauth");
    const code = signStateless({
      typ: "code",
      jti: "jti_vercel_form_obj_cmmgh",
      cid: client.client_id,
      uri: "https://claude.ai/api/mcp/auth_callback",
      cc: challenge,
      scope: "mcp",
      sub: "mr",
      exp: Date.now() + 60_000,
    });
    const handler = require("../api/oauth");
    let status = 0;
    let raw = "";
    const req = {
      method: "POST",
      url: "/api/oauth/token",
      headers: { "content-type": "application/x-www-form-urlencoded", host: "cmmgh.vercel.app" },
      body: {
        grant_type: "authorization_code",
        client_id: client.client_id,
        redirect_uri: "https://claude.ai/api/mcp/auth_callback",
        code,
        code_verifier: verifier,
      },
    };
    const res = {
      setHeader() {},
      writeHead(s) { status = s; },
      end(chunk) { raw = String(chunk || ""); },
    };
    await handler(req, res);
    assert.equal(status, 200);
    const body = JSON.parse(raw);
    assert.ok(body.access_token);
  });
