// GET -> requires valid cmmgh_session cookie (set by /api/login) -> returns the MCP OAuth 2.1 URL.
const { verify, parseCookies } = require("../lib/session");
const { getOrigin } = require("../lib/oauth");

module.exports = async function handler(req, res) {
  res.setHeader("Cache-Control", "no-store");

  if (req.method !== "GET") {
    res.statusCode = 405;
    res.setHeader("Allow", "GET");
    return res.end(JSON.stringify({ error: "method_not_allowed" }));
  }

  const secret = process.env.SESSION_SECRET;
  if (!secret) {
    res.statusCode = 500;
    res.setHeader("Content-Type", "application/json");
    return res.end(JSON.stringify({ error: "server_not_configured" }));
  }

  const cookies = parseCookies(req);
  const session = verify(cookies.cmmgh_session, secret);
  if (!session) {
    res.statusCode = 401;
    res.setHeader("Content-Type", "application/json");
    return res.end(JSON.stringify({ error: "not_logged_in" }));
  }

  const url = `${getOrigin(req)}/mcp`;
  res.statusCode = 200;
  res.setHeader("Content-Type", "application/json");
  res.end(JSON.stringify({ url, authMode: "oauth2.1", expiresAt: session.exp }));
};
