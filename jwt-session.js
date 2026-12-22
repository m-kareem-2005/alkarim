"use strict";

const crypto = require("node:crypto");
const HEADER = Buffer.from(JSON.stringify({ alg: "HS256", typ: "JWT" })).toString("base64url");

function signProjectSession(openId, secret, appId, { nowSeconds = Math.floor(Date.now() / 1000), ttlSeconds = 12 * 60 * 60 } = {}) {
  if (typeof openId !== "string" || !openId || openId.length > 128) throw new TypeError("Invalid session identity");
  if (typeof secret !== "string" || !secret || typeof appId !== "string" || !appId) throw new TypeError("Session signing is not configured");
  if (!Number.isSafeInteger(nowSeconds) || !Number.isSafeInteger(ttlSeconds) || ttlSeconds <= 0) throw new TypeError("Invalid session lifetime");
  const payload = Buffer.from(JSON.stringify({
    appId,
    openId,
    iat: nowSeconds,
    exp: nowSeconds + ttlSeconds,
    jti: crypto.randomBytes(16).toString("base64url")
  })).toString("base64url");
  const unsigned = `${HEADER}.${payload}`;
  const signature = crypto.createHmac("sha256", secret).update(unsigned).digest("base64url");
  return `${unsigned}.${signature}`;
}

function verifyProjectSession(token, secret, appId, nowSeconds = Math.floor(Date.now() / 1000)) {
  if (typeof token !== "string" || token.length > 8192 || typeof secret !== "string" || !secret || !appId) return null;
  const parts = token.split(".");
  if (parts.length !== 3 || parts.some((part) => !/^[A-Za-z0-9_-]+$/.test(part))) return null;
  const unsigned = `${parts[0]}.${parts[1]}`;
  const expected = crypto.createHmac("sha256", secret).update(unsigned).digest();
  let supplied;
  try { supplied = Buffer.from(parts[2], "base64url"); } catch (_) { return null; }
  if (expected.length !== supplied.length || !crypto.timingSafeEqual(expected, supplied)) return null;

  try {
    const header = JSON.parse(Buffer.from(parts[0], "base64url").toString("utf8"));
    const claims = JSON.parse(Buffer.from(parts[1], "base64url").toString("utf8"));
    if (!header || header.alg !== "HS256" || header.typ !== "JWT") return null;
    if (!claims || typeof claims !== "object" || Array.isArray(claims)) return null;
    if (claims.appId !== appId || typeof claims.openId !== "string" || !claims.openId || claims.openId.length > 128) return null;
    if (!Number.isSafeInteger(claims.iat) || !Number.isSafeInteger(claims.exp) || claims.exp <= nowSeconds || claims.iat > nowSeconds + 60) return null;
    if (typeof claims.jti !== "string" || claims.jti.length < 16 || claims.jti.length > 64) return null;
    return claims;
  } catch (_) { return null; }
}

module.exports = { signProjectSession, verifyProjectSession };
