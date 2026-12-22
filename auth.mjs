import { betterAuth } from "better-auth";
import { fromNodeHeaders } from "better-auth/node";
import { createHmac, timingSafeEqual } from "node:crypto";
import database from "./db.js";

const { pool } = database;
const INTERNAL_ADMIN_EMAIL = "video-admin@alkareem.invalid";
const PASSWORD_ENV = "ALKAREEM_VIDEO_ADMIN_PASSWORD";
const TRUSTED_HOSTS = [
  "alkareem-c4viujgf.manus.space",
  "8328-iks9alyubn6x1zuhxoi4h-004d5c37.us5.manus.computer"
];
const TRUSTED_ORIGINS = TRUSTED_HOSTS.map((host) => `https://${host}`);

if (!process.env.MANUS_JWT_SECRET) throw new Error("Application authentication secret is not configured");
if (!process.env[PASSWORD_ENV]) throw new Error("Administrator password is not configured");

const commonOptions = {
  database: pool,
  secret: process.env.MANUS_JWT_SECRET,
  baseURL: { allowedHosts: TRUSTED_HOSTS, fallback: TRUSTED_ORIGINS[0] },
  trustedOrigins: TRUSTED_ORIGINS,
  advanced: {
    trustedProxyHeaders: true,
    defaultCookieAttributes: { sameSite: "none", secure: true }
  },
  emailAndPassword: {
    enabled: true,
    minPasswordLength: 16,
    maxPasswordLength: 128,
    autoSignIn: false,
    requireEmailVerification: false
  },
  session: { expiresIn: 12 * 60 * 60, updateAge: 60 * 60 },
  rateLimit: {
    enabled: true,
    window: 60,
    max: 5,
    storage: "database",
    customRules: { "/sign-in/email": { window: 60, max: 5 } }
  }
};

// Publicly reachable auth routes are intentionally not mounted. This instance rejects sign-up;
// the separate bootstrap instance below is only called server-side when the singleton is absent.
export const auth = betterAuth({
  ...commonOptions,
  emailAndPassword: { ...commonOptions.emailAndPassword, disableSignUp: true }
});
const bootstrapAuth = betterAuth({ ...commonOptions, emailAndPassword: { ...commonOptions.emailAndPassword, disableSignUp: false } });

export async function initializeAdminAccount() {
  const password = process.env[PASSWORD_ENV];
  if (Array.from(password).length < 16 || Array.from(password).length > 128) {
    throw new Error("Administrator password must be between 16 and 128 characters");
  }
  const [existing] = await pool.execute("SELECT id FROM `user` WHERE email = ? LIMIT 1", [INTERNAL_ADMIN_EMAIL]);
  if (existing.length) return;
  try {
    await bootstrapAuth.api.signUpEmail({
      body: { email: INTERNAL_ADMIN_EMAIL, name: "Al-Kareem Video Administrator", password },
      headers: new Headers({ origin: TRUSTED_ORIGINS[0], host: TRUSTED_HOSTS[0], "x-forwarded-host": TRUSTED_HOSTS[0], "x-forwarded-proto": "https" }),
      returnHeaders: true
    });
  } catch (error) {
    // Tolerate simultaneous first starts only if another process created the singleton.
    const [created] = await pool.execute("SELECT id FROM `user` WHERE email = ? LIMIT 1", [INTERNAL_ADMIN_EMAIL]);
    if (!created.length) {
      throw new Error("Could not initialize the administrator account");
    }
  }
}

export async function signInAdmin(password, nodeHeaders) {
  const incomingHeaders = fromNodeHeaders(nodeHeaders);
  const origin = incomingHeaders.get("origin");
  if (!TRUSTED_ORIGINS.includes(origin)) {
    const error = new Error("Untrusted login origin");
    error.status = 403;
    throw error;
  }
  const requestHeaders = new Headers(incomingHeaders);
  requestHeaders.set("content-type", "application/json");
  requestHeaders.set("x-forwarded-host", new URL(origin).host);
  requestHeaders.set("x-forwarded-proto", "https");
  const request = new Request(new URL("/api/auth/sign-in/email", origin), {
    method: "POST",
    headers: requestHeaders,
    body: JSON.stringify({ email: INTERNAL_ADMIN_EMAIL, password, rememberMe: true })
  });
  const response = await auth.handler(request);
  const body = await response.json().catch(() => ({}));
  if (!response.ok) {
    const error = new Error(typeof body.code === "string" ? body.code : "authentication_failed");
    error.status = response.status;
    throw error;
  }
  return { headers: response.headers, response: body };
}

export async function getAdminSession(nodeHeaders) {
  return auth.api.getSession({ headers: fromNodeHeaders(nodeHeaders) });
}

export async function signOutAdmin(nodeHeaders) {
  return auth.api.signOut({ headers: fromNodeHeaders(nodeHeaders), returnHeaders: true });
}

export function csrfTokenForSession(sessionId) {
  return createHmac("sha256", process.env.MANUS_JWT_SECRET).update(`alkareem-admin:${sessionId}`).digest("base64url");
}

export function isValidCsrfToken(supplied, sessionId) {
  if (typeof supplied !== "string" || !sessionId) return false;
  const expected = Buffer.from(csrfTokenForSession(sessionId));
  const actual = Buffer.from(supplied);
  return actual.length === expected.length && timingSafeEqual(actual, expected);
}
