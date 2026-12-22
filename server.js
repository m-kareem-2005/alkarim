"use strict";

const express = require("express");
const crypto = require("node:crypto");
const path = require("node:path");
const { pool, initializeSchema } = require("./db");

const app = express();
const PORT = Number(process.env.PORT || 3000);
const MAX_VIDEO_BYTES = 20 * 1024 * 1024;
const MIME_TYPES = {
  "video/mp4": "mp4",
  "video/webm": "webm",
  "video/quicktime": "mov"
};
let ready = false;

if (!process.env.MANUS_API_URL || !process.env.MANUS_API_KEY) throw new Error("Platform storage API is not configured");
if (!process.env.MANUS_JWT_SECRET) throw new Error("Application authentication secret is not configured");
if (!process.env.ALKAREEM_VIDEO_ADMIN_PASSWORD) throw new Error("Administrator password is not configured");

app.disable("x-powered-by");
app.use(express.json({ limit: "32kb", strict: true }));
app.use("/api", (_req, res, next) => {
  res.set("Cache-Control", "no-store");
  next();
});

async function getAuthHelpers() {
  return import("./auth.mjs");
}
function appendAuthCookies(res, headers) {
  if (!headers || typeof headers.getSetCookie !== "function") return;
  for (const cookie of headers.getSetCookie()) res.append("Set-Cookie", cookie);
}
async function findSession(req) {
  const auth = await getAuthHelpers();
  const result = await auth.getAdminSession(req.headers);
  if (!result || !result.user || !result.session) return null;
  return { user: result.user, session: result.session };
}
async function requireAdmin(req, res, next) {
  try {
    const session = await findSession(req);
    if (!session) return res.status(401).json({ error: "unauthorized" });
    req.admin = session;
    next();
  } catch (_) {
    res.status(503).json({ error: "temporarily_unavailable" });
  }
}
async function requireCsrf(req, res, next) {
  try {
    const auth = await getAuthHelpers();
    const supplied = req.get("X-CSRF-Token") || "";
    if (!auth.isValidCsrfToken(supplied, req.admin && req.admin.session.id)) {
      return res.status(403).json({ error: "csrf_check_failed" });
    }
    next();
  } catch (_) {
    res.status(503).json({ error: "temporarily_unavailable" });
  }
}
async function storagePresign(pathname) {
  const endpoint = new URL("/v1/storage/presign/put", process.env.MANUS_API_URL);
  endpoint.searchParams.set("path", pathname);
  const response = await fetch(endpoint, { headers: { Authorization: `Bearer ${process.env.MANUS_API_KEY}` } });
  const result = await response.json().catch(() => ({}));
  if (!response.ok || typeof result.url !== "string") throw new Error("storage_presign_failed");
  return result.url;
}

app.get("/api/health", async (_req, res) => {
  if (!ready) return res.status(503).json({ ok: false });
  try { await pool.query("SELECT 1"); res.json({ ok: true }); }
  catch (_) { res.status(503).json({ ok: false }); }
});

app.get("/api/videos", async (_req, res) => {
  if (!ready) return res.status(503).json({ error: "temporarily_unavailable" });
  try {
    const [rows] = await pool.execute(
      "SELECT id, title, object_key, content_type, created_at FROM alkareem_appeal_videos WHERE status = 'published' ORDER BY created_at DESC"
    );
    res.json({ videos: rows.map((row) => ({
      id: row.id,
      title: row.title,
      contentType: row.content_type,
      createdAt: row.created_at,
      url: `/manus-storage/${row.object_key}`
    })) });
  } catch (_) { res.status(503).json({ error: "temporarily_unavailable" }); }
});

app.get("/api/admin/me", async (req, res) => {
  try {
    const session = await findSession(req);
    if (!session) return res.json({ authenticated: false });
    const auth = await getAuthHelpers();
    res.json({ authenticated: true, csrfToken: auth.csrfTokenForSession(session.session.id) });
  } catch (_) { res.status(503).json({ error: "temporarily_unavailable" }); }
});

app.post("/api/admin/login", async (req, res) => {
  const password = typeof req.body.password === "string" ? req.body.password : "";
  if (!password || Array.from(password).length > 128) return res.status(400).json({ error: "invalid_request" });
  try {
    const auth = await getAuthHelpers();
    const result = await auth.signInAdmin(password, req.headers);
    appendAuthCookies(res, result.headers);
    res.json({ ok: true });
  } catch (error) {
    const status = Number(error && (error.status || error.statusCode));
    if (status === 429) return res.status(429).json({ error: "rate_limited" });
    res.status(401).json({ error: "invalid_credentials" });
  }
});

app.post("/api/admin/logout", requireAdmin, requireCsrf, async (req, res) => {
  try {
    const auth = await getAuthHelpers();
    const result = await auth.signOutAdmin(req.headers);
    appendAuthCookies(res, result.headers);
    res.json({ ok: true });
  } catch (_) { res.status(503).json({ error: "temporarily_unavailable" }); }
});

app.get("/api/admin/videos", requireAdmin, async (_req, res) => {
  try {
    const [rows] = await pool.execute(
      "SELECT id, title, object_key, content_type, file_size, status, created_at FROM alkareem_appeal_videos ORDER BY created_at DESC"
    );
    res.json({ videos: rows.map((row) => ({
      id: row.id, title: row.title, contentType: row.content_type, size: Number(row.file_size), status: row.status,
      createdAt: row.created_at, url: `/manus-storage/${row.object_key}`
    })) });
  } catch (_) { res.status(503).json({ error: "temporarily_unavailable" }); }
});

app.post("/api/admin/uploads", requireAdmin, requireCsrf, async (req, res) => {
  const title = typeof req.body.title === "string" ? req.body.title.trim() : "";
  const contentType = typeof req.body.contentType === "string" ? req.body.contentType.toLowerCase() : "";
  const size = Number(req.body.size);
  const extension = MIME_TYPES[contentType];
  if (!title || title.length > 140) return res.status(400).json({ error: "invalid_title" });
  if (!extension) return res.status(400).json({ error: "unsupported_video_type" });
  if (!Number.isSafeInteger(size) || size <= 0 || size > MAX_VIDEO_BYTES) return res.status(400).json({ error: "file_too_large" });
  const id = crypto.randomUUID();
  const objectKey = `public/appeals/${id}.${extension}`;
  try {
    await pool.execute(
      "INSERT INTO alkareem_appeal_videos (id, title, object_key, content_type, file_size, status, uploaded_by_open_id) VALUES (?, ?, ?, ?, ?, 'pending', ?)",
      [id, title, objectKey, contentType, size, req.admin.user.id]
    );
    res.json({ id });
  } catch (_) { res.status(503).json({ error: "temporarily_unavailable" }); }
});

app.post("/api/admin/uploads/:id/content", requireAdmin, requireCsrf, (req, res, next) => {
  if (!/^[0-9a-f-]{36}$/i.test(req.params.id)) return res.status(400).json({ error: "invalid_video_id" });
  const contentType = (req.get("Content-Type") || "").split(";")[0].trim().toLowerCase();
  if (!Object.prototype.hasOwnProperty.call(MIME_TYPES, contentType)) return res.status(415).json({ error: "unsupported_video_type" });
  req.videoContentType = contentType;
  next();
}, express.raw({ type: () => true, limit: MAX_VIDEO_BYTES }), async (req, res) => {
  if (!Buffer.isBuffer(req.body) || req.body.length === 0 || req.body.length > MAX_VIDEO_BYTES) return res.status(400).json({ error: "invalid_video_body" });
  try {
    const [rows] = await pool.execute(
      "SELECT object_key, content_type, file_size FROM alkareem_appeal_videos WHERE id = ? AND status = 'pending' AND uploaded_by_open_id = ? LIMIT 1",
      [req.params.id, req.admin.user.id]
    );
    const video = rows[0];
    if (!video) return res.status(404).json({ error: "video_not_found" });
    if (video.content_type !== req.videoContentType || Number(video.file_size) !== req.body.length) return res.status(400).json({ error: "video_metadata_mismatch" });

    const uploadUrl = await storagePresign(video.object_key);
    const upload = await fetch(uploadUrl, { method: "PUT", headers: { "Content-Type": video.content_type }, body: req.body });
    if (!upload.ok) return res.status(502).json({ error: "storage_upload_failed" });
    const [result] = await pool.execute(
      "UPDATE alkareem_appeal_videos SET status = 'published' WHERE id = ? AND status = 'pending' AND uploaded_by_open_id = ? AND file_size = ? AND content_type = ?",
      [req.params.id, req.admin.user.id, req.body.length, req.videoContentType]
    );
    if (!result.affectedRows) return res.status(409).json({ error: "video_state_changed" });
    res.json({ ok: true });
  } catch (_) { res.status(502).json({ error: "storage_upload_failed" }); }
});

app.use(express.static(path.join(__dirname, "dist"), { index: "index.html", dotfiles: "ignore", fallthrough: true }));
app.use((_req, res) => res.status(404).send("Not found"));

if (require.main === module) {
  const server = app.listen(PORT, "0.0.0.0", async () => {
    try {
      await initializeSchema();
      const auth = await getAuthHelpers();
      await auth.initializeAdminAccount();
      ready = true;
      console.log(`Al-Kareem API listening on ${PORT}`);
    } catch (_) {
      console.error("Application initialization failed");
      server.close(() => process.exit(1));
    }
  });
}

module.exports = { app, initializeSchema, pool };
