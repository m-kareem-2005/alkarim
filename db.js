"use strict";

const mysql = require("mysql2/promise");
if (!process.env.DATABASE_URL) throw new Error("DATABASE_URL is required");

const databaseUrl = new URL(process.env.DATABASE_URL);
databaseUrl.searchParams.set("connectionLimit", "8");
databaseUrl.searchParams.set("maxIdle", "4");
databaseUrl.searchParams.set("idleTimeout", "240000");
const pool = mysql.createPool(databaseUrl.toString());

async function initializeSchema() {
  await pool.execute(`CREATE TABLE IF NOT EXISTS alkareem_admin_sessions (
    token_hash CHAR(64) NOT NULL PRIMARY KEY,
    open_id VARCHAR(128) NOT NULL,
    csrf_token VARCHAR(80) NOT NULL,
    expires_at DATETIME NOT NULL,
    created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    INDEX idx_admin_sessions_expiry (expires_at)
  ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4`);
  await pool.execute(`CREATE TABLE IF NOT EXISTS alkareem_appeal_videos (
    id CHAR(36) NOT NULL PRIMARY KEY,
    title VARCHAR(140) NOT NULL,
    object_key VARCHAR(512) NOT NULL,
    content_type VARCHAR(64) NOT NULL,
    file_size BIGINT UNSIGNED NOT NULL,
    status VARCHAR(16) NOT NULL,
    uploaded_by_open_id VARCHAR(128) NOT NULL,
    created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    INDEX idx_appeal_videos_status_created (status, created_at)
  ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4`);
}

module.exports = { pool, initializeSchema };
