"use strict";
const { pool } = require("./db");

(async () => {
  try {
    const [rows] = await pool.query("SHOW TABLES LIKE 'alkareem_%'");
    const names = new Set(rows.map((row) => Object.values(row)[0]));
    for (const required of ["alkareem_admin_sessions", "alkareem_appeal_videos"]) {
      if (!names.has(required)) throw new Error(`Missing ${required}`);
    }
    console.log("Required tables are present.");
  } finally { await pool.end(); }
})().catch(() => { console.error("Database schema verification failed."); process.exitCode = 1; });
