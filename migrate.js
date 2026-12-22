"use strict";
const { pool, initializeSchema } = require("./db");

initializeSchema()
  .then(() => console.log("Database schema is ready."))
  .catch(() => { console.error("Database migration failed."); process.exitCode = 1; })
  .finally(() => pool.end());
