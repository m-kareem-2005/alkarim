import { getMigrations } from "better-auth/db/migration";
import { auth } from "./auth.mjs";
import database from "./db.js";

if (process.env.MANUS_WEBDEV_TEST_ACTIVE !== "1" && process.env.ALLOW_SHARED_AUTH_MIGRATION !== "true") {
  throw new Error("Refusing to migrate a shared database outside an isolated test or explicit maintenance authorization");
}

try {
  const { runMigrations } = await getMigrations(auth.options);
  await runMigrations();
  console.log("Better Auth schema is ready.");
} catch (_) {
  console.error("Better Auth migration failed.");
  process.exitCode = 1;
} finally {
  await database.pool.end();
}
