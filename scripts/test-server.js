"use strict";

const security = require("../server/security");

async function start() {
  process.env.WKT_PASSWORD_HASH = await security.hashPassword("browser-test-password-2026");
  process.env.WKT_SESSION_SECRET = "browser-test-session-secret-at-least-32-bytes";
  const app = require("../server");
  const port = Number(process.env.PORT || 4173);
  app.listen(port, "127.0.0.1", () => {
    console.log(`Browser test server listening on ${port}`);
  });
}

start().catch((error) => {
  console.error(error);
  process.exitCode = 1;
});
