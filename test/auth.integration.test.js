"use strict";

const test = require("node:test");
const assert = require("node:assert/strict");
const security = require("../server/security");

const PASSWORD = "integration-test-password-2026";
const SESSION_SECRET = "integration-test-session-secret-32-bytes-minimum";

let server;
let baseUrl;
let app;

test.before(async () => {
  process.env.WKT_PASSWORD_HASH = await security.hashPassword(PASSWORD);
  process.env.WKT_SESSION_SECRET = SESSION_SECRET;
  app = require("../server");
  server = app.listen(0, "127.0.0.1");
  await new Promise((resolve, reject) => {
    server.once("listening", resolve);
    server.once("error", reject);
  });
  baseUrl = `http://127.0.0.1:${server.address().port}`;
});

test.after(async () => {
  if (server) await new Promise((resolve, reject) => server.close((err) => err ? reject(err) : resolve()));
});

async function postLogin(password, ip, extraHeaders = {}) {
  return fetch(baseUrl + "/login", {
    method: "POST",
    redirect: "manual",
    headers: {
      "content-type": "application/x-www-form-urlencoded",
      "x-forwarded-for": ip,
      ...extraHeaders
    },
    body: new URLSearchParams({ password }).toString()
  });
}

test("unauthenticated browser navigation redirects to login", async () => {
  const response = await fetch(baseUrl + "/", {
    redirect: "manual",
    headers: { accept: "text/html" }
  });
  assert.equal(response.status, 302);
  assert.equal(response.headers.get("location"), "/login");
  assert.equal(response.headers.get("cache-control"), "no-store");
});

test("login page is public and sends security headers", async () => {
  const response = await fetch(baseUrl + "/login");
  assert.equal(response.status, 200);
  assert.match(await response.text(), /続行するにはパスワードを入力してください/);
  assert.equal(response.headers.get("x-content-type-options"), "nosniff");
  assert.equal(response.headers.get("x-frame-options"), "SAMEORIGIN");
  assert.equal(response.headers.get("referrer-policy"), "strict-origin-when-cross-origin");
  assert.equal(response.headers.get("content-security-policy"), "frame-ancestors 'self'");
});

test("protected API requests return 401 without a session", async () => {
  const response = await fetch(baseUrl + "/other/ttv", {
    headers: { accept: "application/json" }
  });
  assert.equal(response.status, 401);
  assert.deepEqual(await response.json(), { error: "login required" });
});

test("invalid credentials are rejected", async () => {
  const response = await postLogin("incorrect-password-value", "198.51.100.11");
  assert.equal(response.status, 401);
  assert.match(await response.text(), /認証情報を確認してください/);
  assert.equal(response.headers.get("set-cookie"), null);
});

test("valid login creates an HttpOnly SameSite=Lax session", async () => {
  const response = await postLogin(PASSWORD, "198.51.100.12");
  assert.equal(response.status, 303);
  assert.equal(response.headers.get("location"), "/wkt");
  const cookie = response.headers.get("set-cookie");
  assert.ok(cookie);
  assert.match(cookie, /^wkt_session=/);
  assert.match(cookie, /HttpOnly/i);
  assert.match(cookie, /SameSite=Lax/i);
  assert.match(cookie, /Path=\//i);
  assert.doesNotMatch(cookie, /Secure/i, "plain HTTP test server should not mark cookie Secure");

  const cookiePair = cookie.split(";")[0];
  const protectedPage = await fetch(baseUrl + "/app", {
    headers: { cookie: cookiePair },
    redirect: "manual"
  });
  assert.equal(protectedPage.status, 200);

  const logout = await fetch(baseUrl + "/logout", {
    method: "POST",
    headers: { cookie: cookiePair },
    redirect: "manual"
  });
  assert.equal(logout.status, 303);
  assert.equal(logout.headers.get("location"), "/login");
  assert.match(logout.headers.get("set-cookie") || "", /Expires=Thu, 01 Jan 1970/i);

  const afterLogout = await fetch(baseUrl + "/app", { redirect: "manual" });
  assert.equal(afterLogout.status, 401);
});

test("cross-site login submissions are rejected", async () => {
  const response = await postLogin(PASSWORD, "198.51.100.13", {
    origin: "https://attacker.example"
  });
  assert.equal(response.status, 403);
});

test("login rate limit blocks the sixth attempt in a 15-minute window", async () => {
  const ip = "198.51.100.14";
  for (let i = 0; i < 5; i++) {
    const response = await postLogin("wrong-password-attempt-" + i, ip);
    assert.equal(response.status, 401);
  }
  const limited = await postLogin("another-wrong-password", ip);
  assert.equal(limited.status, 429);
  assert.match(await limited.text(), /試行回数が上限に達しました/);
});


test("existing YouTube and SoundCloud routes remain behind authentication", async () => {
  const protectedPaths = ["/wkt/yt/edurl", "/wakams/", "/wakams/f"];
  for (const path of protectedPaths) {
    const response = await fetch(baseUrl + path, { redirect: "manual" });
    assert.equal(response.status, 401, path + " must require login");
    assert.deepEqual(await response.json(), { error: "login required" });
  }
});

test("authenticated SoundCloud landing and favorites pages still render", async () => {
  const login = await postLogin(PASSWORD, "198.51.100.21");
  assert.equal(login.status, 303);
  const cookie = (login.headers.get("set-cookie") || "").split(";")[0];
  assert.match(cookie, /^wkt_session=/);

  for (const path of ["/wakams/", "/wakams/f"]) {
    const response = await fetch(baseUrl + path, { headers: { cookie } });
    assert.equal(response.status, 200, path + " should render after login");
    assert.match(response.headers.get("content-type") || "", /text\/html/);
  }
});

test("cross-site logout submissions are rejected", async () => {
  const response = await fetch(baseUrl + "/logout", {
    method: "POST",
    redirect: "manual",
    headers: { origin: "https://attacker.example" }
  });
  assert.equal(response.status, 403);
});


test("same-site but cross-origin logout submissions are rejected", async () => {
  const response = await fetch(baseUrl + "/logout", {
    method: "POST",
    redirect: "manual",
    headers: {
      "sec-fetch-site": "same-site",
      origin: "https://untrusted-sibling.example"
    }
  });
  assert.equal(response.status, 403);
});
