"use strict";

const test = require("node:test");
const assert = require("node:assert/strict");
const security = require("../server/security");

const clientFetch = globalThis.fetch;
const PASSWORD = "twitch-proxy-integration-password-2026";
const SECRET = "twitch-proxy-integration-secret-at-least-32-bytes";
let server;
let baseUrl;
let cookie;
let originalFetch;

test.before(async () => {
  process.env.WKT_PASSWORD_HASH = await security.hashPassword(PASSWORD);
  process.env.WKT_SESSION_SECRET = SECRET;
  const app = require("../server");
  server = app.listen(0, "127.0.0.1");
  await new Promise((resolve, reject) => {
    server.once("listening", resolve);
    server.once("error", reject);
  });
  baseUrl = `http://127.0.0.1:${server.address().port}`;

  const login = await clientFetch(baseUrl + "/login", {
    method: "POST",
    redirect: "manual",
    headers: { "content-type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams({ password: PASSWORD }).toString()
  });
  assert.equal(login.status, 303);
  cookie = (login.headers.get("set-cookie") || "").split(";")[0];
  assert.match(cookie, /^wkt_session=/);
  originalFetch = clientFetch;
});

test.after(async () => {
  globalThis.fetch = originalFetch;
  if (server) await new Promise((resolve, reject) => server.close((err) => err ? reject(err) : resolve()));
});

function proxyUrl(upstream) {
  return baseUrl + "/other/ttv/proxy?u=" + encodeURIComponent(upstream);
}

function requestHeaders(extra = {}) {
  return {
    cookie,
    "sec-fetch-site": "same-origin",
    "sec-fetch-mode": "cors",
    "sec-fetch-dest": "empty",
    ...extra
  };
}

test("Twitch proxy rejects requests without same-origin context", async () => {
  const response = await clientFetch(proxyUrl("https://usher.ttvnw.net/api/channel/hls/example.m3u8"), {
    headers: { cookie }
  });
  assert.equal(response.status, 403);
  assert.match(await response.text(), /このアプリ内からのみ利用できます/);
});

test("Twitch proxy rejects non-allowlisted upstream URLs", async () => {
  const response = await clientFetch(proxyUrl("https://example.com/master.m3u8"), {
    headers: requestHeaders()
  });
  assert.equal(response.status, 400);
  assert.match(await response.text(), /許可されていないURLです/);
});

test("Twitch proxy rewrites playlist variant URLs and returns safe headers", async () => {
  const upstreamBody = [
    "#EXTM3U",
    "#EXT-X-STREAM-INF:BANDWIDTH=800000",
    "https://edge.playlist.ttvnw.net/path/variant.m3u8"
  ].join("\n");
  globalThis.fetch = async (url, options) => {
    assert.match(String(url), /^https:\/\/usher\.ttvnw\.net\//);
    assert.equal(options.redirect, "manual");
    return new Response(upstreamBody, {
      status: 200,
      headers: { "content-type": "application/vnd.apple.mpegurl" }
    });
  };

  const response = await clientFetch(proxyUrl("https://usher.ttvnw.net/api/channel/hls/example.m3u8"), {
    headers: requestHeaders()
  });
  assert.equal(response.status, 200);
  assert.match(response.headers.get("content-type"), /application\/vnd\.apple\.mpegurl/);
  assert.equal(response.headers.get("cache-control"), "no-store, no-transform");
  assert.equal(response.headers.get("cross-origin-resource-policy"), "same-origin");
  const body = await response.text();
  assert.match(body, /^#EXTM3U/);
  assert.match(body, /\/other\/ttv\/proxy\?u=https%3A%2F%2Fedge\.playlist\.ttvnw\.net/);
});

test("Twitch proxy rejects redirects to hosts outside the allowlist", async () => {
  globalThis.fetch = async () => new Response(null, {
    status: 302,
    headers: { location: "https://attacker.example/redirected.m3u8" }
  });

  const response = await clientFetch(proxyUrl("https://usher.ttvnw.net/api/channel/hls/example.m3u8"), {
    headers: requestHeaders()
  });
  assert.equal(response.status, 502);
  assert.match(await response.text(), /許可されていないリダイレクト先/);
});

test("Twitch proxy converts upstream HTTP errors to 502", async () => {
  globalThis.fetch = async () => new Response("upstream unavailable", { status: 503 });

  const response = await clientFetch(proxyUrl("https://usher.ttvnw.net/api/channel/hls/example.m3u8"), {
    headers: requestHeaders()
  });
  assert.equal(response.status, 502);
  assert.match(await response.text(), /TwitchがHTTP 503\s*を返しました/);
});

test("Twitch proxy rejects an oversized manifest", async () => {
  globalThis.fetch = async () => new Response("x".repeat(1024 * 1024 + 1), { status: 200 });

  const response = await clientFetch(proxyUrl("https://usher.ttvnw.net/api/channel/hls/example.m3u8"), {
    headers: requestHeaders()
  });
  assert.equal(response.status, 502);
  assert.match(await response.text(), /マニフェストが大きすぎます/);
});


test("Twitch pages and proxy require an authenticated session", async () => {
  const paths = [
    "/other/ttv",
    "/other/ttv/suggest?q=game",
    "/other/ttv/cat/example-game",
    "/other/ttv/ch/example_channel",
    "/other/ttv/l/example_channel",
    "/other/ttv/v/123456789",
    "/other/ttv/c/example-clip",
    "/other/ttv/proxy?u=" + encodeURIComponent("https://usher.ttvnw.net/api/channel/hls/example.m3u8")
  ];
  for (const path of paths) {
    const response = await clientFetch(baseUrl + path, { redirect: "manual" });
    assert.equal(response.status, 401, path + " must require login");
    assert.deepEqual(await response.json(), { error: "login required" });
  }
});

test("Twitch routes reject malformed category, channel, VOD, and clip identifiers", async () => {
  const paths = [
    "/other/ttv/cat/invalid!",
    "/other/ttv/cat/example-game/unknown",
    "/other/ttv/ch/invalid!",
    "/other/ttv/ch/example_channel/unknown",
    "/other/ttv/l/invalid!",
    "/other/ttv/v/not-a-number",
    "/other/ttv/c/invalid!"
  ];

  for (const path of paths) {
    const response = await clientFetch(baseUrl + path, {
      headers: { cookie },
      redirect: "manual"
    });
    assert.ok(
      response.status === 400 || response.status === 404,
      path + " should reject malformed input without contacting Twitch"
    );
  }
});

test("Twitch search redirects blank queries to the category home", async () => {
  const response = await clientFetch(baseUrl + "/other/ttv/s?q=%20%20", {
    headers: { cookie },
    redirect: "manual"
  });
  assert.equal(response.status, 302);
  assert.equal(response.headers.get("location"), "/other/ttv/");
});

test("Twitch search suggestions return an empty list for a blank query", async () => {
  const response = await clientFetch(baseUrl + "/other/ttv/suggest?q=%20", {
    headers: { cookie }
  });
  assert.equal(response.status, 200);
  assert.deepEqual(await response.json(), []);
});


test("Twitch proxy converts upstream timeouts to a clear 502 response", async () => {
  globalThis.fetch = async () => {
    const error = new Error("The operation was aborted");
    error.name = "TimeoutError";
    throw error;
  };

  const response = await clientFetch(proxyUrl("https://usher.ttvnw.net/api/channel/hls/example.m3u8"), {
    headers: requestHeaders()
  });
  assert.equal(response.status, 502);
  assert.match(await response.text(), /Twitchへの接続がタイムアウトしました/);
});

test("Twitch proxy stops after the configured redirect limit", async () => {
  let calls = 0;
  globalThis.fetch = async () => {
    calls += 1;
    return new Response(null, {
      status: 302,
      headers: { location: "https://edge.playlist.ttvnw.net/redirect.m3u8" }
    });
  };

  const response = await clientFetch(proxyUrl("https://usher.ttvnw.net/api/channel/hls/example.m3u8"), {
    headers: requestHeaders()
  });
  assert.equal(response.status, 502);
  assert.equal(calls, 3, "initial request plus at most two redirects");
  assert.match(await response.text(), /リダイレクトが多すぎます/);
});

test("Twitch proxy rejects manifests whose declared Content-Length exceeds the limit", async () => {
  globalThis.fetch = async () => new Response("small body", {
    status: 200,
    headers: { "content-length": String(1024 * 1024 + 1) }
  });

  const response = await clientFetch(proxyUrl("https://usher.ttvnw.net/api/channel/hls/example.m3u8"), {
    headers: requestHeaders()
  });
  assert.equal(response.status, 502);
  assert.match(await response.text(), /Content-Length/);
});
