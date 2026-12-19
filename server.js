"use strict";
const express = require("express");
const path = require("path");
const compression = require("compression");
const bodyParser = require("body-parser");
const serverYt = require("./server/youtube.js");
const cookieParser = require("cookie-parser");
const security = require("./server/security");

const app = express();

app.use(compression());
// Apply security headers before static files so they cover assets and HTML responses.
app.use((req, res, next) => {
  res.set({
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "SAMEORIGIN",
    "Referrer-Policy": "strict-origin-when-cross-origin",
    "Content-Security-Policy": "frame-ancestors 'self'"
  });
  next();
});
app.use(express.static(path.join(__dirname, "public")));
app.set("view engine", "ejs");
app.set("views", path.join(__dirname, "views"));
app.use(bodyParser.urlencoded({ extended: true }));

// Public assets are served above. Only login endpoints are public pages.
function isPublicPath(pathname) {
  const p = String(pathname || "").toLowerCase().replace(/\/+$/, "") || "/";
  return p === "/login" || p === "/favicon.ico";
}
function isCrossSite(req) {
  const site = req.get("sec-fetch-site");
  if (site && site.toLowerCase() === "cross-site") return true;
  // Sec-Fetch-Site: same-site だけでは同一オリジンを保証しない。
  // sibling subdomain からの CSRF も防ぐため、Origin があれば常に Host と照合する。
  const origin = req.get("origin");
  if (!origin) return false;
  try { return new URL(origin).host !== req.get("host"); } catch { return true; }
}
app.use((req, res, next) => {
  if (isPublicPath(req.path)) return next();
  const dest = req.get("sec-fetch-dest");
  const mode = req.get("sec-fetch-mode");
  const isTopLevelPage = mode === "navigate" &&
    dest === "document" &&
    (req.method === "GET" || req.method === "HEAD");
  // The isolated proxy iframe has an opaque origin. Permit only its read-only
  // HTML navigation endpoint across site boundaries; the normal session check
  // and SSRF-safe upstream fetch still run below. Never extend this to writes.
  const isProxyFrameNavigation = req.method === "GET" &&
    req.path === "/proxy/content" &&
    mode === "navigate" &&
    dest === "iframe";
  if (isCrossSite(req) && !isTopLevelPage && !isProxyFrameNavigation) {
    return res.status(403).json({ error: "forbidden" });
  }
  next();
});
app.set("trust proxy", 1);
app.use(cookieParser());

// Server-side signed sessions. Credentials and signing keys are never sent to the browser.
const SESSION_TTL_MS = 8 * 60 * 60 * 1000;
const loginAttempts = new Map();
function isPageNavigation(req) {
  if (req.get("sec-fetch-mode") === "navigate") return true;
  if (req.method !== "GET" && req.method !== "HEAD") return false;
  return /\btext\/html\b/i.test(req.get("accept") || "");
}
function attemptAllowed(ip) {
  const now = Date.now();
  let entry = loginAttempts.get(ip);
  if (!entry || now >= entry.resetAt) {
    entry = { count: 0, resetAt: now + 15 * 60 * 1000 };
    loginAttempts.set(ip, entry);
  }
  if (entry.count >= 5) return false;
  entry.count += 1;
  if (loginAttempts.size > 5000) {
    for (const [key, value] of loginAttempts) if (now >= value.resetAt) loginAttempts.delete(key);
  }
  return true;
}
app.use((req, res, next) => {
  if (isPublicPath(req.path)) return next();
  if (security.verifySessionToken(req.cookies && req.cookies.wkt_session, process.env.WKT_SESSION_SECRET)) return next();
  res.set("Cache-Control", "no-store");
  if (isPageNavigation(req)) return res.redirect(302, "/login");
  return res.status(401).json({ error: "login required" });
});
app.get('/', (req, res) => {
  if (req.query.r === 'y') {
    res.render("home/index");
  } else {
    res.redirect('/wkt');
  }
});

app.get('/app', (req, res) => {
  res.render("app/list");
});

app.use("/wkt", require("./routes/wakametube"));
app.use("/game", require("./routes/game"));
app.use("/proxy", require("./routes/proxy"));
app.use("/tools", require("./routes/tools"));
app.use("/other", require("./routes/other"));
app.use("/wakams", require("./routes/music"));
app.use("/blog", require("./routes/blog"));

app.get('/login', (req, res) => {
  res.set("Cache-Control", "no-store");
  res.render("home/login", { error: req.query.error ? "認証情報を確認してください。" : "" });
});
app.post('/login', async (req, res) => {
  res.set("Cache-Control", "no-store");
  if (req.get("sec-fetch-site") === "cross-site") return res.status(403).send("Forbidden");
  const origin = req.get("origin");
  if (origin) {
    try { if (new URL(origin).host !== req.get("host")) return res.status(403).send("Forbidden"); }
    catch { return res.status(403).send("Forbidden"); }
  }
  const ip = req.ip || req.socket.remoteAddress || "unknown";
  if (!attemptAllowed(ip)) return res.status(429).render("home/login", { error: "試行回数が上限に達しました。15分後に再試行してください。" });
  const password = req.body && req.body.password;
  const passwordHash = process.env.WKT_PASSWORD_HASH;
  const sessionSecret = process.env.WKT_SESSION_SECRET;
  if (!passwordHash || !sessionSecret || Buffer.byteLength(sessionSecret) < 32) {
    return res.status(503).render("home/login", { error: "サーバー管理者による認証設定が必要です。" });
  }
  let valid = false;
  try { valid = typeof password === "string" && password.length <= 1024 && await security.verifyPassword(password, passwordHash); }
  catch (error) { console.error("Login verification error:", error.message); }
  if (!valid) return res.status(401).render("home/login", { error: "認証情報を確認してください。" });
  loginAttempts.delete(ip);
  const token = security.createSessionToken(sessionSecret, Date.now(), SESSION_TTL_MS);
  res.cookie("wkt_session", token, { httpOnly: true, secure: req.secure, sameSite: "lax", path: "/", maxAge: SESSION_TTL_MS });
  return res.redirect(303, "/wkt");
});
app.post('/logout', (req, res) => {
  res.clearCookie("wkt_session", { httpOnly: true, secure: req.secure, sameSite: "lax", path: "/" });
  res.redirect(303, "/login");
});

app.get('/watch', (req, res) => {
  const videoId = req.query.v;
  if (videoId) {
    res.redirect(`/wkt/watch/${videoId}`);
  } else {
    res.redirect(`/wkt/trend`);
  }
});
app.get('/channel/:id', (req, res) => {
  const id = req.params.id;
    res.redirect(`/wkt/c/${id}`);
});
app.get('/channel/:id/join', (req, res) => {
  const id = req.params.id;
  res.redirect(`/wkt/c/${id}`);
});
app.get('/hashtag/:des', (req, res) => {
  const des = req.params.des;
  res.redirect(`/wkt/s?q=${des}`);
});

app.use("/sandbox", require("./routes/sandbox"));

app.use((req, res) => {
  res.status(404).render("error.ejs", {
    title: "404 Not found",
    content: "そのページは存在しません。",
  });
});
app.on("error", console.error);

// 起動と同時にYouTubeクライアントの準備を始めておく(ここでは待たない)。
// アクセスが来たときは server/youtube.js 側が「準備が終わるまで待つ」ので、
// 準備中のアクセスで失敗することはない。
function warmUpYouTube() {
  serverYt.getClient()
    .then(() => console.log("YouTube client initialized successfully"))
    .catch((e) => {
      console.error("YouTube client initialization failed:", e.message, "cause:", e.cause);
      if (require.main === module) {
        // 常駐サーバー(Render/Railwayなど)では、30秒後に準備をやり直す
        console.log("Retrying YouTube client initialization in 30s...");
        setTimeout(warmUpYouTube, 30000);
      }
      // サーバーレス(Vercel/Netlify)では、次のアクセス時に自動でやり直される
    });
}

process.on("unhandledRejection", console.error);
module.exports = app;

if (require.main === module) {
  warmUpYouTube();
  const PORT = process.env.PORT || 5000;

  app.listen(PORT, "0.0.0.0", () => {
    console.log(`Server running on ${PORT}`);
  });
}
