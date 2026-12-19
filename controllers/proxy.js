"use strict";

const express = require("express");
const { safeGet } = require("../server/url-safety");
const { parseTarget, rewriteHtml } = require("../server/proxy/html");

const router = express.Router();
const WINDOW_MS = 5 * 60 * 1000;
const MAX_REQUESTS = 30;
const attempts = new Map();

function allowed(ip) {
  const now = Date.now();
  let entry = attempts.get(ip);
  if (!entry || now >= entry.resetAt) {
    entry = { count: 0, resetAt: now + WINDOW_MS };
    attempts.set(ip, entry);
  }
  if (entry.count >= MAX_REQUESTS) return false;
  entry.count += 1;
  if (attempts.size > 5000) {
    for (const [key, value] of attempts) if (now >= value.resetAt) attempts.delete(key);
  }
  return true;
}

router.get("/", (req, res) => {
  res.set("Cache-Control", "no-store");
  res.render("proxy/index", { initialUrl: "" });
});

router.get("/content", async (req, res) => {
  res.set({
    "Cache-Control": "no-store",
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "no-referrer",
    "Content-Security-Policy": "sandbox; default-src https: data:; img-src https: data:; style-src https: 'unsafe-inline' data:; font-src https: data:; media-src https: data:; script-src 'none'; object-src 'none'; base-uri 'none'; form-action 'none'; frame-ancestors 'self'"
  });

  const ip = req.ip || req.socket.remoteAddress || "unknown";
  if (!allowed(ip)) {
    return res.status(429).type("text/plain; charset=utf-8").send("アクセス回数が上限に達しました。5分後に再試行してください。");
  }

  try {
    const target = parseTarget(req.query.url);
    const response = await safeGet(target.href, {
      headers: {
        "User-Agent": "Mozilla/5.0 (compatible; wkt-Plus-WebProxy/1.0)",
        "Accept": "text/html,application/xhtml+xml"
      }
    });
    const contentType = String(response.headers && response.headers["content-type"] || "").toLowerCase();
    if (!contentType.includes("text/html") && !contentType.includes("application/xhtml+xml")) {
      return res.status(415).type("text/plain; charset=utf-8").send("初期バージョンではHTMLページのみ表示できます。");
    }
    const html = rewriteHtml(response.data, target);
    return res.status(200).type("html").send(html);
  } catch (error) {
    const status = error.code === "ERR_PROXY_INPUT" || error.code === "ERR_UNSAFE_URL" ? 400 : 502;
    const message = status === 400 ? error.message : "接続先のページを取得できませんでした。";
    return res.status(status).type("text/plain; charset=utf-8").send(message);
  }
});

module.exports = router;
