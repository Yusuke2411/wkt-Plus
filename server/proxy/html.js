"use strict";

const MAX_URL_LENGTH = 2048;

function parseTarget(raw) {
  if (typeof raw !== "string" || raw.length === 0 || raw.length > MAX_URL_LENGTH) {
    const error = new Error("URLは1〜2048文字で入力してください。");
    error.code = "ERR_PROXY_INPUT";
    throw error;
  }
  let target;
  try { target = new URL(raw); }
  catch {
    const error = new Error("有効なURLを入力してください。");
    error.code = "ERR_PROXY_INPUT";
    throw error;
  }
  if (!["http:", "https:"].includes(target.protocol) || target.username || target.password) {
    const error = new Error("HTTPまたはHTTPSの公開URLのみ利用できます。");
    error.code = "ERR_PROXY_INPUT";
    throw error;
  }
  return target;
}

function escapeAttribute(value) {
  return String(value).replace(/&/g, "&amp;").replace(/"/g, "&quot;").replace(/</g, "&lt;");
}

function rewriteHtml(input, targetUrl) {
  const target = targetUrl instanceof URL ? targetUrl : parseTarget(targetUrl);
  let html = String(input);

  // Remove active or embedded content. The proxy is intentionally read-only in v1.
  html = html
    .replace(/<script\b[^>]*>[\s\S]*?<\/script\s*>/gi, "")
    .replace(/<script\b[^>]*\/?\s*>/gi, "")
    .replace(/<iframe\b[^>]*>[\s\S]*?<\/iframe\s*>/gi, "")
    .replace(/<(?:object|embed|applet)\b[^>]*>[\s\S]*?<\/(?:object|embed|applet)\s*>/gi, "")
    .replace(/<(?:object|embed|applet)\b[^>]*\/?>/gi, "")
    .replace(/<form\b[^>]*>[\s\S]*?<\/form\s*>/gi, "")
    .replace(/<form\b[^>]*\/?>/gi, "")
    .replace(/<base\b[^>]*>/gi, "")
    .replace(/<meta\b[^>]*http-equiv\s*=\s*["']?refresh["']?[^>]*>/gi, "");

  // Remove event handlers and dangerous URL-bearing attributes.
  html = html.replace(/\s(on[a-z]+)\s*=\s*("[^"]*"|'[^']*'|[^\s>]+)/gi, "");
  html = html.replace(/\s(srcdoc)\s*=\s*("[^"]*"|'[^']*'|[^\s>]+)/gi, "");
  html = html.replace(/\s(href|src|action|formaction)\s*=\s*(["'])\s*(?:javascript|vbscript|data):[\s\S]*?\2/gi, "");

  // Route only navigational anchors back through the authenticated proxy.
  // Resource links (for example stylesheets) stay on their original public URL.
  html = html.replace(/<a\\b([^>]*)>/gi, (tag, attributes) => {
    const rewritten = attributes.replace(/\\bhref\\s*=\\s*(["'])(.*?)\\1/i, (match, quote, raw) => {
      const value = raw.trim();
      if (!value || value.startsWith("#") || /^(mailto:|tel:)/i.test(value)) return match;
      try {
        const absolute = new URL(value, target).href;
        return "href=" + quote + escapeAttribute("/proxy/content?url=" + encodeURIComponent(absolute)) + quote;
      } catch { return ""; }
    });
    return "<a" + rewritten + ">";
  });

  html = html.replace(/<link\\b([^>]*)>/gi, (tag, attributes) => {
    const rewritten = attributes.replace(/\\bhref\\s*=\\s*(["'])(.*?)\\1/i, (match, quote, raw) => {
      try { return "href=" + quote + escapeAttribute(new URL(raw, target).href) + quote; }
      catch { return ""; }
    });
    return "<link" + rewritten + ">";
  });

  // Resolve resource URLs against the requested page; scripts and active embeds
  // were removed above. The iframe is sandboxed and the response has a restrictive CSP.
  html = html.replace(/\s(src)\s*=\s*(["'])(.*?)\2/gi, (match, attr, quote, raw) => {
    try { return " src=" + quote + escapeAttribute(new URL(raw, target).href) + quote; }
    catch { return ""; }
  });

  const head = "<meta charset=\"utf-8\"><meta name=\"referrer\" content=\"no-referrer\">";
  if (/<head\b[^>]*>/i.test(html)) return html.replace(/<head\b[^>]*>/i, match => match + head);
  return "<!doctype html><html><head>" + head + "</head><body>" + html + "</body></html>";
}

module.exports = { parseTarget, rewriteHtml, MAX_URL_LENGTH };
