"use strict";

const test = require("node:test");
const assert = require("node:assert/strict");
const { parseTarget, rewriteHtml } = require("../server/proxy/html");

test("proxy accepts only HTTP and HTTPS URLs without credentials", () => {
  assert.equal(parseTarget("https://example.com/path").hostname, "example.com");
  for (const value of ["file:///etc/passwd", "javascript:alert(1)", "ftp://example.com", "https://user:pass@example.com"]) {
    assert.throws(() => parseTarget(value), { code: "ERR_PROXY_INPUT" });
  }
});

test("proxy rejects empty and oversized URL inputs", () => {
  assert.throws(() => parseTarget(""), { code: "ERR_PROXY_INPUT" });
  assert.throws(() => parseTarget("https://example.com/" + "a".repeat(2050)), { code: "ERR_PROXY_INPUT" });
});

test("proxy removes scripts, forms, embedded documents and event handlers", () => {
  const source = '<html><head></head><body><script>alert(1)</script><form action="/send"><input></form><iframe src="https://evil.example"></iframe><img src="/image.png" onerror="alert(1)"><a href="/next" onclick="alert(1)">Next</a></body></html>';
  const result = rewriteHtml(source, "https://example.com/start");
  assert.doesNotMatch(result, /<script|<form|<iframe|onerror=|onclick=/i);
  assert.match(result, /https%3A%2F%2Fexample.com%2Fnext/);
  assert.match(result, /https:\/\/example.com\/image.png/);
});

test("proxy keeps stylesheet links external while rewriting page anchors", () => {
  const result = rewriteHtml('<link rel="stylesheet" href="/site.css"><a href="/next">Next</a>', "https://example.com/start");
  assert.ok(result.includes('href="https://example.com/site.css"'));
  assert.ok(result.includes('href="/proxy/content?url=https%3A%2F%2Fexample.com%2Fnext"'));
});

test("proxy does not rewrite fragment, mailto or telephone links", () => {
  const result = rewriteHtml('<a href="#part">Part</a><a href="mailto:a@example.com">Mail</a><a href="tel:123">Call</a>', "https://example.com/");
  assert.ok(result.includes('href="#part"'));
  assert.ok(result.includes('href="mailto:a@example.com"'));
  assert.ok(result.includes('href="tel:123"'));
});

test("proxy blocks javascript URL attributes", () => {
  const result = rewriteHtml('<a href="javascript:alert(1)">Bad</a><img src="data:text/html,evil">', "https://example.com/");
  assert.doesNotMatch(result, /javascript:|data:text\/html/i);
});
