"use strict";

const { test, expect } = require("@playwright/test");

test("unauthenticated visitor is redirected to the login page", async ({ page }) => {
  await page.goto("/");
  await expect(page).toHaveURL(/\/login$/);
  await expect(page.getByRole("heading", { name: "わかめtube Plus" })).toBeVisible();
  await expect(page.locator("#password")).toBeVisible();
});

test("incorrect password displays an authentication error", async ({ page }) => {
  await page.goto("/login");
  await page.locator("#password").fill("incorrect-browser-password");
  await page.getByRole("button", { name: "ログイン" }).click();
  await expect(page.getByRole("alert")).toContainText("認証情報を確認してください");
  await expect(page).toHaveURL(/\/login$/);
});

test("valid login grants a protected session and logout revokes it", async ({ page, context }) => {
  await page.goto("/login");
  await page.locator("#password").fill("browser-test-password-2026");
  await page.getByRole("button", { name: "ログイン" }).click();
  await expect(page).toHaveURL(/\/wkt$/);

  const cookies = await context.cookies();
  const session = cookies.find((cookie) => cookie.name === "wkt_session");
  expect(session).toBeTruthy();
  expect(session.httpOnly).toBe(true);
  expect(session.sameSite).toBe("Lax");

  const protectedResponse = await page.goto("/app");
  expect(protectedResponse.status()).toBe(200);
  await expect(page).toHaveURL(/\/app$/);

  await page.evaluate(async () => {
    await fetch("/logout", { method: "POST", credentials: "same-origin" });
  });
  const afterLogout = await page.goto("/app");
  expect(afterLogout.status()).toBe(200);
  await expect(page).toHaveURL(/\/login$/);
});

test("login form remains usable at a mobile viewport", async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 844 });
  await page.goto("/login");
  await expect(page.locator("#password")).toBeVisible();
  await expect(page.getByRole("button", { name: "ログイン" })).toBeVisible();
});
