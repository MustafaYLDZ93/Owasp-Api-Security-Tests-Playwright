import { test, expect, APIRequestContext, request } from "@playwright/test";

/**
 * HTTP Parameter Pollution & CORS Test Suite
 * ===================================
 * OWASP API Security Top 10 (2023) — API8: Security Misconfiguration,
 * `owasp-api-top10.security.spec.ts` içindeki temel CORS wildcard testinin
 * (TC-MISCONF-04) ve open-redirect testinin (TC-UNSAFE-03) ötesinde, HTTP
 * Parameter Pollution (HPP) ile doğrulama atlatma ve CORS origin yansıtma
 * (reflection) zafiyetlerine odaklanır.
 *
 * Kapsanan Kategoriler:
 * - Tekrarlanan query parametresi (HPP) ile open-redirect filtresini atlatma
 * - Aynı JSON body içinde tekrarlanan key, farklı tipte değer (type confusion)
 * - Origin: null ile CORS kontrolünü atlatma
 * - Keyfi (arbitrary) Origin'in Access-Control-Allow-Origin'e yansıtılması
 */

const BASE_URL = process.env.API_BASE_URL ?? "http://localhost:3000";

async function login(ctx: APIRequestContext, email: string, password: string): Promise<string> {
  const res = await ctx.post(`${BASE_URL}/api/auth/login`, { data: { email, password } });
  expect(res.status(), `Login failed for ${email}`).toBe(200);
  const body = await res.json();
  return body.token as string;
}

test.describe("Parameter Pollution & CORS", () => {
  let ctx: APIRequestContext;
  let userAToken: string;

  test.beforeAll(async () => {
    ctx = await request.newContext();
    userAToken = await login(ctx, "user_a@test.com", "Password123!");
  });

  test.afterAll(async () => {
    await ctx.dispose();
  });

  // ── TC-HPP-01: Tekrarlanan query param ile open-redirect filtresini atlatma
  test("TC-HPP-01 | [EXPLOIT] Tekrarlanan 'redirect' query parametresi open-redirect filtresini atlatamamalı", async () => {
    const res = await ctx.get(
      `${BASE_URL}/api/auth/callback?redirect=http://evil.com&redirect=x`,
      { headers: { Authorization: `Bearer ${userAToken}` }, maxRedirects: 0 }
    );

    if ([301, 302, 307, 308].includes(res.status())) {
      const location = res.headers()["location"] ?? "";
      expect(
        location,
        `HPP ile open redirect açığı! Dış URL'e yönlendirme: ${location}`
      ).not.toMatch(/^https?:\/\/(?!localhost|127\.0\.0\.1)/);
    } else {
      expect(res.status(), "Belirsiz/çakışan redirect parametresi reddedilmeli").toBe(400);
    }
  });

  // ── TC-HPP-02: Tekrarlanan JSON key, farklı tip (type confusion) ────────
  test("TC-HPP-02 | [EXPLOIT] Tekrarlanan JSON key (farklı tip) sunucuyu çökertmemeli veya fiyat hesaplamasını bozmamalı", async () => {
    const res = await ctx.post(`${BASE_URL}/api/cart`, {
      headers: { Authorization: `Bearer ${userAToken}`, "Content-Type": "application/json" },
      data: '{"items":[{"productId":"product-001","quantity":1,"quantity":"99999999"}]}',
    });

    expect(res.status(), "Tekrarlanan key içeren body sunucuyu çökertmemeli (500 dönmemeli)").toBe(201);
    const body = await res.json();
    expect(
      body.totalPrice,
      "Tekrarlanan quantity key'i (geçersiz tipte) katalog fiyatını bozmamalı"
    ).toBe(29.99);
  });

  // ── TC-CORS-01: Origin: null ile CORS atlatma ────────────────────────────
  test("TC-CORS-01 | [EXPLOIT] Origin: null ile Access-Control-Allow-Origin elde edilememeli", async () => {
    const res = await ctx.get(`${BASE_URL}/api/health`, {
      headers: { Origin: "null" },
    });

    const acao = res.headers()["access-control-allow-origin"];
    expect(
      acao,
      `Origin: null isteğine ACAO header'ı döndü: ${acao}`
    ).not.toBe("null");
  });

  // ── TC-CORS-02: Keyfi origin yansıtma (reflection) ───────────────────────
  test("TC-CORS-02 | [EXPLOIT] Keyfi/güvenilmeyen Origin Access-Control-Allow-Origin'e yansıtılmamalı", async () => {
    const attackerOrigin = "https://attacker-evil.example";
    const res = await ctx.get(`${BASE_URL}/api/health`, {
      headers: { Origin: attackerOrigin },
    });

    const acao = res.headers()["access-control-allow-origin"];
    expect(acao, "Wildcard '*' kimlik doğrulamalı endpoint'lerde dönmemeli").not.toBe("*");
    expect(
      acao,
      `Güvenilmeyen Origin (${attackerOrigin}) ACAO header'ına yansıtıldı`
    ).not.toBe(attackerOrigin);
  });
});
