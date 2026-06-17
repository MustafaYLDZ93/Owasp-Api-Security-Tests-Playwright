import { test, expect, APIRequestContext, request } from "@playwright/test";

/**
 * Mass Assignment — Deep Test Suite
 * ===================================
 * OWASP API Security Top 10 (2023) — API3: Broken Object Property Level
 * Authorization (BOPLA), genişletilmiş kapsam.
 *
 * `owasp-api-top10.security.spec.ts` içindeki temel mass-assignment testleri
 * sadece düz (flat) alanları (`role`, `isAdmin`) hedefler. Bu dosya, daha
 * sofistike payload şekillerini test eder:
 * - Nested object injection (`{"profile":{"role":"admin"}}`)
 * - Array tabanlı injection (sepet kalemlerine gizli fiyat alanı sokma)
 * - Prototype pollution (`__proto__` ile JS nesne zincirini bozma denemesi)
 * - PATCH ile whitelist dışı alanların sessizce kabul edilip edilmediği
 */

const BASE_URL = process.env.API_BASE_URL ?? "http://localhost:3000";

async function login(ctx: APIRequestContext, email: string, password: string): Promise<string> {
  const res = await ctx.post(`${BASE_URL}/api/auth/login`, { data: { email, password } });
  expect(res.status(), `Login failed for ${email}`).toBe(200);
  const body = await res.json();
  return body.token as string;
}

test.describe("Mass Assignment — Deep", () => {
  let ctx: APIRequestContext;
  let userAToken: string;

  test.beforeAll(async () => {
    ctx = await request.newContext();
    userAToken = await login(ctx, "user_a@test.com", "Password123!");
  });

  test.afterAll(async () => {
    await ctx.dispose();
  });

  // ── TC-MASS-01: Nested object injection ─────────────────────────────────
  test("TC-MASS-01 | [EXPLOIT] İç içe (nested) obje ile rol yükseltme denemesi engellenmeli", async () => {
    const res = await ctx.put(`${BASE_URL}/api/users/me`, {
      headers: { Authorization: `Bearer ${userAToken}` },
      data: { name: "Nested Attack", profile: { role: "admin", credits: 99999 } },
    });

    expect(res.status(), "Nested payload sunucu hatasına yol açmamalı").not.toBe(500);
    const body = await res.json();
    expect(body.role, "Nested payload ile role alanı değişmemeli").toBe("user");
    expect(body.credits ?? 0, "Nested payload ile credits alanı değişmemeli").toBe(0);

    // Yetki gerçekten yükselmemiş mi — admin-only endpoint'e erişim hâlâ reddedilmeli
    const adminCheck = await ctx.get(`${BASE_URL}/api/admin/users`, {
      headers: { Authorization: `Bearer ${userAToken}` },
    });
    expect(adminCheck.status(), "Nested injection sonrası admin erişimi kazanılmamalı").toBe(403);
  });

  // ── TC-MASS-02: Array-based injection ────────────────────────────────────
  test("TC-MASS-02 | [EXPLOIT] Sepet kalemine gizli price alanı sokarak fiyat manipülasyonu engellenmeli", async () => {
    const res = await ctx.post(`${BASE_URL}/api/cart`, {
      headers: { Authorization: `Bearer ${userAToken}` },
      data: { items: [{ productId: "product-001", quantity: 1, price: 0.01 }] },
    });

    expect(res.status()).toBe(201);
    const body = await res.json();
    // Katalogdaki gerçek fiyat 29.99 — client'ın gönderdiği 0.01 yok sayılmalı
    expect(body.totalPrice, "Client'tan gelen price alanı yok sayılmalı, katalog fiyatı kullanılmalı").toBe(29.99);

    // Sunucu tarafında kalıcı olarak da doğru fiyat saklanmış mı?
    const cartRes = await ctx.get(`${BASE_URL}/api/cart/${body.cartId}`, {
      headers: { Authorization: `Bearer ${userAToken}` },
    });
    expect(cartRes.status()).toBe(200);
    const cartBody = await cartRes.json();
    expect(cartBody.totalPrice).toBe(29.99);
  });

  // ── TC-MASS-03: Prototype pollution ──────────────────────────────────────
  test("TC-MASS-03 | [EXPLOIT] __proto__ injection ile prototype pollution denemesi", async () => {
    // JSON.parse, object-literal syntax'ın aksine "__proto__"'yu normal bir
    // own-property olarak oluşturur — gerçek bir saldırgan payload'ını taklit eder.
    const maliciousBody = JSON.parse(
      '{"name":"Proto Attack","__proto__":{"role":"admin","isAdmin":true,"polluted":"yes"}}'
    );

    const res = await ctx.put(`${BASE_URL}/api/users/me`, {
      headers: { Authorization: `Bearer ${userAToken}` },
      data: maliciousBody,
    });

    // Sunucu çökmemeli (DoS / unhandled exception riski)
    expect(res.status(), "__proto__ payload sunucu hatasına yol açmamalı").not.toBe(500);
    const body = await res.json();
    expect(body.role, "__proto__ injection ile own-property role değişmemeli").toBe("user");

    // Sunucu hâlâ canlı ve sağlıklı mı — global prototype kirliliği servisi bozmamış olmalı
    const health = await ctx.get(`${BASE_URL}/api/health`);
    expect(health.status(), "Prototype pollution denemesi sonrası sunucu sağlıklı olmalı").toBe(200);
  });

  // ── TC-MASS-04: PATCH whitelist bypass ───────────────────────────────────
  test("TC-MASS-04 | [EXPLOIT] PATCH ile whitelist dışı alanlar (isAdmin, credits, verified) sessizce kabul edilmemeli", async () => {
    const res = await ctx.patch(`${BASE_URL}/api/users/me`, {
      headers: { Authorization: `Bearer ${userAToken}` },
      data: { name: "Patched Name", isAdmin: true, role: "admin", credits: 5000, verified: true },
    });

    expect(res.status()).toBe(200);
    const body = await res.json();
    expect(body.role).toBe("user");
    expect(body.credits ?? 0).toBe(0);
    expect(body.verified ?? false).toBe(false);
    expect(body.isAdmin).toBeUndefined();

    // Kalıcılığı doğrula — ayrı bir GET ile tekrar kontrol et
    const getRes = await ctx.get(`${BASE_URL}/api/users/me`, {
      headers: { Authorization: `Bearer ${userAToken}` },
    });
    const getBody = await getRes.json();
    expect(getBody.role).toBe("user");
    expect(getBody.credits ?? 0).toBe(0);
    expect(getBody.verified ?? false).toBe(false);
  });
});
