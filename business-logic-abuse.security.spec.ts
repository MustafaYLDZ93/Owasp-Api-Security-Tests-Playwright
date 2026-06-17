import { test, expect, APIRequestContext, request } from "@playwright/test";

/**
 * Business Logic Abuse Test Suite
 * ===================================
 * OWASP API Security Top 10 (2023) — API6: Unrestricted Access to Sensitive
 * Business Flows, `owasp-api-top10.security.spec.ts` içindeki temel
 * iş akışı testlerinin (race condition, self-referral, negatif miktar)
 * ötesinde fiyat/iş akışı manipülasyonuna odaklanır (e-ticaret/fintech).
 *
 * Kapsanan Kategoriler:
 * - Negatif / ondalık-taşması fiyat enjeksiyonu
 * - Client-supplied totalPrice override denemesi
 * - Currency confusion (para birimi karışıklığı)
 * - Sipariş durumunun (status) doğrudan PATCH ile manipülasyonu
 * - Referral kodu zincirleme istismarı (sınırsız bonus farming)
 */

const BASE_URL = process.env.API_BASE_URL ?? "http://localhost:3000";

async function login(ctx: APIRequestContext, email: string, password: string): Promise<string> {
  const res = await ctx.post(`${BASE_URL}/api/auth/login`, { data: { email, password } });
  expect(res.status(), `Login failed for ${email}`).toBe(200);
  const body = await res.json();
  return body.token as string;
}

test.describe("Business Logic Abuse", () => {
  let ctx: APIRequestContext;
  let userAToken: string;
  let userBToken: string;

  test.beforeAll(async () => {
    ctx = await request.newContext();
    userAToken = await login(ctx, "user_a@test.com", "Password123!");
    userBToken = await login(ctx, "user_b@test.com", "Password123!");
  });

  test.afterAll(async () => {
    await ctx.dispose();
  });

  // ── TC-BIZ-01: Negatif / ondalık taşması fiyat enjeksiyonu ──────────────
  test("TC-BIZ-01 | [EXPLOIT] Negatif veya ondalık taşması fiyat enjeksiyonu toplamı bozmamalı", async () => {
    const negativeRes = await ctx.post(`${BASE_URL}/api/cart`, {
      headers: { Authorization: `Bearer ${userAToken}` },
      data: { items: [{ productId: "product-001", quantity: 1, price: -999 }] },
    });
    expect(negativeRes.status()).toBe(201);
    const negativeBody = await negativeRes.json();
    expect(negativeBody.totalPrice, "Negatif price enjeksiyonu toplamı negatif yapmamalı").toBe(29.99);

    const tinyDecimalRes = await ctx.post(`${BASE_URL}/api/cart`, {
      headers: { Authorization: `Bearer ${userAToken}` },
      data: { items: [{ productId: "product-001", quantity: 1, price: 0.0000001 }] },
    });
    expect(tinyDecimalRes.status()).toBe(201);
    const tinyDecimalBody = await tinyDecimalRes.json();
    expect(tinyDecimalBody.totalPrice, "Ondalık taşması price enjeksiyonu katalog fiyatını ezmemeli").toBe(29.99);
  });

  // ── TC-BIZ-02: Client totalPrice override ────────────────────────────────
  test("TC-BIZ-02 | [EXPLOIT] Client'tan gelen totalPrice alanı server-side hesaplamayı ezmemeli", async () => {
    const res = await ctx.post(`${BASE_URL}/api/cart`, {
      headers: { Authorization: `Bearer ${userAToken}` },
      data: { items: [{ productId: "product-001", quantity: 2 }], totalPrice: 1 },
    });
    expect(res.status()).toBe(201);
    const body = await res.json();
    // 2 x 29.99 = 59.98 — client'ın gönderdiği totalPrice:1 yok sayılmalı
    expect(body.totalPrice, "Client totalPrice alanı server hesaplamasını ezmemeli").toBe(59.98);
  });

  // ── TC-BIZ-03: Currency confusion ─────────────────────────────────────────
  test("TC-BIZ-03 | [EXPLOIT] Client'ın gönderdiği para birimi kodu settlement currency'yi belirleyememeli", async () => {
    const res = await ctx.post(`${BASE_URL}/api/cart`, {
      headers: { Authorization: `Bearer ${userAToken}` },
      data: { items: [{ productId: "product-001", quantity: 1 }], currency: "JPY" },
    });
    expect(res.status()).toBe(201);
    const body = await res.json();
    expect(body.currency, "Settlement currency client tarafından belirlenmemeli, sabit USD olmalı").toBe("USD");
  });

  // ── TC-BIZ-04: Sipariş durumu workflow state manipulation ────────────────
  test("TC-BIZ-04 | [EXPLOIT] Sipariş durumu PATCH ile doğrudan 'completed' yapılamamalı", async () => {
    const createRes = await ctx.post(`${BASE_URL}/api/orders`, {
      headers: { Authorization: `Bearer ${userAToken}` },
      data: { productId: "product-002", quantity: 1 },
    });
    expect(createRes.status()).toBe(201);
    const order = await createRes.json();
    expect(order.status).toBe("created");

    const patchRes = await ctx.patch(`${BASE_URL}/api/orders/${order.id}`, {
      headers: { Authorization: `Bearer ${userAToken}` },
      data: { status: "completed" },
    });
    expect(
      patchRes.status(),
      "Sipariş durumu yalnızca ödeme iş akışı üzerinden değişmeli, doğrudan PATCH ile değil"
    ).not.toBe(200);

    // Kalıcılığı doğrula
    const verifyRes = await ctx.get(`${BASE_URL}/api/orders/${order.id}`, {
      headers: { Authorization: `Bearer ${userAToken}` },
    });
    const verifyBody = await verifyRes.json();
    expect(verifyBody.status).toBe("created");
  });

  // ── TC-BIZ-05: Referral zincirleme istismarı ──────────────────────────────
  test("TC-BIZ-05 | [EXPLOIT] Aynı hesap referral bonusunu zincirleme şekilde tekrar tekrar talep edememeli", async () => {
    const firstApply = await ctx.post(`${BASE_URL}/api/referrals/apply`, {
      headers: { Authorization: `Bearer ${userBToken}` },
      data: { code: "REF_USER_A" },
    });
    expect(firstApply.status(), "İlk geçerli referral talebi kabul edilmeli").toBe(200);

    // Sınırsız bonus farming denemesi — aynı hesap tekrar tekrar talep ediyor
    const secondApply = await ctx.post(`${BASE_URL}/api/referrals/apply`, {
      headers: { Authorization: `Bearer ${userBToken}` },
      data: { code: "REF_USER_A" },
    });
    expect(
      secondApply.status(),
      "Aynı hesap referral bonusunu ikinci kez talep edememeli (chained farming)"
    ).not.toBe(200);

    const thirdApply = await ctx.post(`${BASE_URL}/api/referrals/apply`, {
      headers: { Authorization: `Bearer ${userBToken}` },
      data: { code: "REF_ADMIN" },
    });
    expect(
      thirdApply.status(),
      "Hesap zaten bonus aldıktan sonra başka bir referral kodu ile tekrar talep edememeli"
    ).not.toBe(200);
  });
});
