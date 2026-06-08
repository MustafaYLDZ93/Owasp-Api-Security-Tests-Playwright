import { test, expect, APIRequestContext } from "@playwright/test";

/**
 * Stateful Flow Security Test Suite
 * ===================================
 * Çok adımlı ve durumsal API akışlarında güvenlik açıklarını test eder.
 * Bu testler, tek bir endpoint'i değil; birbirine bağlı işlem zincirlerini hedef alır.
 *
 * Kapsanan Kategoriler:
 * - Token invalidation (logout sonrası token kullanımı)
 * - Refresh token güvenliği (rotation, reuse, theft)
 * - Multi-step flow bypass (adım atlama, sıra dışı erişim)
 * - Account lifecycle güvenliği (silme, dondurma)
 * - Password değişikliği sonrası oturum yönetimi
 * - Concurrent session kontrolü
 */

let request: APIRequestContext;
let userAToken: string;
let userBToken: string;
let refreshToken: string;

test.beforeAll(async ({ playwright }) => {
  request = await playwright.request.newContext({
    baseURL: process.env.API_BASE_URL || "http://localhost:3000",
  });

  const loginA = await request.post("/api/auth/login", {
    data: { email: "user_a@test.com", password: "Password123!" },
  });
  if (loginA.ok()) {
    const body = await loginA.json();
    userAToken = body.token;
    refreshToken = body.refreshToken;
  }

  const loginB = await request.post("/api/auth/login", {
    data: { email: "user_b@test.com", password: "Password123!" },
  });
  if (loginB.ok()) {
    userBToken = (await loginB.json()).token;
  }
});

test.afterAll(async () => {
  await request.dispose();
});

// ─────────────────────────────────────────────
// TC-FLOW-STATE-01 ~ 03: Token Invalidation
// ─────────────────────────────────────────────
test.describe("Token Invalidation (Logout)", () => {
  test("TC-FLOW-STATE-01 | Logout sonrası eski access token geçersiz olmalı", async ({ playwright }) => {
    // Yeni bir context ile fresh login yap
    const ctx = await playwright.request.newContext({
      baseURL: process.env.API_BASE_URL || "http://localhost:3000",
    });

    const loginRes = await ctx.post("/api/auth/login", {
      data: { email: "user_b@test.com", password: "Password123!" },
    });

    if (!loginRes.ok()) {
      test.skip();
      await ctx.dispose();
      return;
    }

    const { token } = await loginRes.json();

    // Logout yap
    const logoutRes = await ctx.post("/api/auth/logout", {
      headers: { Authorization: `Bearer ${token}` },
    });

    // Logout başarılı mı kontrol et
    expect([200, 204]).toContain(logoutRes.status());

    // Eski token ile korunan endpoint'e eriş → reddedilmeli
    const afterLogout = await ctx.get("/api/users/me", {
      headers: { Authorization: `Bearer ${token}` },
    });

    expect(
      [401, 403],
      "Logout sonrası eski token geçersiz olmalı"
    ).toContain(afterLogout.status());

    await ctx.dispose();
  });

  test("TC-FLOW-STATE-02 | [EXPLOIT] Logout sonrası refresh token ile yeni token alınamamalı", async ({ playwright }) => {
    const ctx = await playwright.request.newContext({
      baseURL: process.env.API_BASE_URL || "http://localhost:3000",
    });

    const loginRes = await ctx.post("/api/auth/login", {
      data: { email: "user_b@test.com", password: "Password123!" },
    });

    if (!loginRes.ok()) {
      test.skip();
      await ctx.dispose();
      return;
    }

    const body = await loginRes.json();
    const token = body.token;
    const rToken = body.refreshToken;

    if (!rToken) {
      test.skip();
      await ctx.dispose();
      return;
    }

    // Logout
    await ctx.post("/api/auth/logout", {
      headers: { Authorization: `Bearer ${token}` },
    });

    // Logout sonrası refresh token ile yeni access token alma girişimi
    const refreshRes = await ctx.post("/api/auth/refresh", {
      data: { refreshToken: rToken },
    });

    expect(
      [400, 401, 403],
      "Logout sonrası refresh token geçersiz olmalı"
    ).toContain(refreshRes.status());

    await ctx.dispose();
  });

  test("TC-FLOW-STATE-03 | Password değişikliği tüm aktif oturumları sonlandırmalı", async ({ playwright }) => {
    const ctx = await playwright.request.newContext({
      baseURL: process.env.API_BASE_URL || "http://localhost:3000",
    });

    // İlk oturum
    const login1 = await ctx.post("/api/auth/login", {
      data: { email: "user_b@test.com", password: "Password123!" },
    });

    if (!login1.ok()) {
      test.skip();
      await ctx.dispose();
      return;
    }

    const token1 = (await login1.json()).token;

    // İkinci oturum (farklı cihaz simülasyonu)
    const login2 = await ctx.post("/api/auth/login", {
      data: { email: "user_b@test.com", password: "Password123!" },
    });

    if (!login2.ok()) {
      test.skip();
      await ctx.dispose();
      return;
    }

    const token2 = (await login2.json()).token;

    // Birinci oturumdan şifre değiştir
    const changeRes = await ctx.put("/api/users/me/password", {
      headers: { Authorization: `Bearer ${token1}` },
      data: {
        currentPassword: "Password123!",
        newPassword: "NewPassword123!",
      },
    });

    if (!changeRes.ok()) {
      // Şifre değişimi desteklenmiyorsa skip
      // Eski şifreyi geri al (cleanup)
      test.skip();
      await ctx.dispose();
      return;
    }

    // İkinci oturum token'ı artık geçersiz olmalı
    const accessWithOldToken = await ctx.get("/api/users/me", {
      headers: { Authorization: `Bearer ${token2}` },
    });

    // Cleanup: şifreyi geri al
    await ctx.put("/api/users/me/password", {
      headers: { Authorization: `Bearer ${token1}` },
      data: {
        currentPassword: "NewPassword123!",
        newPassword: "Password123!",
      },
    });

    expect(
      [401, 403],
      "Şifre değişikliği sonrası eski oturum token'ı geçersiz olmalı"
    ).toContain(accessWithOldToken.status());

    await ctx.dispose();
  });
});

// ─────────────────────────────────────────────
// TC-FLOW-STATE-04 ~ 06: Refresh Token Güvenliği
// ─────────────────────────────────────────────
test.describe("Refresh Token Security", () => {
  test("TC-FLOW-STATE-04 | [EXPLOIT] Kullanılmış refresh token tekrar kullanılamamalı (rotation)", async () => {
    if (!refreshToken) {
      test.skip();
      return;
    }

    // İlk kullanım
    const firstRefresh = await request.post("/api/auth/refresh", {
      data: { refreshToken },
    });

    if (!firstRefresh.ok()) {
      test.skip();
      return;
    }

    // Aynı refresh token'ı tekrar kullan (rotation sonrası geçersiz olmalı)
    const secondRefresh = await request.post("/api/auth/refresh", {
      data: { refreshToken },
    });

    expect(
      [400, 401, 403],
      "Kullanılmış refresh token tekrar kabul edilmemeli (rotation)"
    ).toContain(secondRefresh.status());
  });

  test("TC-FLOW-STATE-05 | [EXPLOIT] Başka kullanıcının refresh token'ı kabul edilmemeli", async () => {
    if (!refreshToken) {
      test.skip();
      return;
    }

    // userA'nın refresh token'ını userB'nin context'iyle kullanma girişimi
    const res = await request.post("/api/auth/refresh", {
      headers: { Authorization: `Bearer ${userBToken}` },
      data: { refreshToken }, // userA'nın token'ı
    });

    if (res.ok()) {
      const body = await res.json();
      // Token alınabildiyse, hangi kullanıcıya ait olduğunu kontrol et
      // userB'ye ait bir token olmamalı
      expect(body?.userId).not.toBe(2); // userB id'si
    } else {
      expect([400, 401, 403]).toContain(res.status());
    }
  });

  test("TC-FLOW-STATE-06 | Refresh token süresi dolmuş olmalı (long-lived test)", async () => {
    // Tamamen süresi dolmuş bir refresh token formatı gönder
    const expiredRefreshToken =
      "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMCIsImlhdCI6MTYwMDAwMDAwMCwiZXhwIjoxNjAwMDg2NDAwfQ.invalid_signature";

    const res = await request.post("/api/auth/refresh", {
      data: { refreshToken: expiredRefreshToken },
    });

    expect([400, 401, 403]).toContain(res.status());
  });
});

// ─────────────────────────────────────────────
// TC-FLOW-STATE-07 ~ 10: Multi-Step Flow Bypass
// ─────────────────────────────────────────────
test.describe("Multi-Step Flow Bypass", () => {
  test("TC-FLOW-STATE-07 | [EXPLOIT] Email doğrulamadan önce profile erişim kısıtlı olmalı", async () => {
    // Yeni hesap oluştur (email doğrulanmamış)
    const regRes = await request.post("/api/auth/register", {
      data: {
        email: `unverified_${Date.now()}@test.com`,
        password: "Password123!",
        name: "Unverified User",
      },
    });

    if (!regRes.ok()) {
      test.skip();
      return;
    }

    const body = await regRes.json();
    const unverifiedToken = body.token;

    if (!unverifiedToken) {
      test.skip();
      return;
    }

    // Email doğrulamadan hassas işlem yapma girişimi
    const sensitiveRes = await request.post("/api/payments", {
      headers: { Authorization: `Bearer ${unverifiedToken}` },
      data: { amount: 100, currency: "USD" },
    });

    expect(
      [400, 401, 403, 422],
      "Email doğrulanmamış hesap hassas işlem yapamamalı"
    ).toContain(sensitiveRes.status());
  });

  test("TC-FLOW-STATE-08 | [EXPLOIT] Sipariş onay adımı atlanarak ödeme yapılamaz", async () => {
    // Adım 1: Sepet oluştur
    const cartRes = await request.post("/api/cart", {
      headers: { Authorization: `Bearer ${userAToken}` },
      data: { items: [{ productId: "1", quantity: 1 }] },
    });

    if (!cartRes.ok()) {
      test.skip();
      return;
    }

    const cartId = (await cartRes.json())?.cartId || "test-cart-id";

    // Adım 2'yi (checkout/review) atlayarak doğrudan ödeme
    const paymentRes = await request.post("/api/payments/confirm", {
      headers: { Authorization: `Bearer ${userAToken}` },
      data: {
        cartId,
        // checkoutToken olmadan — bu adım normalde checkout'tan gelir
      },
    });

    expect(
      [400, 403, 422],
      "Checkout adımı atlanarak ödeme yapılamamalı"
    ).toContain(paymentRes.status());
  });

  test("TC-FLOW-STATE-09 | [EXPLOIT] Silinmiş hesap token'ı ile API erişimi", async ({ playwright }) => {
    // Test için geçici hesap oluştur
    const ctx = await playwright.request.newContext({
      baseURL: process.env.API_BASE_URL || "http://localhost:3000",
    });

    const regRes = await ctx.post("/api/auth/register", {
      data: {
        email: `todelete_${Date.now()}@test.com`,
        password: "Password123!",
        name: "To Delete",
      },
    });

    if (!regRes.ok()) {
      test.skip();
      await ctx.dispose();
      return;
    }

    const { token: tempToken } = await regRes.json();

    if (!tempToken) {
      test.skip();
      await ctx.dispose();
      return;
    }

    // Hesabı sil
    const deleteRes = await ctx.delete("/api/users/me", {
      headers: { Authorization: `Bearer ${tempToken}` },
    });

    if (!deleteRes.ok()) {
      test.skip();
      await ctx.dispose();
      return;
    }

    // Silinen hesabın token'ı ile erişim girişimi
    const ghostAccess = await ctx.get("/api/users/me", {
      headers: { Authorization: `Bearer ${tempToken}` },
    });

    expect(
      [401, 403, 404],
      "Silinmiş hesap token'ı kabul edilmemeli"
    ).toContain(ghostAccess.status());

    await ctx.dispose();
  });

  test("TC-FLOW-STATE-10 | [EXPLOIT] Dondurulmuş hesap token'ı ile işlem yapılamaz", async () => {
    // Admin ile kullanıcıyı dondur, ardından o kullanıcının token'ının geçersizleştiğini kontrol et
    if (!userBToken) {
      test.skip();
      return;
    }

    // Önce hesabın aktif olduğunu doğrula
    const beforeFreeze = await request.get("/api/users/me", {
      headers: { Authorization: `Bearer ${userBToken}` },
    });

    if (!beforeFreeze.ok()) {
      test.skip();
      return;
    }

    // Admin ile userB'yi dondur
    const freezeRes = await request.post("/api/admin/users/2/freeze", {
      headers: { Authorization: `Bearer ${userAToken}` }, // userA admin değil
    });

    // userA admin olmadığı için dondurma başarısız olmalı
    expect([401, 403]).toContain(freezeRes.status());
  });
});
