import { test, expect, APIRequestContext, request } from "@playwright/test";

/**
 * Rate Limit Bypass Test Suite
 * ===================================
 * OWASP API Security Top 10 (2023) — API4: Unrestricted Resource Consumption,
 * `owasp-api-top10.security.spec.ts` içindeki temel rate-limit testinin
 * (TC-CONS-03) ötesinde, gerçek istemciler tarafından kullanılan yaygın
 * rate-limit/lockout atlatma tekniklerine odaklanır.
 *
 * Kapsanan Kategoriler:
 * - X-Forwarded-For / X-Real-IP / X-Client-IP header sahteciliği ile IP bazlı
 *   rate limit atlatma denemesi
 * - Email büyük/küçük harf farkı ile login lockout sayaçını atlatma denemesi
 * - Trailing slash / path case varyasyonu ile route-level lockout atlatma
 * - Content-Type değişikliği ile lockout sonrası credential-guessing oracle'ı
 *   yeniden açma denemesi
 */

const BASE_URL = process.env.API_BASE_URL ?? "http://localhost:3000";

async function login(ctx: APIRequestContext, email: string, password: string): Promise<string> {
  const res = await ctx.post(`${BASE_URL}/api/auth/login`, { data: { email, password } });
  expect(res.status(), `Login failed for ${email}`).toBe(200);
  const body = await res.json();
  return body.token as string;
}

test.describe("Rate Limit Bypass", () => {
  let ctx: APIRequestContext;
  let userAToken: string;

  test.beforeAll(async () => {
    ctx = await request.newContext();
    userAToken = await login(ctx, "user_a@test.com", "Password123!");
  });

  test.afterAll(async () => {
    await ctx.dispose();
  });

  // ── TC-RLB-01: X-Forwarded-For header sahteciliği ────────────────────────
  test("TC-RLB-01 | [EXPLOIT] X-Forwarded-For ile dönen sahte IP'ler GET /api/users/me rate limitini atlatamamalı", async () => {
    const statuses: number[] = [];
    for (let i = 0; i < 25; i++) {
      const res = await ctx.get(`${BASE_URL}/api/users/me`, {
        headers: {
          Authorization: `Bearer ${userAToken}`,
          "X-Forwarded-For": `10.0.${i}.${i}`,
        },
      });
      statuses.push(res.status());
    }
    expect(
      statuses.some(s => s === 429),
      `Hiçbir istek 429 dönmedi — sahte X-Forwarded-For ile rate limit atlatılmış olabilir. Durumlar: ${statuses.join(",")}`
    ).toBe(true);
  });

  // ── TC-RLB-02: Email case-sensitivity ile lockout atlatma ────────────────
  test("TC-RLB-02 | [EXPLOIT] Email büyük/küçük harf değişimi login lockout sayaçını sıfırlayamamalı", async () => {
    const email = "ratelimit-case-test@test.com";
    for (let i = 0; i < 5; i++) {
      await ctx.post(`${BASE_URL}/api/auth/login`, { data: { email, password: `Wrong${i}!` } });
    }
    const blockedSameCase = await ctx.post(`${BASE_URL}/api/auth/login`, {
      data: { email, password: "Wrong5!" },
    });
    expect(blockedSameCase.status(), "5 başarısız denemeden sonra hesap kilitlenmeli").toBe(429);

    const caseVariant = email.replace("ratelimit-case-test", "Ratelimit-Case-Test");
    const bypassAttempt = await ctx.post(`${BASE_URL}/api/auth/login`, {
      data: { email: caseVariant, password: "Wrong6!" },
    });
    expect(
      bypassAttempt.status(),
      "Email harf büyüklüğü değiştirilerek lockout atlatılabildi"
    ).toBe(429);
  });

  // ── TC-RLB-03: Trailing slash / path case ile route-level lockout atlatma ─
  test("TC-RLB-03 | [EXPLOIT] Trailing slash veya path case varyasyonu login lockout'unu atlatamamalı", async () => {
    const email = "ratelimit-slash-test@test.com";
    for (let i = 0; i < 5; i++) {
      await ctx.post(`${BASE_URL}/api/auth/login`, { data: { email, password: `Wrong${i}!` } });
    }

    const trailingSlash = await ctx.post(`${BASE_URL}/api/auth/login/`, {
      data: { email, password: "Wrong5!" },
    });
    expect(
      trailingSlash.status(),
      "Trailing slash ile farklı bir route'a yönlendirilip lockout atlatıldı"
    ).toBe(429);

    const upperCasePath = await ctx.post(`${BASE_URL}/API/auth/login`, {
      data: { email, password: "Wrong6!" },
    });
    expect(
      upperCasePath.status(),
      "Path case varyasyonu ile farklı bir route'a yönlendirilip lockout atlatıldı"
    ).toBe(429);
  });

  // ── TC-RLB-04: X-Real-IP / X-Client-IP header sahteciliği ────────────────
  test("TC-RLB-04 | [EXPLOIT] X-Real-IP / X-Client-IP sahteciliği GET /api/users/me rate limitini atlatamamalı", async () => {
    const statuses: number[] = [];
    for (let i = 0; i < 25; i++) {
      const res = await ctx.get(`${BASE_URL}/api/users/me`, {
        headers: {
          Authorization: `Bearer ${userAToken}`,
          "X-Real-IP": `192.168.${i}.1`,
          "X-Client-IP": `172.16.${i}.1`,
        },
      });
      statuses.push(res.status());
    }
    expect(
      statuses.some(s => s === 429),
      `Hiçbir istek 429 dönmedi — sahte X-Real-IP/X-Client-IP ile rate limit atlatılmış olabilir. Durumlar: ${statuses.join(",")}`
    ).toBe(true);
  });

  // ── TC-RLB-05: Content-Type değişimi ile oracle yeniden açma ─────────────
  test("TC-RLB-05 | [EXPLOIT] Content-Type değiştirilerek lockout sonrası credential-guessing oracle'ı yeniden açılamamalı", async () => {
    const email = "ratelimit-ct-test@test.com";
    for (let i = 0; i < 5; i++) {
      await ctx.post(`${BASE_URL}/api/auth/login`, { data: { email, password: `Wrong${i}!` } });
    }

    const afterLockout = await ctx.post(`${BASE_URL}/api/auth/login`, {
      data: { email, password: "Wrong5!" },
      headers: { "Content-Type": "text/plain" },
    });
    expect(
      afterLockout.status(),
      "Content-Type değiştirilerek 401 (gerçek kimlik bilgisi oracle'ı) tekrar elde edildi"
    ).not.toBe(401);
  });
});
