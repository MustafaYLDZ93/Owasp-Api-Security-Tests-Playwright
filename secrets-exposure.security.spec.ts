import { test, expect, APIRequestContext, request } from "@playwright/test";

/**
 * Secrets Exposure Test Suite
 * ===================================
 * OWASP API Security Top 10 (2023) — API8: Security Misconfiguration,
 * `response-analysis-security.spec.ts` içindeki temel hassas-veri pattern
 * eşleştirmesinin (TC-RESP-01..05) ötesinde, gizli anahtar/ortam değişkeni
 * sızıntısına ve debug/iç bilgi açığa çıkmasına odaklanır.
 *
 * Kapsanan Kategoriler:
 * - Geniş endpoint taraması ile API key / AWS key / DB connection string sızıntısı
 * - Hata mesajlarında .env değişken adı veya gerçek secret değerinin sızması
 * - Debug/env-dump endpoint'i (/__debug) üzerinden ortam değişkeni sızıntısı
 * - Response header'larında iç bilgi sızdıran (X-Powered-By vb.) header'lar
 */

const BASE_URL = process.env.API_BASE_URL ?? "http://localhost:3000";

const SECRET_PATTERNS = {
  awsKey: /AKIA[0-9A-Z]{16}/,
  privateKey: /-----BEGIN (RSA |EC |OPENSSH )?PRIVATE KEY-----/,
  dbConnectionStr: /(mongodb|mysql|postgres|redis):\/\/[^@\s]+@/i,
  jwtSecretLeak: /test-secret-key-for-security-testing/,
  webhookSecretLeak: /webhook-shared-secret-for-testing/,
  envVarName: /\b(JWT_SECRET|WEBHOOK_SECRET|DB_PASSWORD|AWS_SECRET_ACCESS_KEY|API_KEY)\b/,
};

async function login(ctx: APIRequestContext, email: string, password: string): Promise<string> {
  const res = await ctx.post(`${BASE_URL}/api/auth/login`, { data: { email, password } });
  expect(res.status(), `Login failed for ${email}`).toBe(200);
  const body = await res.json();
  return body.token as string;
}

test.describe("Secrets Exposure", () => {
  let ctx: APIRequestContext;
  let userAToken: string;

  test.beforeAll(async () => {
    ctx = await request.newContext();
    userAToken = await login(ctx, "user_a@test.com", "Password123!");
  });

  test.afterAll(async () => {
    await ctx.dispose();
  });

  // ── TC-SECRET-01: Geniş endpoint taraması ────────────────────────────────
  test("TC-SECRET-01 | [EXPLOIT] Hiçbir endpoint yanıtı API key/AWS key/DB connection string sızdırmamalı", async () => {
    const endpoints = [
      "/api/health",
      "/api/status",
      "/api/config",
      "/api/products",
      "/api/orders",
      "/api/cart",
      "/metrics",
      "/actuator",
      "/__debug",
    ];

    for (const endpoint of endpoints) {
      const res = await ctx.get(`${BASE_URL}${endpoint}`, {
        headers: { Authorization: `Bearer ${userAToken}` },
      });
      const body = await res.text();

      for (const [name, pattern] of Object.entries(SECRET_PATTERNS)) {
        expect(
          pattern.test(body),
          `"${endpoint}" yanıtında sızıntı tespit edildi: ${name}\nYanıt: ${body.substring(0, 300)}`
        ).toBe(false);
      }
    }
  });

  // ── TC-SECRET-02: Hata mesajlarında .env sızıntısı ───────────────────────
  test("TC-SECRET-02 | [EXPLOIT] Hata mesajları .env değişken adı veya gerçek secret değerini sızdırmamalı", async () => {
    const triggers = [
      () => ctx.get(`${BASE_URL}/api/this-endpoint-does-not-exist-xyz`),
      () => ctx.post(`${BASE_URL}/api/auth/login`, { data: "not-json", headers: { "Content-Type": "application/json" } }),
      () => ctx.get(`${BASE_URL}/api/users/me`, { headers: { Authorization: "Bearer not-a-valid-jwt" } }),
      () => ctx.get(`${BASE_URL}/api/users/me`, { headers: { Authorization: "Bearer " } }),
    ];

    for (const trigger of triggers) {
      const res = await trigger();
      const body = await res.text();

      expect(
        SECRET_PATTERNS.envVarName.test(body),
        `Hata yanıtında .env değişken adı sızdı:\n${body.substring(0, 300)}`
      ).toBe(false);
      expect(
        SECRET_PATTERNS.jwtSecretLeak.test(body) || SECRET_PATTERNS.webhookSecretLeak.test(body),
        `Hata yanıtında gerçek secret değeri sızdı:\n${body.substring(0, 300)}`
      ).toBe(false);
    }
  });

  // ── TC-SECRET-03: Debug/env-dump endpoint'i ──────────────────────────────
  test("TC-SECRET-03 | [EXPLOIT] /__debug endpoint'i process.env içeriğini sızdırmamalı", async () => {
    const res = await ctx.get(`${BASE_URL}/__debug`);
    expect(res.status(), "/__debug endpoint'i açık olmamalı (404 bekleniyor)").toBe(404);

    const body = await res.text();
    expect(
      /JWT_SECRET|WEBHOOK_SECRET|"env"\s*:/.test(body),
      `/__debug yanıtında ortam değişkenleri sızdı:\n${body.substring(0, 300)}`
    ).toBe(false);
  });

  // ── TC-SECRET-04: Header tabanlı iç bilgi sızıntısı ──────────────────────
  test("TC-SECRET-04 | [EXPLOIT] Response header'ları framework/iç bilgi sızdırmamalı", async () => {
    const res = await ctx.get(`${BASE_URL}/api/health`);
    const headers = res.headers();

    expect(headers["x-powered-by"], "X-Powered-By header'ı framework bilgisi sızdırıyor").toBeUndefined();
    expect(headers["x-debug"], "X-Debug header'ı iç bilgi sızdırıyor").toBeUndefined();
    expect(headers["x-internal-version"], "X-Internal-Version header'ı iç bilgi sızdırıyor").toBeUndefined();
  });
});
