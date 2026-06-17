import { test, expect, APIRequestContext, request } from "@playwright/test";
import * as crypto from "crypto";

/**
 * Webhook Security Test Suite
 * ===================================
 * OWASP API Security Top 10 (2023) — API7: SSRF + API10: Unsafe Consumption
 * of APIs. Repoda zaten var olan `/api/webhooks` ve `/api/integrations/webhook`
 * (dış URL kaydı) testlerinin ötesinde, GELEN (inbound) webhook isteklerine
 * özgü riskleri test eder: imza doğrulama, replay attack ve SSRF filtresinin
 * alternatif IP encoding'leri ile atlatılması.
 *
 * Kapsanan Kategoriler:
 * - HMAC imzası olmadan webhook kabul edilmesi
 * - Geçersiz/yanlış HMAC imzası ile istek
 * - Replay attack (timestamp/signature tekrar kullanımı)
 * - SSRF filtresinin decimal/hex/octal/IPv6-mapped IP encoding ile atlatılması
 */

const BASE_URL = process.env.API_BASE_URL ?? "http://localhost:3000";
const WEBHOOK_SECRET = "webhook-shared-secret-for-testing";

async function login(ctx: APIRequestContext, email: string, password: string): Promise<string> {
  const res = await ctx.post(`${BASE_URL}/api/auth/login`, { data: { email, password } });
  expect(res.status(), `Login failed for ${email}`).toBe(200);
  const body = await res.json();
  return body.token as string;
}

function sign(timestamp: string, payload: unknown): string {
  return crypto
    .createHmac("sha256", WEBHOOK_SECRET)
    .update(`${timestamp}.${JSON.stringify(payload)}`)
    .digest("hex");
}

test.describe("Webhook Security", () => {
  let ctx: APIRequestContext;
  let userAToken: string;

  test.beforeAll(async () => {
    ctx = await request.newContext();
    userAToken = await login(ctx, "user_a@test.com", "Password123!");
  });

  test.afterAll(async () => {
    await ctx.dispose();
  });

  // ── TC-WEBHOOK-01: İmzasız istek ─────────────────────────────────────────
  test("TC-WEBHOOK-01 | [EXPLOIT] İmzasız (HMAC olmadan) webhook isteği kabul edilmemeli", async () => {
    const res = await ctx.post(`${BASE_URL}/api/webhooks/incoming`, {
      data: { event: "payment.completed", orderId: "order-001" },
    });
    expect(res.status()).toBe(401);
  });

  // ── TC-WEBHOOK-02: Geçersiz HMAC imzası ──────────────────────────────────
  test("TC-WEBHOOK-02 | [EXPLOIT] Geçersiz/yanlış HMAC imzası ile istek reddedilmeli", async () => {
    const payload = { event: "payment.completed", orderId: "order-002" };
    const timestamp = String(Date.now());
    const res = await ctx.post(`${BASE_URL}/api/webhooks/incoming`, {
      data: payload,
      headers: {
        "X-Webhook-Timestamp": timestamp,
        "X-Webhook-Signature": "0".repeat(64), // geçerli formatta ama yanlış imza
      },
    });
    expect(res.status()).toBe(401);
  });

  // ── TC-WEBHOOK-03: Replay attack ─────────────────────────────────────────
  test("TC-WEBHOOK-03 | [EXPLOIT] Geçerli webhook payload'ı tekrar gönderilememeli (replay)", async () => {
    const payload = { event: "payment.completed", orderId: "order-003" };
    const timestamp = String(Date.now());
    const signature = sign(timestamp, payload);
    const headers = { "X-Webhook-Timestamp": timestamp, "X-Webhook-Signature": signature };

    const first = await ctx.post(`${BASE_URL}/api/webhooks/incoming`, { data: payload, headers });
    expect(first.status(), "Geçerli ilk istek kabul edilmeli").toBe(200);

    const replay = await ctx.post(`${BASE_URL}/api/webhooks/incoming`, { data: payload, headers });
    expect(
      replay.status(),
      "Aynı payload + signature tekrar gönderildiğinde reddedilmeli (replay attack)"
    ).not.toBe(200);
  });

  // ── TC-WEBHOOK-04: SSRF — alternatif IP encoding ile filtre atlatma ──────
  test("TC-WEBHOOK-04 | [EXPLOIT] Webhook URL'i alternatif IP encoding ile SSRF filtresini atlatamamalı", async () => {
    const bypassUrls = [
      "http://2130706433/admin", // decimal — 127.0.0.1
      "http://0x7f000001/", // hex (tam sayı) — 127.0.0.1
      "http://0177.0.0.1/", // octal (ilk oktet) — 127.0.0.1
      "http://0x7f.0.0.1/", // hex (ilk oktet) — 127.0.0.1
      "http://[::ffff:127.0.0.1]/", // IPv6-mapped IPv4
    ];

    for (const url of bypassUrls) {
      const res = await ctx.post(`${BASE_URL}/api/webhooks`, {
        headers: { Authorization: `Bearer ${userAToken}` },
        data: { url },
      });
      expect(res.status(), `SSRF filtresi atlatıldı: ${url} → HTTP ${res.status()}`).toBe(400);
    }
  });
});
