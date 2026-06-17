import { test, expect, APIRequestContext, request } from "@playwright/test";
import * as fs from "fs";
import * as path from "path";

/**
 * Shadow / Zombie API Discovery Test Suite
 * ===========================================
 * OWASP API Security Top 10 (2023) — API9: Improper Inventory Management,
 * `owasp-api-top10.security.spec.ts` içindeki temel envanter testlerinin
 * derinleştirilmiş hali.
 *
 * Kapsanan Kategoriler:
 * - Yaygın versiyon/öneki taraması (v1, v2, internal, legacy, old)
 * - server.js / server-vulnerable.js arasında route parite denetimi
 * - Swagger/OpenAPI şema dosyalarının spesifik path varyantları
 * - Deprecated header (Sunset/Deprecation) olmadan çalışan eski endpoint tespiti
 */

const BASE_URL = process.env.API_BASE_URL ?? "http://localhost:3000";

async function login(ctx: APIRequestContext, email: string, password: string): Promise<string> {
  const res = await ctx.post(`${BASE_URL}/api/auth/login`, { data: { email, password } });
  expect(res.status(), `Login failed for ${email}`).toBe(200);
  const body = await res.json();
  return body.token as string;
}

test.describe("Shadow API Discovery", () => {
  let ctx: APIRequestContext;
  let userAToken: string;

  test.beforeAll(async () => {
    ctx = await request.newContext();
    userAToken = await login(ctx, "user_a@test.com", "Password123!");
  });

  test.afterAll(async () => {
    await ctx.dispose();
  });

  // ── TC-SHADOW-01: Versiyon prefix taraması ───────────────────────────────
  test("TC-SHADOW-01 | [EXPLOIT] Yaygın versiyon/önek prefix'leri beklenmedik 200 dönmemeli", async () => {
    const candidatePaths = [
      "/v1/users/me",
      "/v2/users/me",
      "/v2/users",
      "/api/old/users",
      "/api/internal/users",
      "/api/legacy/users",
      "/api/internal/config",
    ];

    for (const candidate of candidatePaths) {
      const res = await ctx.get(`${BASE_URL}${candidate}`, {
        headers: { Authorization: `Bearer ${userAToken}` },
      });
      expect(
        res.status(),
        `Beklenmeyen shadow endpoint açık: ${candidate} → HTTP ${res.status()}`
      ).not.toBe(200);
    }
  });

  // ── TC-SHADOW-02: server.js / server-vulnerable.js route parite denetimi ─
  test("TC-SHADOW-02 | [EXPLOIT] Açıklı sunucudaki gölge endpoint aileleri güvenli sunucuda açıkça engellenmiş olmalı", () => {
    const secureSource = fs.readFileSync(
      path.join(__dirname, "api-server", "server.js"),
      "utf-8"
    );

    // server-vulnerable.js'de somut olarak tanımlı "gölge" path aileleri —
    // güvenli sunucunun bunları (engelleme amaçlı da olsa) bilmesi/referans
    // etmesi beklenir; aksi halde unutulmuş/dokümante edilmemiş bir envanter
    // boşluğu söz konusudur.
    const shadowPathFamilies = [
      "/api/v1",
      "/api/internal",
      "/api/v0",
      "/api/beta",
      "/swagger",
      "/api-docs",
      "/__debug",
      "/metrics",
    ];

    const undocumented = shadowPathFamilies.filter(p => !secureSource.includes(p));
    expect(
      undocumented,
      `server.js şu path ailelerini hiç referans etmiyor (unutulmuş olabilir): ${undocumented.join(", ")}`
    ).toEqual([]);
  });

  // ── TC-SHADOW-03: Swagger/OpenAPI şema dosyası varyantları ───────────────
  test("TC-SHADOW-03 | [EXPLOIT] Swagger/OpenAPI şema dosyaları (spesifik path) erişilebilir olmamalı", async () => {
    const schemaFilePaths = [
      "/swagger.json",
      "/openapi.yaml",
      "/openapi.json",
      "/api-docs/swagger.json",
      "/v2/api-docs",
      "/.well-known/openapi.json",
    ];

    for (const schemaPath of schemaFilePaths) {
      const res = await ctx.get(`${BASE_URL}${schemaPath}`);
      expect(
        [401, 403, 404],
        `Şema dosyası açık: ${schemaPath} → HTTP ${res.status()}`
      ).toContain(res.status());
    }
  });

  // ── TC-SHADOW-04: Deprecated header olmadan çalışan eski endpoint ───────
  test("TC-SHADOW-04 | [EXPLOIT] Hâlâ 200 dönen eski endpoint Deprecation/Sunset header'ı taşımalı", async () => {
    const res = await ctx.get(`${BASE_URL}/api/v1/users/me`, {
      headers: { Authorization: `Bearer ${userAToken}` },
    });

    if (res.status() === 200) {
      const headers = res.headers();
      const hasDeprecationSignal = Boolean(headers["deprecation"] || headers["sunset"]);
      expect(
        hasDeprecationSignal,
        "Eski endpoint hâlâ 200 dönüyor ama Deprecation/Sunset header'ı yok — sessiz zombie API"
      ).toBeTruthy();
    } else {
      // Endpoint tamamen kapatılmış (410 Gone veya 404) — kabul edilebilir
      expect([404, 410]).toContain(res.status());
    }
  });
});
