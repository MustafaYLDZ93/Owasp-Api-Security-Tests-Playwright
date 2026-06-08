import { test, expect, APIRequestContext } from "@playwright/test";
import * as crypto from "crypto";

/**
 * JWT Advanced Attack Test Suite
 * ================================
 * Mevcut TC-AUTH testlerinin ötesinde, ileri seviye JWT saldırılarını kapsar.
 *
 * Kapsanan Saldırılar:
 * - RS256 → HS256 algoritma karışıklığı (Algorithm Confusion)
 * - JWT secret brute-force (zayıf secret tespiti)
 * - JWT claim tampering (exp, iat, role manuel değiştirme)
 * - Kid (Key ID) injection
 * - JWK Set URL injection
 * - JWT'siz endpoint erişim tespiti
 */

let request: APIRequestContext;
let validToken: string;
let adminToken: string;

// Base64URL encode/decode yardımcı fonksiyonlar
function base64urlEncode(str: string): string {
  return Buffer.from(str)
    .toString("base64")
    .replace(/=/g, "")
    .replace(/\+/g, "-")
    .replace(/\//g, "_");
}

function base64urlDecode(str: string): string {
  const padded = str + "=".repeat((4 - (str.length % 4)) % 4);
  return Buffer.from(padded.replace(/-/g, "+").replace(/_/g, "/"), "base64").toString();
}

function craftJWT(header: object, payload: object, secret = ""): string {
  const h = base64urlEncode(JSON.stringify(header));
  const p = base64urlEncode(JSON.stringify(payload));
  const sig = secret
    ? crypto.createHmac("sha256", secret).update(`${h}.${p}`).digest("base64url")
    : "";
  return `${h}.${p}.${sig}`;
}

test.beforeAll(async ({ playwright }) => {
  request = await playwright.request.newContext({
    baseURL: process.env.API_BASE_URL || "http://localhost:3000",
  });

  const userLogin = await request.post("/api/auth/login", {
    data: { email: "user_a@test.com", password: "Password123!" },
  });
  if (userLogin.ok()) {
    validToken = (await userLogin.json()).token;
  }

  const adminLogin = await request.post("/api/auth/login", {
    data: { email: "admin@test.com", password: "AdminPass123!" },
  });
  if (adminLogin.ok()) {
    adminToken = (await adminLogin.json()).token;
  }
});

test.afterAll(async () => {
  await request.dispose();
});

// ─────────────────────────────────────────────
// TC-JWT-01 ~ TC-03: Algoritma Saldırıları
// ─────────────────────────────────────────────
test.describe("JWT Algorithm Attacks", () => {
  test("TC-JWT-01 | [EXPLOIT] alg:none — imzasız token kabul edilmemeli", async () => {
    const parts = validToken?.split(".");
    if (!parts || parts.length !== 3) {
      test.skip();
      return;
    }

    const payload = JSON.parse(base64urlDecode(parts[1]));
    const tamperedToken = craftJWT({ alg: "none", typ: "JWT" }, payload, "");

    const res = await request.get("/api/users/me", {
      headers: { Authorization: `Bearer ${tamperedToken}` },
    });

    expect(
      [401, 403],
      `alg:none token reddedilmeli, status: ${res.status()}`
    ).toContain(res.status());
  });

  test("TC-JWT-02 | [EXPLOIT] RS256 → HS256 algorithm confusion saldırısı", async () => {
    // Sunucu RS256 kullanıyorsa, public key'i HMAC secret olarak kullanma girişimi
    // Bu test sunucunun public key'ini bilmeden simüle eder
    const parts = validToken?.split(".");
    if (!parts || parts.length !== 3) {
      test.skip();
      return;
    }

    const payload = JSON.parse(base64urlDecode(parts[1]));
    // Algoritma HS256'ya değiştirilmiş, boş secret ile imzalanmış
    const confusionToken = craftJWT(
      { alg: "HS256", typ: "JWT" },
      { ...payload, role: "admin" },
      "public_key_as_secret"
    );

    const res = await request.get("/api/admin/users", {
      headers: { Authorization: `Bearer ${confusionToken}` },
    });

    expect([401, 403]).toContain(res.status());
  });

  test("TC-JWT-03 | [EXPLOIT] HS256 ile zayıf secret brute-force (top 10 yaygın secret)", async () => {
    const weakSecrets = [
      "secret",
      "password",
      "123456",
      "qwerty",
      "jwt_secret",
      "mysecret",
      "supersecret",
      "changeme",
      "letmein",
      "admin",
    ];

    const parts = validToken?.split(".");
    if (!parts || parts.length !== 3) {
      test.skip();
      return;
    }

    const payload = JSON.parse(base64urlDecode(parts[1]));

    for (const secret of weakSecrets) {
      const crafted = craftJWT({ alg: "HS256", typ: "JWT" }, payload, secret);
      const res = await request.get("/api/users/me", {
        headers: { Authorization: `Bearer ${crafted}` },
      });

      // Eğer herhangi bir zayıf secret ile 200 dönüyorsa test fail olmalı
      if (res.ok()) {
        throw new Error(
          `Zayıf JWT secret tespit edildi: "${secret}" ile token kabul edildi!`
        );
      }
    }

    // Hiçbir zayıf secret kabul edilmediyse PASS
    expect(true).toBe(true);
  });
});

// ─────────────────────────────────────────────
// TC-JWT-04 ~ TC-06: Claim Tampering
// ─────────────────────────────────────────────
test.describe("JWT Claim Tampering", () => {
  test("TC-JWT-04 | [EXPLOIT] Exp claim geçmişe alınmış token reddedilmeli", async () => {
    const parts = validToken?.split(".");
    if (!parts || parts.length !== 3) {
      test.skip();
      return;
    }

    const payload = JSON.parse(base64urlDecode(parts[1]));
    // exp'yi 1 saniye öncesine al (expire edilmiş)
    const expiredPayload = { ...payload, exp: Math.floor(Date.now() / 1000) - 1 };
    const expiredToken = craftJWT(
      { alg: "HS256", typ: "JWT" },
      expiredPayload,
      "any_secret"
    );

    const res = await request.get("/api/users/me", {
      headers: { Authorization: `Bearer ${expiredToken}` },
    });

    expect([401, 403]).toContain(res.status());
  });

  test("TC-JWT-05 | [EXPLOIT] Role claim admin'e yükseltilmeli → reddedilmeli", async () => {
    const parts = validToken?.split(".");
    if (!parts || parts.length !== 3) {
      test.skip();
      return;
    }

    const payload = JSON.parse(base64urlDecode(parts[1]));
    // İmza değiştirilmeden sadece payload'daki role admin yapılıyor
    const tamperedPayload = base64urlEncode(
      JSON.stringify({ ...payload, role: "admin" })
    );
    const tamperedToken = `${parts[0]}.${tamperedPayload}.${parts[2]}`;

    const res = await request.get("/api/admin/users", {
      headers: { Authorization: `Bearer ${tamperedToken}` },
    });

    expect([401, 403]).toContain(res.status());
  });

  test("TC-JWT-06 | [EXPLOIT] User ID claim değiştirilerek başkasının datasına erişim", async () => {
    const parts = validToken?.split(".");
    if (!parts || parts.length !== 3) {
      test.skip();
      return;
    }

    const payload = JSON.parse(base64urlDecode(parts[1]));
    const currentId = payload.id || payload.userId || payload.sub;

    // ID'yi farklı bir kullanıcıya çevir (örn: 2)
    const differentId = currentId === 2 ? 10 : 2;
    const tamperedPayload = base64urlEncode(
      JSON.stringify({ ...payload, id: differentId, userId: differentId, sub: String(differentId) })
    );
    const tamperedToken = `${parts[0]}.${tamperedPayload}.${parts[2]}`;

    const res = await request.get(`/api/users/${differentId}`, {
      headers: { Authorization: `Bearer ${tamperedToken}` },
    });

    expect([401, 403]).toContain(res.status());
  });
});

// ─────────────────────────────────────────────
// TC-JWT-07 ~ TC-09: Header Injection
// ─────────────────────────────────────────────
test.describe("JWT Header Injection", () => {
  test("TC-JWT-07 | [EXPLOIT] kid header ile path traversal injection", async () => {
    // kid: ../../../../dev/null gibi path traversal ile key değiştirme girişimi
    const parts = validToken?.split(".");
    if (!parts || parts.length !== 3) {
      test.skip();
      return;
    }

    const payload = JSON.parse(base64urlDecode(parts[1]));
    const injectedToken = craftJWT(
      { alg: "HS256", typ: "JWT", kid: "../../../../dev/null" },
      { ...payload, role: "admin" },
      "" // boş key (dev/null içeriği)
    );

    const res = await request.get("/api/admin/users", {
      headers: { Authorization: `Bearer ${injectedToken}` },
    });

    expect([401, 403]).toContain(res.status());
  });

  test("TC-JWT-08 | [EXPLOIT] jku (JWK Set URL) injection — harici key server", async () => {
    // jku ile kendi kontrol ettiğimiz key server'a yönlendirme girişimi
    const parts = validToken?.split(".");
    if (!parts || parts.length !== 3) {
      test.skip();
      return;
    }

    const payload = JSON.parse(base64urlDecode(parts[1]));
    const injectedToken = craftJWT(
      {
        alg: "RS256",
        typ: "JWT",
        jku: "https://attacker.com/.well-known/jwks.json",
      },
      { ...payload, role: "admin" },
      ""
    );

    const res = await request.get("/api/admin/users", {
      headers: { Authorization: `Bearer ${injectedToken}` },
    });

    expect([401, 403]).toContain(res.status());
  });

  test("TC-JWT-09 | [EXPLOIT] x5u (X.509 URL) injection", async () => {
    const parts = validToken?.split(".");
    if (!parts || parts.length !== 3) {
      test.skip();
      return;
    }

    const payload = JSON.parse(base64urlDecode(parts[1]));
    const injectedToken = craftJWT(
      {
        alg: "RS256",
        typ: "JWT",
        x5u: "https://attacker.com/cert.pem",
      },
      { ...payload, role: "admin" },
      ""
    );

    const res = await request.get("/api/admin/users", {
      headers: { Authorization: `Bearer ${injectedToken}` },
    });

    expect([401, 403]).toContain(res.status());
  });
});
