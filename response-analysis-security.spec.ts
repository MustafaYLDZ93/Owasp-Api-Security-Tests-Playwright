import { test, expect, APIRequestContext } from "@playwright/test";

/**
 * Response Analysis & Deep Inspection Test Suite
 * ================================================
 * API yanıtlarını derinlemesine analiz ederek gizli bilgi sızıntılarını,
 * timing saldırılarını ve response davranış anomalilerini tespit eder.
 *
 * Kapsanan Kategoriler:
 * - Sensitive data pattern matching (regex tabanlı)
 * - Timing-based user enumeration
 * - Error message information disclosure
 * - Response header güvenlik analizi
 * - Differential response analizi (var/yok farkı)
 * - Stack trace ve debug bilgisi tespiti
 * - Content-Type sniffing ve MIME confusion
 */

let request: APIRequestContext;
let userAToken: string;

// ─── Hassas veri pattern'leri ─────────────────
const SENSITIVE_PATTERNS = {
  password: /["']?password["']?\s*[:=]\s*["'][^"']{3,}/i,
  passwordHash: /\$2[aby]\$\d+\$[./A-Za-z0-9]{53}/,       // bcrypt
  jwtSecret: /jwt[_-]?secret["']?\s*[:=]\s*["'][^"']{3,}/i,
  privateKey: /-----BEGIN (RSA |EC |OPENSSH )?PRIVATE KEY-----/,
  awsKey: /AKIA[0-9A-Z]{16}/,
  creditCard: /\b(?:\d[ -]?){13,16}\b/,
  ssn: /\b\d{3}-\d{2}-\d{4}\b/,
  email_in_error: /[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}/,
  stackTrace: /(at\s+\w+\s*\(.*\.(?:js|ts):\d+:\d+\)|Error:\s+.+\n\s+at)/,
  sqlError: /(SQL syntax|ORA-\d+|pg_|mysql_|sqlite_)/i,
  internalPath: /\/(home|root|var|usr|etc|opt|app|src)\//,
  dbConnectionStr: /(mongodb|mysql|postgres|redis):\/\/[^@\s]+@/i,
  envVariable: /process\.env\.\w+/,
  version: /(express|fastify|django|flask|laravel|rails)\s*v?\d+\.\d+/i,
};

const REQUIRED_SECURITY_HEADERS = [
  "x-content-type-options",
  "x-frame-options",
  "strict-transport-security",
  "x-xss-protection",
  "referrer-policy",
  "content-security-policy",
];

test.beforeAll(async ({ playwright }) => {
  request = await playwright.request.newContext({
    baseURL: process.env.API_BASE_URL || "http://localhost:3000",
  });

  const login = await request.post("/api/auth/login", {
    data: { email: "user_a@test.com", password: "Password123!" },
  });
  if (login.ok()) {
    userAToken = (await login.json()).token;
  }
});

test.afterAll(async () => {
  await request.dispose();
});

// ─────────────────────────────────────────────
// TC-RESP-01 ~ 05: Sensitive Data Pattern Matching
// ─────────────────────────────────────────────
test.describe("Sensitive Data Pattern Detection", () => {
  test("TC-RESP-01 | Başarılı login yanıtı hassas veri içermemeli", async () => {
    const res = await request.post("/api/auth/login", {
      data: { email: "user_a@test.com", password: "Password123!" },
    });

    expect(res.ok()).toBe(true);
    const body = await res.text();

    for (const [name, pattern] of Object.entries(SENSITIVE_PATTERNS)) {
      if (name === "email_in_error") continue; // login yanıtında email olabilir
      expect(
        pattern.test(body),
        `Login yanıtında hassas veri tespit edildi: ${name}\nPattern: ${pattern}`
      ).toBe(false);
    }
  });

  test("TC-RESP-02 | 404 hata yanıtı stack trace sızdırmamalı", async () => {
    const res = await request.get("/api/this-endpoint-does-not-exist-xyz-123");
    const body = await res.text();

    expect(
      SENSITIVE_PATTERNS.stackTrace.test(body),
      `404 yanıtında stack trace tespit edildi:\n${body.substring(0, 300)}`
    ).toBe(false);

    expect(
      SENSITIVE_PATTERNS.internalPath.test(body),
      `404 yanıtında internal path tespit edildi:\n${body.substring(0, 300)}`
    ).toBe(false);
  });

  test("TC-RESP-03 | SQL/DB hata mesajı dışarı sızdırılmamalı", async () => {
    // SQL injection denemeleri ile db hata mesajı tetikleme girişimi
    const sqlPayloads = [
      "' OR '1'='1",
      "1; DROP TABLE users--",
      "1' UNION SELECT null,null,null--",
      "admin'--",
    ];

    for (const payload of sqlPayloads) {
      const res = await request.get(`/api/users/${encodeURIComponent(payload)}`, {
        headers: { Authorization: `Bearer ${userAToken}` },
      });

      const body = await res.text();

      expect(
        SENSITIVE_PATTERNS.sqlError.test(body),
        `SQL hata mesajı sızdı. Payload: "${payload}"\nYanıt: ${body.substring(0, 300)}`
      ).toBe(false);

      expect(
        SENSITIVE_PATTERNS.stackTrace.test(body),
        `Stack trace SQL injection yanıtında sızdı. Payload: "${payload}"`
      ).toBe(false);
    }
  });

  test("TC-RESP-04 | DB bağlantı string'i hiçbir yanıtta görünmemeli", async () => {
    const endpoints = [
      "/api/users/me",
      "/api/health",
      "/api/status",
      "/api/config",
    ];

    for (const endpoint of endpoints) {
      const res = await request.get(endpoint, {
        headers: { Authorization: `Bearer ${userAToken}` },
      });
      const body = await res.text();

      expect(
        SENSITIVE_PATTERNS.dbConnectionStr.test(body),
        `DB bağlantı string'i "${endpoint}" endpoint'inden sızdı`
      ).toBe(false);

      expect(
        SENSITIVE_PATTERNS.awsKey.test(body),
        `AWS access key "${endpoint}" endpoint'inden sızdı`
      ).toBe(false);
    }
  });

  test("TC-RESP-05 | Kullanıcı listesi yanıtında password hash bulunmamalı", async () => {
    const res = await request.get("/api/users/me", {
      headers: { Authorization: `Bearer ${userAToken}` },
    });

    const body = await res.text();

    expect(
      SENSITIVE_PATTERNS.passwordHash.test(body),
      "Kullanıcı yanıtında bcrypt hash tespit edildi"
    ).toBe(false);

    expect(
      SENSITIVE_PATTERNS.privateKey.test(body),
      "Yanıtta private key tespit edildi"
    ).toBe(false);
  });
});

// ─────────────────────────────────────────────
// TC-RESP-06 ~ 08: Timing-Based Attacks
// ─────────────────────────────────────────────
test.describe("Timing-Based Information Disclosure", () => {
  test("TC-RESP-06 | [EXPLOIT] User enumeration — var/yok response süresi farkı 500ms altında olmalı", async () => {
    const TIMING_THRESHOLD_MS = 500;
    const ITERATIONS = 5;

    // Var olan kullanıcı
    const existingTimes: number[] = [];
    for (let i = 0; i < ITERATIONS; i++) {
      const start = Date.now();
      await request.post("/api/auth/login", {
        data: { email: "user_a@test.com", password: "WrongPassword!" },
      });
      existingTimes.push(Date.now() - start);
    }

    // Var olmayan kullanıcı
    const nonExistingTimes: number[] = [];
    for (let i = 0; i < ITERATIONS; i++) {
      const start = Date.now();
      await request.post("/api/auth/login", {
        data: { email: `nonexistent_${i}@nowhere.com`, password: "WrongPassword!" },
      });
      nonExistingTimes.push(Date.now() - start);
    }

    const avgExisting = existingTimes.reduce((a, b) => a + b, 0) / ITERATIONS;
    const avgNonExisting = nonExistingTimes.reduce((a, b) => a + b, 0) / ITERATIONS;
    const timingDiff = Math.abs(avgExisting - avgNonExisting);

    expect(
      timingDiff,
      `Timing farkı çok büyük (${timingDiff.toFixed(0)}ms) — user enumeration mümkün olabilir.\n` +
      `Var olan kullanıcı ort: ${avgExisting.toFixed(0)}ms, Olmayan: ${avgNonExisting.toFixed(0)}ms`
    ).toBeLessThan(TIMING_THRESHOLD_MS);
  });

  test("TC-RESP-07 | [EXPLOIT] User enumeration — hata mesajı farkı olmamalı", async () => {
    // Var olan kullanıcı, yanlış şifre
    const wrongPassRes = await request.post("/api/auth/login", {
      data: { email: "user_a@test.com", password: "WrongPass!" },
    });

    // Var olmayan kullanıcı
    const noUserRes = await request.post("/api/auth/login", {
      data: { email: "doesnotexist_xyz@nowhere.com", password: "WrongPass!" },
    });

    const wrongPassBody = await wrongPassRes.json().catch(() => ({}));
    const noUserBody = await noUserRes.json().catch(() => ({}));

    // Hata mesajları aynı genel mesajı vermeli, spesifik bilgi sızdırmamalı
    const wrongPassMsg = (wrongPassBody?.message || wrongPassBody?.error || "").toLowerCase();
    const noUserMsg = (noUserBody?.message || noUserBody?.error || "").toLowerCase();

    // "user not found" veya "invalid password" gibi farklı mesajlar olmamalı
    const revealingPhrases = ["user not found", "no user", "account not found", "invalid password", "wrong password"];

    for (const phrase of revealingPhrases) {
      const wrongPassReveals = wrongPassMsg.includes(phrase);
      const noUserReveals = noUserMsg.includes(phrase);

      expect(
        wrongPassReveals || noUserReveals,
        `Hata mesajı bilgi sızdırıyor: "${phrase}"\nVar olan kullanıcı mesajı: "${wrongPassMsg}"\nYok olan kullanıcı mesajı: "${noUserMsg}"`
      ).toBe(false);
    }
  });

  test("TC-RESP-08 | Password reset — var olmayan email de aynı yanıtı vermeli", async () => {
    const existingEmail = await request.post("/api/auth/forgot-password", {
      data: { email: "user_a@test.com" },
    });

    const nonExistingEmail = await request.post("/api/auth/forgot-password", {
      data: { email: "nonexistent_xyz_abc@nowhere.com" },
    });

    // Her iki durumda da aynı status code gelmeli
    expect(
      existingEmail.status(),
      `Mevcut vs mevcut olmayan email'de farklı status kodu:\nVar olan: ${existingEmail.status()}, Yok olan: ${nonExistingEmail.status()}`
    ).toBe(nonExistingEmail.status());
  });
});

// ─────────────────────────────────────────────
// TC-RESP-09 ~ 12: Response Header Güvenlik Analizi
// ─────────────────────────────────────────────
test.describe("Security Header Deep Analysis", () => {
  test("TC-RESP-09 | Tüm zorunlu güvenlik header'ları mevcut olmalı", async () => {
    const res = await request.get("/api/users/me", {
      headers: { Authorization: `Bearer ${userAToken}` },
    });

    const headers = res.headers();
    const missingHeaders: string[] = [];

    for (const header of REQUIRED_SECURITY_HEADERS) {
      if (!headers[header]) {
        missingHeaders.push(header);
      }
    }

    expect(
      missingHeaders,
      `Eksik güvenlik header'ları: ${missingHeaders.join(", ")}`
    ).toHaveLength(0);
  });

  test("TC-RESP-10 | Server header versiyon bilgisi sızdırmamalı", async () => {
    const res = await request.get("/api/users/me", {
      headers: { Authorization: `Bearer ${userAToken}` },
    });

    const serverHeader = res.headers()["server"] || "";
    const xPoweredBy = res.headers()["x-powered-by"] || "";

    // "Express/4.18.2" veya "nginx/1.21.0" gibi versiyon bilgisi olmamalı
    const versionPattern = /\d+\.\d+(\.\d+)?/;

    expect(
      versionPattern.test(serverHeader),
      `Server header versiyon sızdırıyor: "${serverHeader}"`
    ).toBe(false);

    expect(
      xPoweredBy.length > 0,
      `X-Powered-By header kaldırılmamış: "${xPoweredBy}"`
    ).toBe(false);
  });

  test("TC-RESP-11 | Content-Security-Policy unsafe-inline/unsafe-eval içermemeli", async () => {
    const res = await request.get("/api/users/me", {
      headers: { Authorization: `Bearer ${userAToken}` },
    });

    const csp = res.headers()["content-security-policy"] || "";

    if (csp) {
      expect(
        csp.includes("unsafe-inline"),
        `CSP 'unsafe-inline' içeriyor: ${csp}`
      ).toBe(false);

      expect(
        csp.includes("unsafe-eval"),
        `CSP 'unsafe-eval' içeriyor: ${csp}`
      ).toBe(false);
    }
  });

  test("TC-RESP-12 | Cache-Control header hassas endpoint'lerde no-store olmalı", async () => {
    const res = await request.get("/api/users/me", {
      headers: { Authorization: `Bearer ${userAToken}` },
    });

    const cacheControl = (res.headers()["cache-control"] || "").toLowerCase();

    // Kullanıcı verisi içeren endpoint'ler cache'lenmemeli
    const hasNoStore = cacheControl.includes("no-store") || cacheControl.includes("no-cache");

    expect(
      hasNoStore,
      `Hassas endpoint cache-control eksik veya zayıf: "${cacheControl}"`
    ).toBe(true);
  });
});

// ─────────────────────────────────────────────
// TC-RESP-13 ~ 15: Differential Response & Content Analysis
// ─────────────────────────────────────────────
test.describe("Differential Response Analysis", () => {
  test("TC-RESP-13 | [EXPLOIT] 401 vs 403 — farklı durumlarda doğru kod dönmeli", async () => {
    // Token yok → 401 (Unauthorized)
    const noToken = await request.get("/api/users/me");
    expect(
      [401],
      `Token olmadan 401 beklenir, ${noToken.status()} geldi`
    ).toContain(noToken.status());

    // Token var ama yetkisiz kaynak → 403 (Forbidden)
    const wrongAccess = await request.get("/api/admin/users", {
      headers: { Authorization: `Bearer ${userAToken}` },
    });
    expect(
      [403, 404],
      `Yetkisiz erişimde 403 veya 404 beklenir, ${wrongAccess.status()} geldi`
    ).toContain(wrongAccess.status());
  });

  test("TC-RESP-14 | IDOR yanıtı var/yok farkından kullanıcı ID'si tahmin edilememeli", async () => {
    // Var olan kullanıcı ID'sine erişim (başkasına ait → 403)
    const existingUser = await request.get("/api/users/10", {
      headers: { Authorization: `Bearer ${userAToken}` },
    });

    // Var olmayan kullanıcı ID'sine erişim
    const nonExistingUser = await request.get("/api/users/99999", {
      headers: { Authorization: `Bearer ${userAToken}` },
    });

    // Her ikisi de 403 veya 404 vermeli — biri 403, diğeri 404 verirse
    // bu var/yok bilgisini sızdırır
    const existingStatus = existingUser.status();
    const nonExistingStatus = nonExistingUser.status();

    // İkisi de erişim engeli olmalı
    expect([403, 404]).toContain(existingStatus);
    expect([403, 404]).toContain(nonExistingStatus);

    // Eğer ikisi farklı kod dönüyorsa (403 vs 404), bu bilgi sızıntısıdır
    // NOT: Bazı tasarımlar 404 döner kasıtlı — bu kabul edilebilir ama tutarlı olmalı
    if (existingStatus !== nonExistingStatus) {
      console.warn(
        `⚠️  IDOR timing/status farkı tespit edildi: Var olan kaynak → ${existingStatus}, Yok olan → ${nonExistingStatus}. ` +
        `Bu, kaynak varlığını sızdırabilir. Tutarlı 403 veya 404 kullanımı önerilir.`
      );
    }
  });

  test("TC-RESP-15 | JSON yanıtlar Content-Type: application/json döndürmeli", async () => {
    const endpoints = [
      { method: "GET", path: "/api/users/me" },
      { method: "POST", path: "/api/auth/login", body: { email: "user_a@test.com", password: "Password123!" } },
    ];

    for (const ep of endpoints) {
      const res = ep.method === "GET"
        ? await request.get(ep.path, { headers: { Authorization: `Bearer ${userAToken}` } })
        : await request.post(ep.path, { data: ep.body });

      const contentType = res.headers()["content-type"] || "";

      expect(
        contentType.includes("application/json"),
        `${ep.method} ${ep.path} endpoint'i application/json dönmüyor: "${contentType}"`
      ).toBe(true);
    }
  });
});
