import { test, expect, APIRequestContext } from "@playwright/test";

/**
 * GraphQL API Security Test Suite
 * ================================
 * OWASP API Security kapsamında GraphQL'e özgü güvenlik açıklarını test eder.
 *
 * Kapsanan Kategoriler:
 * - Introspection açığı
 * - Query depth / complexity saldırısı
 * - Batching saldırısı (N+1 exploit)
 * - Field suggestion bilgi sızıntısı
 * - Authorization bypass (GraphQL katmanında)
 * - Alias flooding
 * - Directive abuse
 */

let request: APIRequestContext;
let userToken: string;

test.beforeAll(async ({ playwright }) => {
  request = await playwright.request.newContext({
    baseURL: process.env.API_BASE_URL || "http://localhost:3000",
  });

  // Kullanıcı token al
  const loginRes = await request.post("/api/auth/login", {
    data: { email: "user_a@test.com", password: "Password123!" },
  });
  if (loginRes.ok()) {
    const body = await loginRes.json();
    userToken = body.token;
  }
});

test.afterAll(async () => {
  await request.dispose();
});

// ─────────────────────────────────────────────
// TC-GQL-01 ~ TC-02: Introspection
// ─────────────────────────────────────────────
test.describe("GraphQL Introspection", () => {
  test("TC-GQL-01 | [EXPLOIT] Introspection production'da kapalı olmalı", async () => {
    const res = await request.post("/graphql", {
      headers: { "Content-Type": "application/json" },
      data: {
        query: `{ __schema { types { name fields { name } } } }`,
      },
    });

    // 200 dönse bile introspection data'sı olmamalı
    if (res.ok()) {
      const body = await res.json();
      const hasIntrospection =
        body?.data?.__schema !== undefined &&
        body?.data?.__schema !== null;
      expect(
        hasIntrospection,
        "Introspection production ortamında kapalı olmalı"
      ).toBe(false);
    } else {
      expect([400, 401, 403, 404]).toContain(res.status());
    }
  });

  test("TC-GQL-02 | [EXPLOIT] __type ile tip bilgisi sızdırılamamalı", async () => {
    const res = await request.post("/graphql", {
      headers: { "Content-Type": "application/json" },
      data: {
        query: `{ __type(name: "User") { name fields { name type { name } } } }`,
      },
    });

    if (res.ok()) {
      const body = await res.json();
      expect(body?.data?.__type).toBeNull();
    } else {
      expect([400, 401, 403, 404]).toContain(res.status());
    }
  });
});

// ─────────────────────────────────────────────
// TC-GQL-03 ~ TC-05: Query Depth & Complexity
// ─────────────────────────────────────────────
test.describe("GraphQL Query Depth & Complexity", () => {
  test("TC-GQL-03 | [EXPLOIT] Aşırı iç içe query (depth=15) reddedilmeli", async () => {
    // 15 seviye derinlik — DoS saldırısı simülasyonu
    const deepQuery = `{
      user {
        friends {
          friends {
            friends {
              friends {
                friends {
                  friends {
                    friends {
                      friends {
                        friends {
                          friends {
                            friends {
                              friends {
                                friends {
                                  friends {
                                    id
                                  }
                                }
                              }
                            }
                          }
                        }
                      }
                    }
                  }
                }
              }
            }
          }
        }
      }
    }`;

    const res = await request.post("/graphql", {
      headers: {
        "Content-Type": "application/json",
        Authorization: `Bearer ${userToken}`,
      },
      data: { query: deepQuery },
    });

    // 400 (bad request), 429 (rate limit) veya errors array'i beklenir
    if (res.ok()) {
      const body = await res.json();
      expect(
        body?.errors,
        "Aşırı derin query hata döndürmeli"
      ).toBeDefined();
    } else {
      expect([400, 429]).toContain(res.status());
    }
  });

  test("TC-GQL-04 | [EXPLOIT] Alias flooding ile rate limit bypass denenmeli", async () => {
    // 100 alias ile tek request'te rate limit atlatma girişimi
    const aliases = Array.from(
      { length: 100 },
      (_, i) => `q${i}: user(id: "${i}") { id email }`
    ).join("\n");

    const res = await request.post("/graphql", {
      headers: {
        "Content-Type": "application/json",
        Authorization: `Bearer ${userToken}`,
      },
      data: { query: `{ ${aliases} }` },
    });

    if (res.ok()) {
      const body = await res.json();
      // Ya errors dönmeli ya da tüm alias'lara null dönmeli
      const hasErrors = body?.errors && body.errors.length > 0;
      const allNull = body?.data &&
        Object.values(body.data).every((v) => v === null);
      expect(
        hasErrors || allNull,
        "100 alias'lı query sınırlandırılmalı"
      ).toBe(true);
    } else {
      expect([400, 429]).toContain(res.status());
    }
  });

  test("TC-GQL-05 | [EXPLOIT] Fragment bombing (circular fragment) reddedilmeli", async () => {
    const res = await request.post("/graphql", {
      headers: { "Content-Type": "application/json" },
      data: {
        query: `
          fragment A on User { ...B }
          fragment B on User { ...A }
          { user(id: "1") { ...A } }
        `,
      },
    });

    expect([400, 500]).toContain(res.status());
  });
});

// ─────────────────────────────────────────────
// TC-GQL-06 ~ TC-07: Batching Saldırıları
// ─────────────────────────────────────────────
test.describe("GraphQL Batching Attack", () => {
  test("TC-GQL-06 | [EXPLOIT] Batch query ile brute-force — 50 farklı şifre denemesi", async () => {
    const passwords = Array.from(
      { length: 50 },
      (_, i) => `attempt${i}: login(email: "admin@test.com", password: "guess${i}") { token }`
    ).join("\n");

    const res = await request.post("/graphql", {
      headers: { "Content-Type": "application/json" },
      data: { query: `mutation { ${passwords} }` },
    });

    if (res.ok()) {
      const body = await res.json();
      // Tüm denemeler başarısız olmalı ve rate limit devreye girmeli
      const tokens = Object.values(body?.data || {}).filter(
        (v: any) => v?.token
      );
      expect(tokens.length, "Batch brute-force başarılı olmamalı").toBe(0);
    } else {
      expect([400, 429]).toContain(res.status());
    }
  });

  test("TC-GQL-07 | [EXPLOIT] Array batching ile rate limit bypass", async () => {
    // Bazı sunucular array formatında batch kabul eder
    const res = await request.post("/graphql", {
      headers: { "Content-Type": "application/json" },
      data: Array.from({ length: 20 }, (_, i) => ({
        query: `{ user(id: "${i}") { id email } }`,
      })),
    });

    // Array batching ya tamamen reddedilmeli ya da rate limit uygulanmalı
    if (res.ok()) {
      const body = await res.json();
      // Eğer array response dönüyorsa, içindeki veriler yetki kontrolüne tabi olmalı
      if (Array.isArray(body)) {
        const exposedUsers = body.filter(
          (r: any) => r?.data?.user?.email
        );
        expect(
          exposedUsers.length,
          "Batch ile yetkisiz kullanıcı verisi alınamamalı"
        ).toBe(0);
      }
    } else {
      expect([400, 429]).toContain(res.status());
    }
  });
});

// ─────────────────────────────────────────────
// TC-GQL-08 ~ TC-10: Authorization & Bilgi Sızıntısı
// ─────────────────────────────────────────────
test.describe("GraphQL Authorization & Information Disclosure", () => {
  test("TC-GQL-08 | [EXPLOIT] Token olmadan mutation yapılamamalı", async () => {
    const res = await request.post("/graphql", {
      headers: { "Content-Type": "application/json" },
      data: {
        query: `mutation { updateUser(id: "1", input: { email: "hacked@evil.com" }) { id email } }`,
      },
    });

    if (res.ok()) {
      const body = await res.json();
      expect(body?.errors, "Kimliksiz mutation hata döndürmeli").toBeDefined();
      expect(body?.data?.updateUser).toBeNull();
    } else {
      expect([401, 403]).toContain(res.status());
    }
  });

  test("TC-GQL-09 | [EXPLOIT] Field suggestion bilgi sızıntısı olmamalı", async () => {
    // Yanlış field adı verince "Did you mean X?" suggestion gelmemeli
    const res = await request.post("/graphql", {
      headers: { "Content-Type": "application/json" },
      data: {
        query: `{ userPasswrd { id } }`, // kasıtlı yazım hatası
      },
    });

    if (res.ok()) {
      const body = await res.json();
      const errorMessages = body?.errors?.map((e: any) => e.message).join(" ") || "";
      const hasSuggestion =
        errorMessages.toLowerCase().includes("did you mean") ||
        errorMessages.toLowerCase().includes("password");
      expect(
        hasSuggestion,
        'Field suggestion "password" gibi hassas isimler sızdırmamalı'
      ).toBe(false);
    }
  });

  test("TC-GQL-10 | [EXPLOIT] Directive abuse — @skip/@include ile auth bypass", async () => {
    const res = await request.post("/graphql", {
      headers: { "Content-Type": "application/json" },
      data: {
        query: `
          query($skip: Boolean = false) {
            adminPanel @skip(if: $skip) { users { id email password } }
          }
        `,
        variables: { skip: false },
      },
    });

    if (res.ok()) {
      const body = await res.json();
      expect(body?.data?.adminPanel).toBeNull();
    } else {
      expect([400, 401, 403]).toContain(res.status());
    }
  });
});
