# OWASP API Security Top 10 — Playwright Test Suite

Playwright ile yazılmış kapsamlı bir API güvenlik test süiti. [OWASP API Security Top 10 (2023)](https://owasp.org/API-Security/editions/2023/en/0x11-t10/) listesindeki tüm kategorileri ve ileri seviye saldırı vektörlerini kapsar.

Proje iki modda çalışır:

- **Güvenli API** → Tüm testler PASS (savunmalar doğrulandı)
- **Açıklı API** → Testler FAIL (güvenlik açıkları tespit edildi)

---

## İçindekiler

- [Proje Yapısı](#proje-yapısı)
- [Test Dosyaları](#test-dosyaları)
  - [bola.security.spec.ts](#bolasecurityspects) — API1: BOLA/IDOR
  - [owasp-api-top10.security.spec.ts](#owasp-api-top10securityspects) — API2–API10
  - [graphql-security.spec.ts](#graphql-securityspects) — GraphQL Saldırıları ⭐ YENİ
  - [jwt-advanced-attacks.spec.ts](#jwt-advanced-attacksspects) — İleri JWT Saldırıları ⭐ YENİ
  - [stateful-flow-security.spec.ts](#stateful-flow-securityspects) — Durumsal Akış Testleri ⭐ YENİ
  - [response-analysis-security.spec.ts](#response-analysis-securityspects) — Yanıt Analizi ⭐ YENİ
  - [input-validation-security.spec.ts](#input-validation-securityspects) — Input Doğrulama ⭐ YENİ
  - [mass-assignment-deep.security.spec.ts](#mass-assignment-deepsecurityspects) — Mass Assignment (Derin) 🆕
  - [shadow-api-discovery.security.spec.ts](#shadow-api-discoverysecurityspects) — Shadow/Zombie API Keşfi 🆕
  - [business-logic-abuse.security.spec.ts](#business-logic-abusesecurityspects) — İş Mantığı İstismarı 🆕
  - [webhook-security.security.spec.ts](#webhook-securitysecurityspects) — Webhook Güvenliği 🆕
  - [secrets-exposure.security.spec.ts](#secrets-exposuresecurityspects) — Secret/Anahtar İfşası 🆕
  - [rate-limit-bypass.security.spec.ts](#rate-limit-bypasssecurityspects) — Rate Limit Atlatma 🆕
  - [parameter-pollution-cors.security.spec.ts](#parameter-pollution-corssecurityspects) — HPP & CORS 🆕
- [API Sunucuları](#api-sunucuları)
- [Kurulum](#kurulum)
- [Testleri Çalıştırma](#testleri-çalıştırma)
- [GitHub Actions](#github-actions)
- [Test Sonuçları](#test-sonuçları)

---

## Proje Yapısı

```
playwright-API-Security-Tests/
│
├── bola.security.spec.ts                  # API1 – BOLA testleri (10 test)
├── owasp-api-top10.security.spec.ts       # API2–API10 testleri (32 test)
│
├── graphql-security.spec.ts               # GraphQL güvenlik testleri (10 test) ⭐
├── jwt-advanced-attacks.spec.ts           # İleri JWT saldırıları (9 test) ⭐
├── stateful-flow-security.spec.ts         # Durumsal akış testleri (10 test) ⭐
├── response-analysis-security.spec.ts     # Yanıt analizi testleri (15 test) ⭐
├── input-validation-security.spec.ts      # Input doğrulama testleri (20 test) ⭐
│
├── mass-assignment-deep.security.spec.ts       # Derin mass assignment / prototype pollution (4 test) 🆕
├── shadow-api-discovery.security.spec.ts       # Shadow/zombie API keşfi (4 test) 🆕
├── business-logic-abuse.security.spec.ts       # Fiyat/iş akışı manipülasyonu (5 test) 🆕
├── webhook-security.security.spec.ts           # Inbound webhook imza/replay/SSRF (4 test) 🆕
├── secrets-exposure.security.spec.ts           # Secret/env değişkeni sızıntısı (4 test) 🆕
├── rate-limit-bypass.security.spec.ts          # Rate-limit/lockout atlatma teknikleri (5 test) 🆕
├── parameter-pollution-cors.security.spec.ts   # HTTP Parameter Pollution & CORS (4 test) 🆕
│
├── playwright.config.ts                   # Güvenli API konfigürasyonu
├── playwright.config.vulnerable.ts        # Açıklı API konfigürasyonu
│
├── global-setup.ts                        # Test öncesi API sunucusunu başlatır
├── global-teardown.ts                     # Test sonrası API sunucusunu durdurur
│
├── api-server/
│   ├── server.js                          # Güvenli API sunucusu (port 3000)
│   ├── server-vulnerable.js               # Kasıtlı açıklı API sunucusu (port 3001)
│   └── server-additions.js                # Eski endpoint taslakları (referans amaçlı, çalışan sunuculara dahil değil)
│
├── .github/
│   └── workflows/
│       └── security-tests.yml             # GitHub Actions workflow
│
├── package.json
└── .env                                   # API_BASE_URL, PORT, JWT_SECRET
```

---

## Test Dosyaları

### `bola.security.spec.ts`

**API1 – Broken Object Level Authorization (BOLA / IDOR)**

| Test ID    | Test Adı                                                     |
| ---------- | ------------------------------------------------------------ |
| TC-BOLA-01 | User A kendi profiline erişebilmeli                          |
| TC-BOLA-02 | User B kendi profiline erişebilmeli                          |
| TC-BOLA-03 | `[EXPLOIT]` User B, User A profilini GET ile okuyamamalı     |
| TC-BOLA-04 | `[EXPLOIT]` User B, User A profilini PUT ile değiştirememeli |
| TC-BOLA-05 | `[EXPLOIT]` User B, User A profilini DELETE ile silememeli   |
| TC-BOLA-06 | `[EXPLOIT]` User B, User A'ya ait siparişi okuyamamalı       |
| TC-BOLA-07 | `[EXPLOIT]` Sıralı ID brute-force — 10 farklı ID             |
| TC-BOLA-08 | Token olmadan kaynaklara erişim engellenmiş olmalı           |
| TC-BOLA-09 | Admin her kullanıcıya erişebilmeli                           |
| TC-BOLA-10 | Hata yanıtı hassas veri sızdırmamalı                         |

---

### `owasp-api-top10.security.spec.ts`

**API2 – Broken Authentication**

| Test ID    | Test Adı                                          |
| ---------- | ------------------------------------------------- |
| TC-AUTH-01 | Geçersiz token ile erişim reddedilmeli            |
| TC-AUTH-02 | Süresi dolmuş token ile erişim reddedilmeli       |
| TC-AUTH-03 | Token olmadan erişim reddedilmeli                 |
| TC-AUTH-04 | Brute-force — 10 hatalı deneme sonrası rate-limit |
| TC-AUTH-05 | `alg:none` JWT kabul edilmemeli                   |

**API3 – Broken Object Property Level Authorization**

| Test ID     | Test Adı                                            |
| ----------- | --------------------------------------------------- |
| TC-BOPLA-01 | Kullanıcı kendi rolünü yükseltemememeli             |
| TC-BOPLA-02 | Yanıtta hassas alanlar olmamalı                     |
| TC-BOPLA-03 | PATCH ile sadece izin verilen alanlar güncellenmeli |

**API4 – Unrestricted Resource Consumption**

| Test ID    | Test Adı                                         |
| ---------- | ------------------------------------------------ |
| TC-CONS-01 | 10 MB payload → 413 dönmeli                      |
| TC-CONS-02 | `limit=10000` sayfalama isteği throttle edilmeli |
| TC-CONS-03 | 20 paralel istek → rate limit devreye girmeli    |

**API5 – Broken Function Level Authorization**

| Test ID    | Test Adı                                        |
| ---------- | ----------------------------------------------- |
| TC-BFLA-01 | Normal kullanıcı `/api/admin/users` erişememeli |
| TC-BFLA-02 | Normal kullanıcı admin ile kullanıcı silememeli |
| TC-BFLA-03 | HTTP method değiştirerek bypass edilememeli     |

**API6 – Unrestricted Access to Sensitive Business Flows**

| Test ID    | Test Adı                                         |
| ---------- | ------------------------------------------------ |
| TC-FLOW-01 | 10 paralel satın alma — sadece 1 başarılı olmalı |
| TC-FLOW-02 | Kullanıcı kendi referral kodunu kullanamaz       |
| TC-FLOW-03 | Negatif miktar ile sipariş verilememeli          |

**API7 – Server Side Request Forgery (SSRF)**

| Test ID   | SSRF Payload                               |
| --------- | ------------------------------------------ |
| TC-SSRF-1 | AWS metadata endpoint                      |
| TC-SSRF-2 | GCP metadata endpoint                      |
| TC-SSRF-3 | Internal servis erişimi (localhost)        |
| TC-SSRF-4 | SSH port tarama                            |
| TC-SSRF-5 | Local dosya okuma (file://)                |
| TC-SSRF-6 | IPv6 loopback                              |

**API8 – Security Misconfiguration**

| Test ID       | Test Adı                                  |
| ------------- | ----------------------------------------- |
| TC-MISCONF-01 | Güvenlik HTTP header'ları mevcut olmalı   |
| TC-MISCONF-02 | Hata yanıtı stack trace sızdırmamalı      |
| TC-MISCONF-03 | Debug/Swagger endpoint'leri kapalı olmalı |
| TC-MISCONF-04 | CORS wildcard (`*`) kullanılmamalı        |

**API9 – Improper Inventory Management**

| Test ID   | Test Adı                                             |
| --------- | ---------------------------------------------------- |
| TC-INV-01 | API v1 aktif olmamalı veya deprecated header dönmeli |
| TC-INV-02 | Internal endpoint'ler erişilebilir olmamalı          |

**API10 – Unsafe Consumption of APIs**

| Test ID      | Test Adı                                   |
| ------------ | ------------------------------------------ |
| TC-UNSAFE-01 | Whitelist dışı webhook URL reddedilmeli    |
| TC-UNSAFE-02 | XSS payload store edilip servis edilmemeli |
| TC-UNSAFE-03 | Open redirect olmamalı                     |

---

### `graphql-security.spec.ts` ⭐ YENİ

**GraphQL'e özgü güvenlik açıklarını test eder.**

| Test ID   | Kategori                  | Test Adı                                                          |
| --------- | ------------------------- | ----------------------------------------------------------------- |
| TC-GQL-01 | Introspection             | `[EXPLOIT]` Introspection production'da kapalı olmalı            |
| TC-GQL-02 | Introspection             | `[EXPLOIT]` `__type` ile tip bilgisi sızdırılamamalı             |
| TC-GQL-03 | Query Depth               | `[EXPLOIT]` Aşırı iç içe query (depth=15) reddedilmeli           |
| TC-GQL-04 | Alias Flooding            | `[EXPLOIT]` 100 alias ile rate limit bypass denenmeli            |
| TC-GQL-05 | Fragment Bomb             | `[EXPLOIT]` Circular fragment (sonsuz döngü) reddedilmeli        |
| TC-GQL-06 | Batch Brute-force         | `[EXPLOIT]` Batch mutation ile 50 şifre denemesi engellenmeli    |
| TC-GQL-07 | Array Batching            | `[EXPLOIT]` Array formatında batch ile rate limit bypass         |
| TC-GQL-08 | Auth Bypass               | `[EXPLOIT]` Token olmadan mutation yapılamamalı                  |
| TC-GQL-09 | Field Suggestion          | `[EXPLOIT]` Yazım hatasında hassas alan adı önerilmemeli         |
| TC-GQL-10 | Directive Abuse           | `[EXPLOIT]` @skip/@include ile auth bypass engellenmeli          |

---

### `jwt-advanced-attacks.spec.ts` ⭐ YENİ

**Mevcut alg:none testinin ötesinde, ileri seviye JWT saldırılarını kapsar.**

| Test ID  | Kategori             | Test Adı                                                        |
| -------- | -------------------- | --------------------------------------------------------------- |
| TC-JWT-01 | Algorithm Attack    | `[EXPLOIT]` alg:none — imzasız token kabul edilmemeli          |
| TC-JWT-02 | Algorithm Confusion | `[EXPLOIT]` RS256 → HS256 algorithm confusion saldırısı        |
| TC-JWT-03 | Weak Secret         | `[EXPLOIT]` Zayıf JWT secret brute-force (top 10 yaygın)       |
| TC-JWT-04 | Claim Tampering     | `[EXPLOIT]` Exp claim geçmişe alınmış token reddedilmeli       |
| TC-JWT-05 | Claim Tampering     | `[EXPLOIT]` Role claim admin'e yükseltme girişimi               |
| TC-JWT-06 | Claim Tampering     | `[EXPLOIT]` User ID claim değiştirilerek başkasının verisine   |
| TC-JWT-07 | Header Injection    | `[EXPLOIT]` kid header ile path traversal injection            |
| TC-JWT-08 | Header Injection    | `[EXPLOIT]` jku (JWK Set URL) ile harici key server injection  |
| TC-JWT-09 | Header Injection    | `[EXPLOIT]` x5u (X.509 URL) injection                         |

---

### `stateful-flow-security.spec.ts` ⭐ YENİ

**Tek endpoint testinin ötesinde, çok adımlı işlem zincirlerinde güvenliği test eder.**

| Test ID              | Kategori               | Test Adı                                                          |
| -------------------- | ---------------------- | ----------------------------------------------------------------- |
| TC-FLOW-STATE-01     | Token Invalidation     | Logout sonrası eski access token geçersiz olmalı                  |
| TC-FLOW-STATE-02     | Token Invalidation     | `[EXPLOIT]` Logout sonrası refresh token ile yeni token alınamaz |
| TC-FLOW-STATE-03     | Session Management     | Password değişikliği tüm aktif oturumları sonlandırmalı           |
| TC-FLOW-STATE-04     | Refresh Token          | `[EXPLOIT]` Kullanılmış refresh token tekrar kullanılamamalı     |
| TC-FLOW-STATE-05     | Refresh Token          | `[EXPLOIT]` Başka kullanıcının refresh token'ı kabul edilmemeli  |
| TC-FLOW-STATE-06     | Refresh Token          | Süresi dolmuş refresh token reddedilmeli                         |
| TC-FLOW-STATE-07     | Flow Bypass            | `[EXPLOIT]` Email doğrulamadan hassas işlem yapılamamalı         |
| TC-FLOW-STATE-08     | Flow Bypass            | `[EXPLOIT]` Sipariş onay adımı atlanarak ödeme yapılamaz         |
| TC-FLOW-STATE-09     | Account Lifecycle      | `[EXPLOIT]` Silinmiş hesap token'ı ile API erişimi               |
| TC-FLOW-STATE-10     | Account Lifecycle      | Dondurulmuş hesap işlem yapamamalı                               |

---

### `response-analysis-security.spec.ts` ⭐ YENİ

**API yanıtlarını regex pattern matching ve differential analiz ile derinlemesine inceler.**

| Test ID     | Kategori                | Test Adı                                                          |
| ----------- | ----------------------- | ----------------------------------------------------------------- |
| TC-RESP-01  | Sensitive Data          | Login yanıtı hassas veri içermemeli (regex tarama)               |
| TC-RESP-02  | Stack Trace             | 404 yanıtı stack trace/path sızdırmamalı                         |
| TC-RESP-03  | SQL Error               | SQL injection denemeleri DB hata mesajı sızdırmamalı             |
| TC-RESP-04  | Credentials             | DB bağlantı string'i ve AWS key hiçbir endpoint'te olmamalı      |
| TC-RESP-05  | Password Hash           | Kullanıcı yanıtında bcrypt hash/private key olmamalı             |
| TC-RESP-06  | Timing Attack           | `[EXPLOIT]` User enumeration — timing farkı 500ms altında olmalı |
| TC-RESP-07  | Timing Attack           | `[EXPLOIT]` User enumeration — hata mesajı farkı olmamalı       |
| TC-RESP-08  | Timing Attack           | Password reset — var olmayan email aynı yanıtı vermeli           |
| TC-RESP-09  | Security Headers        | Tüm zorunlu güvenlik header'ları mevcut olmalı                   |
| TC-RESP-10  | Information Disclosure  | Server header versiyon bilgisi sızdırmamalı                      |
| TC-RESP-11  | CSP                     | Content-Security-Policy unsafe-inline/eval içermemeli            |
| TC-RESP-12  | Cache                   | Hassas endpoint'lerde Cache-Control no-store olmalı              |
| TC-RESP-13  | Status Codes            | 401 vs 403 — doğru HTTP status code kullanımı                    |
| TC-RESP-14  | IDOR Detection          | IDOR — var/yok status farkından kullanıcı ID tahmini yapılamaz   |
| TC-RESP-15  | Content-Type            | JSON yanıtlar application/json Content-Type döndürmeli           |

---

### `input-validation-security.spec.ts` ⭐ YENİ

**SQL/NoSQL injection, tip karmaşası, payload boyutu ve sınır değer testleri.**

| Test ID    | Kategori          | Test Adı                                              |
| ---------- | ----------------- | ------------------------------------------------------ |
| TC-INP-01  | SQL Injection      | `' OR '1'='1` login alanına enjekte edilememeli        |
| TC-INP-02  | SQL Injection      | `admin'--` yorum satırı ile bypass edilememeli         |
| TC-INP-03  | NoSQL Injection    | `{ $gt: '' }` ile şifre kontrolü atlatılamamalı        |
| TC-INP-04  | NoSQL Injection    | `{ $ne: null }` ile email/şifre atlatılamamalı         |
| TC-INP-05  | Type Confusion     | email alanına array gönderilirse 400 dönmeli           |
| TC-INP-06  | Type Confusion     | password alanına object gönderilirse 400 dönmeli       |
| TC-INP-07  | Type Confusion     | email alanına null gönderilirse 400 dönmeli            |
| TC-INP-08  | Type Confusion     | email alanına sayı gönderilirse 400 dönmeli            |
| TC-INP-09  | Payload Size       | 1.1 MB JSON body → 413 dönmeli                         |
| TC-INP-10  | Payload Size       | 1000+ karakter email reddedilmeli                      |
| TC-INP-11  | Payload Size       | 1000+ karakter password reddedilmeli                   |
| TC-INP-12  | Encoding           | Null byte içeren email reddedilmeli                    |
| TC-INP-13  | Encoding           | Unicode overlong encoding ile bypass denenememeli      |
| TC-INP-14  | XSS                | `<script>` payload email alanında ham dönmemeli        |
| TC-INP-15  | Register Validasyon | Geçersiz email formatı reddedilmeli                   |
| TC-INP-16  | Register Validasyon | Boş password reddedilmeli                             |
| TC-INP-17  | Register Validasyon | Eksik zorunlu alan reddedilmeli                        |
| TC-INP-18  | Sınır Değer        | Negatif quantity (-1) reddedilmeli                      |
| TC-INP-19  | Sınır Değer        | Sıfır quantity (0) reddedilmeli                         |
| TC-INP-20  | Sınır Değer        | String quantity ("banyak") reddedilmeli                 |

---

### `mass-assignment-deep.security.spec.ts` 🆕

**API3 — Broken Object Property Level Authorization (derinleştirilmiş kapsam).** `owasp-api-top10.security.spec.ts`'deki düz (flat) alan testlerinin ötesinde nested object, array tabanlı ve prototype pollution payload'larını test eder.

| Test ID    | Test Adı                                                                          |
| ---------- | ----------------------------------------------------------------------------------- |
| TC-MASS-01 | `[EXPLOIT]` İç içe (nested) obje (`profile.role`) ile rol yükseltme engellenmeli   |
| TC-MASS-02 | `[EXPLOIT]` Sepet kalemine gizli `price` alanı sokarak fiyat manipülasyonu engellenmeli |
| TC-MASS-03 | `[EXPLOIT]` `__proto__` injection ile prototype pollution denemesi engellenmeli   |
| TC-MASS-04 | `[EXPLOIT]` PATCH ile whitelist dışı alanlar (`isAdmin`, `credits`, `verified`) sessizce kabul edilmemeli |

---

### `shadow-api-discovery.security.spec.ts` 🆕

**API9 — Improper Inventory Management (derinleştirilmiş kapsam).** Yaygın versiyon/önek taraması, sunucular arası route parite denetimi ve deprecated-header kontrolü.

| Test ID      | Test Adı                                                                          |
| ------------ | ------------------------------------------------------------------------------------ |
| TC-SHADOW-01 | `[EXPLOIT]` Yaygın versiyon/önek prefix'leri (`/v1`, `/v2`, `/api/internal`...) beklenmedik 200 dönmemeli |
| TC-SHADOW-02 | `[EXPLOIT]` Açıklı sunucudaki gölge endpoint aileleri güvenli sunucuda açıkça referans edilmiş olmalı |
| TC-SHADOW-03 | `[EXPLOIT]` Swagger/OpenAPI şema dosyaları (spesifik path) erişilebilir olmamalı   |
| TC-SHADOW-04 | `[EXPLOIT]` Hâlâ 200 dönen eski endpoint Deprecation/Sunset header'ı taşımalı      |

---

### `business-logic-abuse.security.spec.ts` 🆕

**API6 — Unrestricted Access to Sensitive Business Flows (derinleştirilmiş kapsam).** Fiyat enjeksiyonu, currency confusion, sipariş durumu manipülasyonu ve referral zincirleme istismarına odaklanır.

| Test ID   | Test Adı                                                                          |
| --------- | -------------------------------------------------------------------------------- |
| TC-BIZ-01 | `[EXPLOIT]` Negatif veya ondalık taşması fiyat enjeksiyonu toplamı bozmamalı     |
| TC-BIZ-02 | `[EXPLOIT]` Client'tan gelen `totalPrice` server-side hesaplamayı ezmemeli       |
| TC-BIZ-03 | `[EXPLOIT]` Client'ın gönderdiği para birimi settlement currency'yi belirleyememeli |
| TC-BIZ-04 | `[EXPLOIT]` Sipariş durumu PATCH ile doğrudan `completed` yapılamamalı           |
| TC-BIZ-05 | `[EXPLOIT]` Aynı hesap referral bonusunu zincirleme şekilde tekrar talep edememeli |

---

### `webhook-security.security.spec.ts` 🆕

**API7 — SSRF + API10 — Unsafe Consumption of APIs.** Gelen (inbound) webhook isteklerine özgü riskler: imza doğrulama, replay attack ve SSRF filtresinin alternatif IP encoding'leri ile atlatılması.

| Test ID       | Test Adı                                                                          |
| ------------- | ---------------------------------------------------------------------------------- |
| TC-WEBHOOK-01 | `[EXPLOIT]` İmzasız (HMAC olmadan) webhook isteği kabul edilmemeli                |
| TC-WEBHOOK-02 | `[EXPLOIT]` Geçersiz/yanlış HMAC imzası ile istek reddedilmeli                    |
| TC-WEBHOOK-03 | `[EXPLOIT]` Geçerli webhook payload'ı tekrar gönderilememeli (replay attack)      |
| TC-WEBHOOK-04 | `[EXPLOIT]` Webhook URL'i decimal/hex/octal/IPv6-mapped IP encoding ile SSRF filtresini atlatamamalı |

---

### `secrets-exposure.security.spec.ts` 🆕

**API8 — Security Misconfiguration.** `response-analysis-security.spec.ts`'deki temel pattern eşleştirmesinin ötesinde, gizli anahtar/ortam değişkeni sızıntısına ve debug endpoint'lerine odaklanır.

| Test ID      | Test Adı                                                                          |
| ------------ | ------------------------------------------------------------------------------------ |
| TC-SECRET-01 | `[EXPLOIT]` Hiçbir endpoint yanıtı API key/AWS key/DB connection string sızdırmamalı |
| TC-SECRET-02 | `[EXPLOIT]` Hata mesajları .env değişken adı veya gerçek secret değerini sızdırmamalı |
| TC-SECRET-03 | `[EXPLOIT]` `/__debug` endpoint'i `process.env` içeriğini sızdırmamalı            |
| TC-SECRET-04 | `[EXPLOIT]` Response header'ları framework/iç bilgi sızdırmamalı (`X-Powered-By` vb.) |

---

### `rate-limit-bypass.security.spec.ts` 🆕

**API4 — Unrestricted Resource Consumption (derinleştirilmiş kapsam).** `owasp-api-top10.security.spec.ts`'deki temel rate-limit testinin ötesinde, gerçek istemcilerin kullandığı yaygın atlatma tekniklerine odaklanır.

| Test ID   | Test Adı                                                                          |
| --------- | ---------------------------------------------------------------------------------- |
| TC-RLB-01 | `[EXPLOIT]` `X-Forwarded-For` sahteciliği ile IP bazlı rate limit atlatılamamalı   |
| TC-RLB-02 | `[EXPLOIT]` Email büyük/küçük harf değişimi login lockout sayaçını sıfırlayamamalı |
| TC-RLB-03 | `[EXPLOIT]` Trailing slash / path case varyasyonu lockout'u atlatamamalı           |
| TC-RLB-04 | `[EXPLOIT]` `X-Real-IP` / `X-Client-IP` sahteciliği rate limiti atlatamamalı       |
| TC-RLB-05 | `[EXPLOIT]` Content-Type değiştirilerek lockout sonrası credential-guessing oracle'ı yeniden açılamamalı |

---

### `parameter-pollution-cors.security.spec.ts` 🆕

**API8 — Security Misconfiguration.** HTTP Parameter Pollution (HPP) ile doğrulama atlatma ve CORS origin yansıtma (reflection) zafiyetlerine odaklanır.

| Test ID   | Test Adı                                                                          |
| --------- | ---------------------------------------------------------------------------------- |
| TC-HPP-01 | `[EXPLOIT]` Tekrarlanan `redirect` query parametresi open-redirect filtresini atlatamamalı |
| TC-HPP-02 | `[EXPLOIT]` Tekrarlanan JSON key (farklı tipte) sunucuyu çökertmemeli veya fiyatı bozmamalı |
| TC-CORS-01 | `[EXPLOIT]` `Origin: null` ile Access-Control-Allow-Origin elde edilememeli       |
| TC-CORS-02 | `[EXPLOIT]` Keyfi/güvenilmeyen Origin Access-Control-Allow-Origin'e yansıtılmamalı |

---

## API Sunucuları

### `server.js` — Güvenli API (Port 3000)

Tüm OWASP güvenlik kontrollerini uygular. Tüm testler **PASS** olur.

### `server-vulnerable.js` — Açıklı API (Port 3001)

Kasıtlı olarak güvensiz yazılmıştır. Testler çalıştırıldığında güvenlik açıkları tespit edilir.

**Kasıtlı açıklar (orijinal):**

| OWASP | Açık |
| ----- | ---- |
| API1  | Object-level yetki kontrolü yok |
| API2  | `jwt.decode()`, brute-force koruması yok, `alg:none` kabul |
| API3  | `Object.assign(user, req.body)` — mass assignment |
| API4  | Body size, sayfalama, rate limit yok |
| API5  | Admin endpoint'lerde rol kontrolü yok |
| API6  | Race condition, self-referral, negatif miktar kontrolü yok |
| API7  | Webhook URL doğrulaması yok |
| API8  | Güvenlik header'ları yok, CORS wildcard, stack trace |
| API9  | API v1 aktif, internal route'lar erişilebilir |
| API10 | URL whitelist yok, XSS sanitizasyon yok, open redirect |

**Yeni eklenen kasıtlı açıklar:**

| Kategori              | Açık |
| --------------------- | ---- |
| Refresh Token         | Token rotation yok — aynı refresh token tekrar kullanılabilir |
| Logout                | Token blacklist'e eklenmiyor — logout sonrası token geçerli |
| GraphQL               | Introspection açık, depth limit yok, alias flooding mümkün |
| JWT Algorithm         | RS256→HS256 confusion, zayıf secret kabul |
| Timing                | Var/yok kullanıcı yanıt süreleri farklı — user enumeration |
| Mass Assignment (Derin) | Nested obje, `__proto__`/prototype pollution korumasız     |
| Shadow API            | `/api/v1`, `/api/internal` gibi gölge route'lar deprecated header olmadan açık |
| İş Mantığı            | Negatif/ondalık fiyat, currency override, sınırsız referral farming |
| Webhook               | İmza/replay koruması yok, SSRF filtresi alternatif IP encoding'lere karşı korumasız |
| Secrets               | `/__debug` üzerinden `process.env` dump'ı, hata mesajlarında secret sızıntısı |
| Rate Limit            | Login lockout/IP rate limit hiç yok — sınırsız brute-force |
| HPP / CORS            | Tekrarlanan parametre ile open-redirect bypass, wildcard CORS |

**Ön tanımlı kullanıcılar:**

| E-posta           | Şifre         | ID | Rol   |
| ----------------- | ------------- | --- | ----- |
| user_a@test.com   | Password123!  | 10 | user  |
| user_b@test.com   | Password123!  | 2  | user  |
| admin@test.com    | AdminPass123! | 3  | admin |

---

## Kurulum

**Gereksinimler:** Node.js 18+

```bash
# 1. Bağımlılıkları kur
npm install
cd api-server && npm install && cd ..

# 2. Yeni bağımlılıklar (ek test suite'leri için)
npm install sanitize-html
cd api-server && npm install sanitize-html && cd ..
```

---

## Testleri Çalıştırma

### Güvenli API — Tüm testler PASS

```bash
npx playwright test
```

### Açıklı API — Güvenlik açıkları tespit edilir (FAIL beklenir)

```bash
npx playwright test --config=playwright.config.vulnerable.ts
```

### Belirli bir dosya

```bash
# OWASP Top 10 testleri
npx playwright test owasp-api-top10.security.spec.ts

# GraphQL testleri
npx playwright test graphql-security.spec.ts

# JWT ileri saldırı testleri
npx playwright test jwt-advanced-attacks.spec.ts

# Stateful flow testleri
npx playwright test stateful-flow-security.spec.ts

# Yanıt analizi testleri
npx playwright test response-analysis-security.spec.ts

# Input validation testleri
npx playwright test input-validation-security.spec.ts

# Sadece BOLA testleri
npx playwright test bola.security.spec.ts

# Yeni eklenen testler
npx playwright test mass-assignment-deep.security.spec.ts
npx playwright test shadow-api-discovery.security.spec.ts
npx playwright test business-logic-abuse.security.spec.ts
npx playwright test webhook-security.security.spec.ts
npx playwright test secrets-exposure.security.spec.ts
npx playwright test rate-limit-bypass.security.spec.ts
npx playwright test parameter-pollution-cors.security.spec.ts
```

### HTML rapor görüntüleme

```bash
npx playwright test
npx playwright show-report
```

---

## GitHub Actions

Repo → **Actions** sekmesi → **OWASP API Security Tests** → **Run workflow**

| Seçenek      | Komut                                                          | Beklenen Sonuç                |
| ------------ | -------------------------------------------------------------- | ----------------------------- |
| `secure`     | `npx playwright test`                                          | Tüm testler PASS              |
| `vulnerable` | `npx playwright test --config=playwright.config.vulnerable.ts` | Çoğu test FAIL                |
| `both`       | Her ikisi sırayla                                              | Secure PASS + Vulnerable FAIL |

---

## Test Sonuçları

| Mod         | Toplam Test                                |
| ----------- | -------------------------------------------- |
| Güvenli API | **135 PASS + 1 SKIP** (136 test, 14 dosya)  |
| Açıklı API  | Çoğu test FAIL (açıklar tespit edilir) — her dosya tek başına çalıştırıldığında `[EXPLOIT]` testleri net biçimde fail eder |

> **Not:** Açıklı sunucuya (`server-vulnerable.js`) karşı **tüm dosyalar tek seferde** çalıştırılırsa, sunucu testler arası state'i sıfırlamadığı için (örn. bir testte değişen şifre sonraki bir testin login'ini bozabilir) ek kademeli (cascading) hatalar oluşabilir. Açıklı sunucunun her dosyayı **izole** şekilde nasıl fail ettiğini görmek için dosyaları yukarıdaki "Belirli bir dosya" komutlarıyla tek tek çalıştırın.

### Tüm test dosyalarının kapsamı

| Dosya                                      | Test Sayısı | Kapsanan Alan                                       |
| -------------------------------------------- | ----------- | ----------------------------------------------------- |
| bola.security.spec.ts                        | 10          | BOLA/IDOR                                              |
| owasp-api-top10.security.spec.ts             | 27          | API2–API10 temel kapsam                                |
| graphql-security.spec.ts                     | 10          | GraphQL introspection, depth, batching                 |
| jwt-advanced-attacks.spec.ts                 | 9           | Algorithm confusion, claim tampering                   |
| stateful-flow-security.spec.ts               | 10          | Logout, refresh token, flow bypass                      |
| response-analysis-security.spec.ts           | 15          | Timing, regex pattern, headers                          |
| input-validation-security.spec.ts            | 20          | Injection, tip karmaşası, payload, sınır değer           |
| mass-assignment-deep.security.spec.ts        | 4           | Nested/array injection, prototype pollution              |
| shadow-api-discovery.security.spec.ts        | 4           | Versiyon taraması, route parite, deprecated header        |
| business-logic-abuse.security.spec.ts        | 5           | Fiyat enjeksiyonu, currency, referral farming             |
| webhook-security.security.spec.ts            | 4           | İmza, replay, SSRF encoding bypass                       |
| secrets-exposure.security.spec.ts            | 4           | Secret/env sızıntısı, debug endpoint                      |
| rate-limit-bypass.security.spec.ts           | 5           | IP spoofing, case/path varyasyonu ile lockout atlatma      |
| parameter-pollution-cors.security.spec.ts    | 4           | HPP, CORS origin reflection                                |
| **Toplam**                                    | **136** (135 PASS + 1 SKIP) |                                        |
