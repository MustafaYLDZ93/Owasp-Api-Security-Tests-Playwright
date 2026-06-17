# OWASP API Security Test Rehberi

> Playwright ile yazılmış kapsamlı API güvenlik test süiti.  
> **136 test** · **14 dosya** · OWASP API Security Top 10 (2023) + GraphQL + JWT + Stateful + Response Analysis + Input Validation + Mass Assignment (Derin) + Shadow API + İş Mantığı + Webhook + Secrets + Rate Limit Bypass + HPP/CORS

---

## İçindekiler

1. [Genel Bakış](#1-genel-bakış)
2. [Proje Yapısı](#2-proje-yapısı)
3. [Test Sunucuları](#3-test-sunucuları)
4. [Kurulum ve Çalıştırma](#4-kurulum-ve-çalıştırma)
5. [Test Dosyaları Detaylı](#5-test-dosyaları-detaylı)
   - [bola.security.spec.ts](#51-bolasecurityspects--api1-bola--10-test)
   - [owasp-api-top10.security.spec.ts](#52-owasp-api-top10securityspects--api2api10--32-test)
   - [graphql-security.spec.ts](#53-graphql-securityspects--graphql-saldırıları--10-test)
   - [jwt-advanced-attacks.spec.ts](#54-jwt-advanced-attacksspects--ileri-jwt-saldırıları--9-test)
   - [response-analysis-security.spec.ts](#55-response-analysis-securityspects--yanıt-analizi--15-test)
   - [stateful-flow-security.spec.ts](#56-stateful-flow-securityspects--durumsal-akış--10-test)
   - [input-validation-security.spec.ts](#57-input-validation-securityspects--input-doğrulama--20-test)
   - [mass-assignment-deep.security.spec.ts](#58-mass-assignment-deepsecurityspects--mass-assignment-derin--4-test)
   - [shadow-api-discovery.security.spec.ts](#59-shadow-api-discoverysecurityspects--shadowzombie-api-keşfi--4-test)
   - [business-logic-abuse.security.spec.ts](#510-business-logic-abusesecurityspects--iş-mantığı-istismarı--5-test)
   - [webhook-security.security.spec.ts](#511-webhook-securitysecurityspects--webhook-güvenliği--4-test)
   - [secrets-exposure.security.spec.ts](#512-secrets-exposuresecurityspects--secretanahtar-ifşası--4-test)
   - [rate-limit-bypass.security.spec.ts](#513-rate-limit-bypasssecurityspects--rate-limit-atlatma--5-test)
   - [parameter-pollution-cors.security.spec.ts](#514-parameter-pollution-corssecurityspects--hpp--cors--4-test)
6. [Test ID Referans Tablosu](#6-test-id-referans-tablosu)
7. [OWASP Kapsama Matrisi](#7-owasp-kapsama-matrisi)
8. [Güvenli vs Açıklı Sunucu Karşılaştırması](#8-güvenli-vs-açıklı-sunucu-karşılaştırması)

---

## 1. Genel Bakış

Bu süit, bir REST API'nin OWASP API Security Top 10 (2023) kapsamında ne kadar güvenli olduğunu otomatik olarak doğrular.

### İki Çalışma Modu

| Mod | Komut | Beklenen Sonuç |
|-----|-------|----------------|
| **Güvenli API** | `npx playwright test` | 135 PASS, 1 SKIP |
| **Açıklı API** | `npx playwright test --config=playwright.config.vulnerable.ts` | Çoğu test FAIL (açıklar tespit edilir) — dosya bazlı çalıştırınca her dosyanın `[EXPLOIT]` testleri net biçimde fail eder |

> **Not:** Açıklı sunucuya karşı **tüm dosyalar tek seferde** çalıştırılırsa, sunucu testler arası state'i sıfırlamadığından (örn. şifre değiştiren bir test sonraki bir testin login'ini bozabilir) ek kademeli hatalar oluşabilir. Temiz, izole bir karşılaştırma için dosyaları tek tek çalıştırın.

### Ne Test Edilir?

```
OWASP API1  → BOLA / IDOR saldırıları (10 test)
OWASP API2  → Broken Authentication, JWT saldırıları (14 test)
OWASP API3  → Mass assignment, hassas veri ifşası (3 test)
OWASP API4  → Rate limiting, büyük payload, paralel istek (3 test)
OWASP API5  → Admin endpoint yetkisizlik (3 test)
OWASP API6  → Race condition, iş akışı bypass, input validation (23 test)
OWASP API7  → SSRF (6 test)
OWASP API8  → Güvenlik yanlış yapılandırması (4 test)
OWASP API9  → Eski API versiyonu, iç endpoint (2 test)
OWASP API10 → Webhook, XSS, open redirect (3 test)
GraphQL     → Introspection, depth, batching, auth (10 test)
JWT İleri   → Algorithm confusion, claim tampering, injection (9 test)
Yanıt Analizi → Regex tarama, timing, headers (15 test)
Stateful    → Logout, refresh token, flow bypass (10 test)
Input Validation → Injection, tip karmaşası, payload, boundary (20 test)
Mass Assignment (Derin) → Nested/array injection, prototype pollution (4 test)
Shadow API  → Versiyon taraması, route parite, deprecated header (4 test)
İş Mantığı  → Fiyat enjeksiyonu, currency confusion, referral farming (5 test)
Webhook     → İmza doğrulama, replay, SSRF encoding bypass (4 test)
Secrets     → Env/secret sızıntısı, debug endpoint (4 test)
Rate Limit Bypass → IP/case/path varyasyonu ile lockout atlatma (5 test)
HPP / CORS  → Parameter pollution, origin reflection (4 test)
```

---

## 2. Proje Yapısı

```
Owasp-Api-Security-Tests-Playwright/
│
├── bola.security.spec.ts               # API1 — BOLA/IDOR testleri
├── owasp-api-top10.security.spec.ts    # API2–API10 testleri
├── graphql-security.spec.ts            # GraphQL güvenlik testleri
├── jwt-advanced-attacks.spec.ts        # İleri JWT saldırı testleri
├── response-analysis-security.spec.ts  # Yanıt analizi testleri
├── stateful-flow-security.spec.ts      # Durumsal akış testleri
├── input-validation-security.spec.ts   # Input validation testleri (20 test)
│
├── mass-assignment-deep.security.spec.ts     # Derin mass assignment / prototype pollution (4 test)
├── shadow-api-discovery.security.spec.ts     # Shadow/zombie API keşfi (4 test)
├── business-logic-abuse.security.spec.ts     # Fiyat/iş akışı manipülasyonu (5 test)
├── webhook-security.security.spec.ts         # Inbound webhook imza/replay/SSRF (4 test)
├── secrets-exposure.security.spec.ts         # Secret/env değişkeni sızıntısı (4 test)
├── rate-limit-bypass.security.spec.ts        # Rate-limit/lockout atlatma teknikleri (5 test)
├── parameter-pollution-cors.security.spec.ts # HTTP Parameter Pollution & CORS (4 test)
│
├── playwright.config.ts                # Güvenli API konfigürasyonu (port 3000)
├── playwright.config.vulnerable.ts     # Açıklı API konfigürasyonu (port 3001)
│
├── global-setup.ts                     # Test başlamadan sunucu başlatır
├── global-teardown.ts                  # Test bittikten sonra sunucu durdurur
│
├── api-server/
│   ├── server.js                       # Güvenli API sunucusu
│   ├── server-vulnerable.js            # Kasıtlı açıklı API sunucusu
│   └── server-additions.js             # Eski endpoint taslakları (referans, çalışan sunuculara dahil değil)
│
├── package.json
└── TEST-REHBERI.md                     # Bu dosya
```

---

## 3. Test Sunucuları

### Kullanıcılar (Her İki Sunucuda Ortak)

| E-posta | Şifre | ID | Rol |
|---------|-------|----|-----|
| `user_a@test.com` | `Password123!` | 20 | user |
| `user_b@test.com` | `Password123!` | 2 | user |
| `admin@test.com` | `AdminPass123!` | 3 | admin |

### Güvenli Sunucu (`server.js` — Port 3000)

Tüm OWASP kontrollerini uygular. Testler **PASS** olur.

Öne çıkan özellikler:
- JWT doğrulama: yalnızca `HS256`, `jti` ile benzersiz token
- Rate limiter: brute-force ve paralel istek koruması
- Token blacklist: logout sonrası token geçersizleştirme
- Refresh token rotation: tek kullanımlık refresh token
- Güvenlik headers: CSP, HSTS, X-Frame-Options, Referrer-Policy
- SSRF koruması: iç ağ URL'leri engellenir
- GraphQL: introspection kapalı, depth limit, alias flood koruması

### Açıklı Sunucu (`server-vulnerable.js` — Port 3001)

Kasıtlı olarak güvensiz yazılmıştır. Testler çalıştırıldığında güvenlik açıkları **FAIL** ile tespit edilir.

| OWASP Kategorisi | Kasıtlı Açık |
|------------------|--------------|
| API1 – BOLA | Nesne seviyesi yetki kontrolü yok |
| API2 – Auth | `jwt.decode()` kullanılıyor (doğrulama yok), brute-force koruması yok |
| API3 – Mass Assign | `Object.assign(user, req.body)` — her alan yazılabilir |
| API4 – Tüketim | Body limit, rate limit, sayfalama üst sınırı yok |
| API5 – BFLA | Admin endpoint'lerde rol kontrolü yok |
| API6 – Business | Race condition, self-referral, negatif miktar |
| API7 – SSRF | Webhook URL doğrulaması yok |
| API8 – Misconfig | Güvenlik header'ları yok, CORS `*`, stack trace |
| API9 – Envanter | API v1 aktif, iç route'lar açık |
| API10 – Güvensiz | Whitelist yok, XSS sanitizasyonu yok, open redirect |
| Refresh Token | Token rotation yok — aynı token tekrar kullanılabilir |
| GraphQL | Introspection açık, depth limit yok |
| Mass Assignment (Derin) | Nested obje, `__proto__`/prototype pollution korumasız |
| Shadow API | `/api/v1`, `/api/internal` gibi gölge route'lar açık, deprecated header yok |
| İş Mantığı | Negatif/ondalık fiyat, currency override, sınırsız referral farming |
| Webhook | İmza/replay koruması yok, SSRF filtresi alternatif IP encoding'lere karşı korumasız |
| Secrets | `/__debug` üzerinden `process.env` dump'ı, hata mesajlarında secret sızıntısı |
| Rate Limit | Login lockout/IP rate limit hiç yok — sınırsız brute-force |
| HPP / CORS | Tekrarlanan parametre ile open-redirect bypass, wildcard CORS |

---

## 4. Kurulum ve Çalıştırma

### Gereksinimler

- Node.js 18+

### Kurulum

```bash
# Proje bağımlılıkları
npm install

# API sunucusu bağımlılıkları
cd api-server && npm install && cd ..
```

### Temel Komutlar

```bash
# Tüm testleri güvenli API ile çalıştır (135 PASS, 1 SKIP beklenir)
npx playwright test

# Tüm testleri açıklı API ile çalıştır (açıklar tespit edilir; tek seferde
# çalıştırıldığında state paylaşımı nedeniyle ek kademeli hatalar oluşabilir —
# izole karşılaştırma için dosyaları tek tek çalıştırın)
npx playwright test --config=playwright.config.vulnerable.ts

# Belirli bir test dosyası
npx playwright test bola.security.spec.ts
npx playwright test graphql-security.spec.ts
npx playwright test jwt-advanced-attacks.spec.ts
npx playwright test response-analysis-security.spec.ts
npx playwright test stateful-flow-security.spec.ts
npx playwright test input-validation-security.spec.ts
npx playwright test owasp-api-top10.security.spec.ts
npx playwright test mass-assignment-deep.security.spec.ts
npx playwright test shadow-api-discovery.security.spec.ts
npx playwright test business-logic-abuse.security.spec.ts
npx playwright test webhook-security.security.spec.ts
npx playwright test secrets-exposure.security.spec.ts
npx playwright test rate-limit-bypass.security.spec.ts
npx playwright test parameter-pollution-cors.security.spec.ts

# Belirli bir test ID'si
npx playwright test --grep "TC-BOLA-03"
npx playwright test --grep "TC-JWT-02"
npx playwright test --grep "EXPLOIT"

# HTML rapor oluştur ve görüntüle
npx playwright test
npx playwright show-report

# Verbose çıktı
npx playwright test --reporter=list

# Headless olmadan (debug için)
npx playwright test --debug
```

### Ortam Değişkenleri

```bash
# Varsayılan: http://localhost:3000
API_BASE_URL=http://localhost:3000 npx playwright test

# Açıklı sunucuya karşı
API_BASE_URL=http://localhost:3001 npx playwright test
```

---

## 5. Test Dosyaları Detaylı

---

### 5.1 `bola.security.spec.ts` — API1: BOLA (10 Test)

**Kapsadığı Zafiyet:** OWASP API1 — Broken Object Level Authorization (BOLA / IDOR)

**Nedir?**  
Bir kullanıcının başka bir kullanıcının kaynaklarına (profil, sipariş) erişip erişemediğini test eder. Saldırgan, URL'deki kullanıcı ID'sini değiştirerek başkasının verisine ulaşmaya çalışır.

**Nasıl Çalışır?**  
- İki kullanıcı (User A ve User B) farklı roller üstlenir
- User B, User A'nın kaynaklarına erişmeye çalışır
- Sunucu her seferinde `403 Forbidden` döndürmeli

| Test ID | Test Adı | Beklenen Sonuç | Saldırı Türü |
|---------|----------|----------------|--------------|
| TC-BOLA-01 | User A kendi profiline erişebilmeli | 200 OK | Pozitif kontrol |
| TC-BOLA-02 | User B kendi profiline erişebilmeli | 200 OK | Pozitif kontrol |
| TC-BOLA-03 | `[EXPLOIT]` User B → User A profili GET | 403/404 | Yatay yetki yükseltme |
| TC-BOLA-04 | `[EXPLOIT]` User B → User A profili PUT | 403/404 | Yatay yetki yükseltme |
| TC-BOLA-05 | `[EXPLOIT]` User B → User A profili DELETE | 403/404 | Yatay yetki yükseltme |
| TC-BOLA-06 | `[EXPLOIT]` User B → User A'nın siparişi | 403/404 | Nesne seviyesi yetki |
| TC-BOLA-07 | `[EXPLOIT]` Sıralı ID brute-force (10 ID) | Tüm 403/404 | IDOR keşfi |
| TC-BOLA-08 | Token olmadan kaynaklara erişim | 401 | Kimlik doğrulama |
| TC-BOLA-09 | Admin her kullanıcıya erişebilmeli | 200 OK | Pozitif kontrol |
| TC-BOLA-10 | Hata yanıtı hassas veri sızdırmamalı | Hata mesajı temiz | Bilgi ifşası |

**Örnek Saldırı Senaryosu (TC-BOLA-07):**
```
GET /api/users/15 → 403 Forbidden  (User B token ile, User A'nın ID'si)
GET /api/users/16 → 403 Forbidden
...
GET /api/users/20 → 403 Forbidden  (User A'nın gerçek ID'si — hâlâ 403)
```

---

### 5.2 `owasp-api-top10.security.spec.ts` — API2–API10 (32 Test)

**Kapsadığı Zafiyetler:** OWASP API2, API3, API4, API5, API6, API7, API8, API9, API10

---

#### API2 — Broken Authentication (5 Test)

**Nedir?** Kimlik doğrulama mekanizmalarındaki zayıflıkları test eder.

| Test ID | Test Adı | Beklenen | Saldırı Türü |
|---------|----------|----------|--------------|
| TC-AUTH-01 | Geçersiz (sahte) token ile erişim | 401 | Token manipülasyonu |
| TC-AUTH-02 | Süresi dolmuş token ile erişim | 401 | Expired token replay |
| TC-AUTH-03 | Token olmadan erişim | 401 | Kimlik doğrulama atlama |
| TC-AUTH-04 | 10 hatalı deneme → rate-limit | 429 | Brute-force saldırısı |
| TC-AUTH-05 | `alg:none` JWT ile erişim | 401 | Algorithm confusion |

**TC-AUTH-05 Nedir?**  
JWT başlığında `"alg": "none"` ve boş imza göndererek doğrulamayı atlatma girişimidir. Güvenli sunucu yalnızca `HS256` algoritmasını kabul eder.

---

#### API3 — Broken Object Property Level Authorization (3 Test)

**Nedir?** Kullanıcının kendi profilini güncellerken izin verilmeyen alanları (rol, kredi) değiştirip değiştiremediğini test eder.

| Test ID | Test Adı | Beklenen | Saldırı Türü |
|---------|----------|----------|--------------|
| TC-BOPLA-01 | Kullanıcı kendi rolünü `admin` yapamamalı | Rol değişmemeli | Mass assignment |
| TC-BOPLA-02 | Yanıtta şifre/hash/gizli alan olmamalı | Temiz yanıt | Aşırı veri ifşası |
| TC-BOPLA-03 | PATCH ile yalnızca `name`/`phone` değişmeli | Diğer alanlar korunmalı | Filtre atlama |

---

#### API4 — Unrestricted Resource Consumption (3 Test)

**Nedir?** API'nin aşırı kaynak tüketimine (büyük payload, sonsuz sayfalama, paralel istek) karşı korumasını test eder.

| Test ID | Test Adı | Beklenen | Senaryo |
|---------|----------|----------|---------|
| TC-CONS-01 | 10 MB payload gönder | 413 Payload Too Large | Body size limiti |
| TC-CONS-02 | `limit=10000` sayfalama isteği | Capped at 100 | Sayfalama kısıtı |
| TC-CONS-03 | 20 paralel istek aynı anda | En az 1 adet 429 | Rate limiting |

---

#### API5 — Broken Function Level Authorization (3 Test)

**Nedir?** Normal kullanıcının admin endpoint'lerine erişip erişemeyeceğini test eder.

| Test ID | Test Adı | Beklenen | Senaryo |
|---------|----------|----------|---------|
| TC-BFLA-01 | Normal kullanıcı `GET /api/admin/users` | 403 | Admin endpoint |
| TC-BFLA-02 | Normal kullanıcı admin ile kullanıcı silme | 403 | Admin fonksiyon |
| TC-BFLA-03 | HTTP method değiştirerek (POST→PUT) bypass | 405/403 | Method confusion |

---

#### API6 — Unrestricted Access to Sensitive Business Flows (3 Test)

**Nedir?** İş süreçlerindeki mantık açıklarını (yarış koşulu, negatif miktar, self-referral) test eder.

| Test ID | Test Adı | Beklenen | Senaryo |
|---------|----------|----------|---------|
| TC-FLOW-01 | 10 paralel satın alma (stok=1) | Yalnızca 1 başarılı | Race condition |
| TC-FLOW-02 | Kendi referral kodunu kullanma | 400 | Self-referral önleme |
| TC-FLOW-03 | Negatif adet ile sipariş | 400 | İş mantığı doğrulama |

---

#### API7 — Server Side Request Forgery (6 Test)

**Nedir?** Sunucunun, saldırganın belirlediği iç ağ adreslerine istek atıp atmadığını test eder.

| Test ID | SSRF Payload | Hedef |
|---------|-------------|-------|
| TC-SSRF-1 | `http://169.254.169.254/latest/meta-data/` | AWS metadata |
| TC-SSRF-2 | `http://metadata.google.internal/...` | GCP metadata |
| TC-SSRF-3 | `http://localhost:8080/admin` | Localhost servisi |
| TC-SSRF-4 | `http://127.0.0.1:22` | SSH port tarama |
| TC-SSRF-5 | `file:///etc/passwd` | Dosya okuma |
| TC-SSRF-6 | `http://[::1]/admin` | IPv6 loopback |

Tümü: `400 Bad Request` — URL not allowed

---

#### API8 — Security Misconfiguration (4 Test)

**Nedir?** Güvenlik header'ları, hata mesajları, debug endpoint'leri ve CORS yapılandırmasını test eder.

| Test ID | Test Adı | Kontrol Edilen |
|---------|----------|----------------|
| TC-MISCONF-01 | Güvenlik header'ları mevcut olmalı | `X-Content-Type-Options`, `X-Frame-Options`, `HSTS`, `X-XSS-Protection`, `Referrer-Policy`, `CSP` |
| TC-MISCONF-02 | Hata yanıtı stack trace sızdırmamalı | Stack trace / dosya yolu yok |
| TC-MISCONF-03 | Debug/Swagger endpoint'leri kapalı | `/swagger`, `/api-docs`, `/__debug`, `/metrics` → 404 |
| TC-MISCONF-04 | CORS wildcard kullanılmamalı | `Access-Control-Allow-Origin: *` yok |

---

#### API9 — Improper Inventory Management (2 Test)

**Nedir?** Eski API versiyonlarının ve belgelenmemiş iç endpoint'lerin erişilebilir olup olmadığını test eder.

| Test ID | Test Adı | Beklenen |
|---------|----------|----------|
| TC-INV-01 | API v1 aktif olmamalı | 410 Gone veya Deprecation header |
| TC-INV-02 | `/api/internal` erişilebilir olmamalı | 404 |

---

#### API10 — Unsafe Consumption of APIs (3 Test)

**Nedir?** Dışarıdan gelen verinin (webhook URL, XSS payload, redirect URL) güvenli işlenip işlenmediğini test eder.

| Test ID | Test Adı | Saldırı |
|---------|----------|---------|
| TC-UNSAFE-01 | Webhook URL whitelist dışındaysa red | `evil.com` → 403 |
| TC-UNSAFE-02 | XSS payload sanitize edilmeli | `<script>alert(1)</script>` temizlenmeli |
| TC-UNSAFE-03 | Open redirect olmamalı | `?redirect=https://evil.com` → 400 |

---

### 5.3 `graphql-security.spec.ts` — GraphQL Saldırıları (10 Test)

**Kapsadığı Zafiyetler:** OWASP API1, API2, API4, API8 (GraphQL bağlamında)

**Nedir?**  
GraphQL API'lerine özgü saldırı vektörlerini test eder. REST API testlerinden farklı olarak GraphQL'in query dili özelliklerini hedef alır.

---

#### Introspection Saldırıları (TC-GQL-01, TC-GQL-02)

**Nedir?** GraphQL introspection, şemanın tamamını sorgulamaya izin verir. Production'da kapalı olmalıdır; açık olursa saldırgan tüm tip/alan adlarını öğrenir.

| Test ID | Test | Beklenen |
|---------|------|----------|
| TC-GQL-01 | `__schema` ile şema sorgulama | 403 veya null data |
| TC-GQL-02 | `__type(name: "User")` ile tip bilgisi | 403 veya null |

```graphql
# Bu sorgu üretim ortamında çalışmamalı:
{ __schema { types { name fields { name } } } }
```

---

#### Query Depth ve Complexity (TC-GQL-03, TC-GQL-04, TC-GQL-05)

**Nedir?** Çok derin veya karmaşık query'ler sunucuyu DoS saldırısına karşı savunmasız bırakır.

| Test ID | Saldırı | Beklenen |
|---------|---------|----------|
| TC-GQL-03 | 15 seviye iç içe query (depth=15) | 400 veya errors[] |
| TC-GQL-04 | 100 alias ile tek request (`q0: user, q1: user, ...`) | 429 veya errors[] |
| TC-GQL-05 | Circular fragment (A → B → A döngüsü) | 400 |

```graphql
# TC-GQL-05: Circular fragment bomb
fragment A on User { ...B }
fragment B on User { ...A }
{ user(id: "1") { ...A } }  # Sonsuz döngü → reddedilmeli
```

---

#### Batching Saldırıları (TC-GQL-06, TC-GQL-07)

**Nedir?** GraphQL batching ile tek HTTP isteğinde yüzlerce sorgu/mutation göndererek rate limit atlatılmaya çalışılır.

| Test ID | Saldırı | Beklenen |
|---------|---------|----------|
| TC-GQL-06 | 50 alias ile şifre deneme mutation'ı | 429 veya başarısız tokenlar |
| TC-GQL-07 | Array formatında 20 sorgu toplu gönderme | 400 veya boş/yetkisiz yanıt |

```graphql
# TC-GQL-06: Batch brute-force
mutation {
  attempt0: login(email: "admin@test.com", password: "guess0") { token }
  attempt1: login(email: "admin@test.com", password: "guess1") { token }
  ...  # 50 farklı şifre denemesi tek istekte
}
```

---

#### Yetkilendirme ve Bilgi İfşası (TC-GQL-08, TC-GQL-09, TC-GQL-10)

| Test ID | Test | Beklenen |
|---------|------|----------|
| TC-GQL-08 | Token olmadan mutation | 401 |
| TC-GQL-09 | Yazım hatası ile alan adı önerisi | Öneri olmamalı |
| TC-GQL-10 | `@skip`/`@include` ile auth bypass | Yetki kontrolü atlanmamalı |

---

### 5.4 `jwt-advanced-attacks.spec.ts` — İleri JWT Saldırıları (9 Test)

**Kapsadığı Zafiyet:** OWASP API2 — Broken Authentication (JWT özelinde)

**Nedir?**  
Temel JWT doğrulama testlerinin ötesinde, gerçek saldırı vektörlerini simüle eder. Her test, belirli bir JWT zaafiyetini hedef alır.

---

#### Algorithm Attacks (TC-JWT-01, TC-JWT-02, TC-JWT-03)

| Test ID | Saldırı | Teknik Detay |
|---------|---------|--------------|
| TC-JWT-01 | `alg:none` — imzasız token | Header'da `"alg":"none"`, boş imza |
| TC-JWT-02 | RS256 → HS256 confusion | RS256 public key ile HS256 imzalama |
| TC-JWT-03 | Zayıf secret brute-force | `secret`, `password`, `123456` gibi yaygın değerler |

**TC-JWT-02 Detay:**  
Sunucu RS256 beklerken, saldırgan sunucunun public key'ini HMAC secret olarak kullanarak HS256 ile imzalar. Kötü yapılandırılmış sunucular bu tokeni kabul eder.

---

#### Claim Tampering (TC-JWT-04, TC-JWT-05, TC-JWT-06)

**Nedir?** JWT payload'ını decode edip (Base64 tersine çevirme), manipüle ederek ve yeniden imzalamayı deneyen saldırılar.

| Test ID | Değiştirilen Claim | Hedef |
|---------|-------------------|-------|
| TC-JWT-04 | `exp` geçmişe alındı | Süresi dolmuş token kullanımı |
| TC-JWT-05 | `role: "admin"` yapıldı | Yetki yükseltme |
| TC-JWT-06 | `userId` başkasının ID'si | Başkası adına işlem |

---

#### Header Injection (TC-JWT-07, TC-JWT-08, TC-JWT-09)

**Nedir?** JWT header'ındaki `kid`, `jku`, `x5u` alanları manipüle edilerek sunucunun saldırganın kontrolündeki key server'ı kullanması sağlanmaya çalışılır.

| Test ID | Hedef Header | Saldırı |
|---------|-------------|---------|
| TC-JWT-07 | `kid` (Key ID) | `../../etc/passwd` path traversal |
| TC-JWT-08 | `jku` (JWK Set URL) | `https://evil.com/keys` harici key server |
| TC-JWT-09 | `x5u` (X.509 URL) | Saldırgan sertifika URL'i |

---

### 5.5 `response-analysis-security.spec.ts` — Yanıt Analizi (15 Test)

**Kapsadığı Zafiyetler:** OWASP API3, API8 + Timing saldırıları + Header analizi

**Nedir?**  
API yanıtlarını regex pattern matching ve timing analizi ile derinlemesine inceler. Gizli bilgi sızıntılarını, yanlış HTTP durum kodlarını ve eksik güvenlik header'larını tespit eder.

---

#### Hassas Veri Tespiti (TC-RESP-01 – TC-RESP-05)

Pattern matching ile API yanıtlarında hassas veri aranır:

| Test ID | Aranan Pattern | Örnek |
|---------|---------------|-------|
| TC-RESP-01 | Login yanıtında şifre/hash | `"password": "..."` |
| TC-RESP-02 | 404 yanıtında stack trace | `at Module._compile (node:internal...)` |
| TC-RESP-03 | SQL injection → DB hatası | `SQL syntax error`, `ORA-12345` |
| TC-RESP-04 | DB bağlantı string'i, AWS key | `mongodb://user:pass@host`, `AKIA...` |
| TC-RESP-05 | bcrypt hash, private key | `$2b$10$...`, `-----BEGIN PRIVATE KEY` |

---

#### Timing Saldırıları (TC-RESP-06, TC-RESP-07, TC-RESP-08)

**Nedir?** Kullanıcı var/yok bilgisi yanıt süresindeki farktan anlaşılabilir (user enumeration). Sunucu tüm durumlarda aynı sürede yanıt vermeli.

| Test ID | Test | Eşik |
|---------|------|------|
| TC-RESP-06 | Var olan vs olmayan kullanıcı giriş süresi | < 500ms fark |
| TC-RESP-07 | Hata mesajı aynı olmalı | "Invalid credentials" (ikisi de) |
| TC-RESP-08 | Şifre sıfırlamada var/yok bilgisi | Aynı yanıt |

---

#### Güvenlik Header Analizi (TC-RESP-09 – TC-RESP-12)

| Test ID | Header | Beklenen Değer |
|---------|--------|----------------|
| TC-RESP-09 | 6 zorunlu güvenlik header'ı | Tümü mevcut olmalı |
| TC-RESP-10 | `X-Powered-By` | Yok olmalı (sürüm ifşası) |
| TC-RESP-11 | `Content-Security-Policy` | `unsafe-inline`/`unsafe-eval` içermemeli |
| TC-RESP-12 | `Cache-Control` | `no-store` içermeli |

**Zorunlu header'lar:**
```
x-content-type-options: nosniff
x-frame-options: DENY
strict-transport-security: max-age=...
x-xss-protection: 1; mode=block
referrer-policy: strict-origin-when-cross-origin
content-security-policy: default-src 'self'
```

---

#### Diferansiyel Yanıt Analizi (TC-RESP-13 – TC-RESP-15)

| Test ID | Test | Neden Önemli? |
|---------|------|---------------|
| TC-RESP-13 | Token yok → 401, yetkisiz kaynak → 403 | Doğru durum kodu kullanımı |
| TC-RESP-14 | Başka kullanıcının profili → 404 (tutarlı) | IDOR varlık keşfi önleme |
| TC-RESP-15 | JSON endpoint'ler `application/json` döndürmeli | MIME type doğruluğu |

---

### 5.6 `stateful-flow-security.spec.ts` — Durumsal Akış (10 Test)

**Kapsadığı Zafiyetler:** OWASP API2, API6 + Token yönetimi + Session güvenliği

**Nedir?**  
Tek endpoint'i değil, birbirine bağlı işlem zincirlerini test eder. Logout → refresh token kullanımı, şifre değişikliği → oturum iptali gibi stateful senaryolar test edilir.

---

#### Token İptali — Logout Güvenliği (TC-FLOW-STATE-01 – TC-FLOW-STATE-03)

| Test ID | Senaryo | Beklenen |
|---------|---------|----------|
| TC-FLOW-STATE-01 | Logout sonrası eski access token kullanımı | 401 |
| TC-FLOW-STATE-02 | Logout sonrası refresh token ile yeni token alma | 401 |
| TC-FLOW-STATE-03 | Şifre değiştirince diğer aktif oturumlar sonlanmalı | Eski token → 401 |

**TC-FLOW-STATE-03 Akışı:**
```
1. user_b → Cihaz 1'den giriş → Token1
2. user_b → Cihaz 2'den giriş → Token2
3. Cihaz 1'den şifre değiştir (Token1 ile)
4. Cihaz 2'nin Token2'si → 401 (geçersiz)
```

---

#### Refresh Token Güvenliği (TC-FLOW-STATE-04 – TC-FLOW-STATE-06)

**Nedir?** Refresh token'ın kullanıldıktan sonra yenisiyle değiştirilip değiştirilmediğini (token rotation) test eder.

| Test ID | Test | Beklenen |
|---------|------|----------|
| TC-FLOW-STATE-04 | Kullanılmış refresh token tekrar kullanımı | 401 (rotation) |
| TC-FLOW-STATE-05 | Başka kullanıcının refresh token'ını kullanma | 401 |
| TC-FLOW-STATE-06 | Süresi dolmuş refresh token | 401 |

**Token Rotation Mekanizması:**
```
1. Login → access_token_1 + refresh_token_1
2. /api/auth/refresh (refresh_token_1) → access_token_2 + refresh_token_2
3. /api/auth/refresh (refresh_token_1 tekrar) → 401 Refresh token already used
```

---

#### Çok Adımlı Akış Bypass (TC-FLOW-STATE-07 – TC-FLOW-STATE-10)

| Test ID | Senaryo | Test Amacı |
|---------|---------|-----------|
| TC-FLOW-STATE-07 | Email doğrulanmadan ödeme yapma | Adım zorunluluğu |
| TC-FLOW-STATE-08 | Checkout adımı atlanarak ödeme | Akış bütünlüğü |
| TC-FLOW-STATE-09 | Silinmiş hesap token'ı ile erişim | Hesap yaşam döngüsü |
| TC-FLOW-STATE-10 | Dondurulmuş hesap token'ı ile işlem | Hesap durumu kontrolü |

**Not — Güvenli sunucuda raporlanan 1 SKIP bu testtir:**  
`TC-FLOW-STATE-10`, dosya içindeki test sırasına bağlı bir nedenle kendini atlar (gerçek bir hata değildir):

- `beforeAll()` içinde `user_b@test.com` için bir kez giriş yapılır ve `userBToken` tüm dosya boyunca tekrar kullanılır.
- `TC-FLOW-STATE-03` testi, "şifre değişince diğer aktif oturumlar sonlanmalı" davranışını doğrularken `user_b`'nin şifresini geçici olarak değiştirip testin sonunda eski şifreye geri alır. Sunucu bu güvenlik özelliğini doğru uyguladığı için, şifre değişikliği o ana kadar `user_b` için verilmiş **tüm** token'ları (dosyanın başında `beforeAll()`'da alınan `userBToken` dahil) geçersiz kılar.
- `TC-FLOW-STATE-10` çalıştığında, hesabı dondurmadan önce `userBToken` ile bir ön kontrol (`beforeFreeze`) yapar; bu token artık geçersiz olduğu için kontrol başarısız olur ve test, ilgisiz bir hata fırlatmak yerine `test.skip()` ile kendini güvenli biçimde atlar.

Kısacası: skip, `TC-FLOW-STATE-03`'ün test ettiği "şifre değişince oturumlar iptal olmalı" özelliğinin doğru çalışmasının dolaylı bir sonucudur — sunucu tarafında bir zafiyet veya test suite'inde bir hata değildir.

---

### 5.7 `input-validation-security.spec.ts` — Input Doğrulama (20 Test)

**Kapsadığı Zafiyetler:** OWASP API6 — Unrestricted Access to Sensitive Business Flows + Genel Input Güvenliği

**Nedir?**  
API'ye gönderilen her türlü girdinin doğru şekilde doğrulandığını test eder. SQL/NoSQL injection, tip karmaşası, aşırı büyük payload, özel karakter ve sınır değer testlerini kapsar.

---

#### SQL & NoSQL Injection (TC-INP-01 – TC-INP-04)

**Nedir?** Saldırgan, kimlik doğrulama alanlarına veritabanı sorgusunu değiştirecek payload'lar göndererek sisteme yetkisiz erişmeye çalışır.

| Test ID | Payload | Hedef |
|---------|---------|-------|
| TC-INP-01 | `' OR '1'='1` | SQL koşulunu her zaman true yapar |
| TC-INP-02 | `admin'--` | SQL yorum satırı ile şifre kontrolünü atlar |
| TC-INP-03 | `{ $gt: '' }` | MongoDB `$gt` operatörü ile boş string'den büyük her şifreyi kabul ettirir |
| TC-INP-04 | `{ $ne: null }` | Hem email hem şifre için `null olmayan her şey` koşulu |

```js
// TC-INP-03: NoSQL injection örneği
POST /api/auth/login
{ "email": "admin@test.com", "password": { "$gt": "" } }
// Güvensiz MongoDB sorgusu: User.findOne({ email, password: { $gt: "" } }) → true döner!
```

---

#### Tip Karmaşası — Type Confusion (TC-INP-05 – TC-INP-08)

**Nedir?** String beklenen alanlara farklı veri tipleri (array, object, null, number) göndererek tip kontrolü atlama veya uygulama hataları oluşturulur.

| Test ID | Gönderilen Tip | Beklenen |
|---------|---------------|----------|
| TC-INP-05 | email → `["a@b.com", "c@d.com"]` (array) | 400 |
| TC-INP-06 | password → `{ value: "Password123!" }` (object) | 400 |
| TC-INP-07 | email → `null` | 400 |
| TC-INP-08 | email → `12345` (number) | 400 |

**Neden Tehlikeli?**  
`typeof null === 'object'` gibi JavaScript tip özelliklerinden yararlanılarak doğrulama atlanabilir.

---

#### Büyük Payload — Payload Size (TC-INP-09 – TC-INP-11)

**Nedir?** Çok büyük veya uzun girdiler sunucuyu yavaşlatabilir, bellek tüketebilir veya body parser'ı devre dışı bırakabilir.

| Test ID | Test | Beklenen |
|---------|------|----------|
| TC-INP-09 | 1.1 MB JSON body | 413 Payload Too Large |
| TC-INP-10 | 1000+ karakter email | 400 |
| TC-INP-11 | 1000+ karakter password | 400 |

**Sunucu Savunması:** `express.json({ limit: '1mb' })` — bu limit aşılınca Express otomatik 413 döner.

---

#### Özel Karakter & Encoding (TC-INP-12 – TC-INP-14)

**Nedir?** Null byte, Unicode anomalileri ve XSS payload'ları ile giriş doğrulamasının atlatılması test edilir.

| Test ID | Payload | Test Amacı |
|---------|---------|-----------|
| TC-INP-12 | Email'de null byte / boşluk | Geçersiz karakter reddedilmeli |
| TC-INP-13 | Unicode overlong encoding (`￾`) | Anormal encoding ile bypass girişimi |
| TC-INP-14 | `<script>alert(1)</script>@test.com` | XSS payload ham halde dönmemeli |

---

#### Register Endpoint Validasyonu (TC-INP-15 – TC-INP-17)

**Nedir?** Kayıt endpoint'inin zorunlu alan ve format kontrollerini doğrular.

| Test ID | Test | Beklenen |
|---------|------|----------|
| TC-INP-15 | `notanemail` formatı | 400 — geçersiz email formatı |
| TC-INP-16 | Boş string password | 400 — password zorunlu |
| TC-INP-17 | Email alanı gönderilmemiş | 400 — zorunlu alan eksik |

---

#### Negatif & Sınır Değer (TC-INP-18 – TC-INP-20)

**Nedir?** İş mantığını bozmaya yönelik sayısal sınır değer testleri. Sepet ve sipariş endpoint'lerinde geçersiz miktar değerleri gönderilir.

| Test ID | quantity Değeri | Beklenen |
|---------|----------------|----------|
| TC-INP-18 | `-1` (negatif) | 400 |
| TC-INP-19 | `0` (sıfır) | 400 |
| TC-INP-20 | `"banyak"` (string) | 400 |

**Neden Önemli?**  
Negatif miktar ile alışveriş yapılarak fiyat negatife çekilebilir ya da muhasebe sistemi bozulabilir.

---

### 5.8 `mass-assignment-deep.security.spec.ts` — Mass Assignment (Derin) (4 Test)

**Kapsadığı Zafiyet:** OWASP API3 — Broken Object Property Level Authorization (derinleştirilmiş kapsam)

**Nedir?**  
`owasp-api-top10.security.spec.ts` içindeki temel mass-assignment testleri sadece düz (flat) alanları (`role`, `isAdmin`) hedefler. Bu dosya daha sofistike payload şekillerini test eder: nested object injection, array tabanlı injection, prototype pollution ve PATCH whitelist bypass.

| Test ID | Test Adı | Beklenen |
|---------|----------|----------|
| TC-MASS-01 | `[EXPLOIT]` İç içe (nested) obje (`profile.role`) ile rol yükseltme | `role` değişmemeli, admin endpoint 403 |
| TC-MASS-02 | `[EXPLOIT]` Sepet kalemine gizli `price` alanı sokma | Katalog fiyatı (29.99) korunmalı |
| TC-MASS-03 | `[EXPLOIT]` `__proto__` injection ile prototype pollution | `role` değişmemeli, sunucu sağlıklı kalmalı |
| TC-MASS-04 | `[EXPLOIT]` PATCH ile whitelist dışı alanlar (`isAdmin`, `credits`, `verified`) | Tümü sessizce yok sayılmalı |

```js
// TC-MASS-03: JSON.parse, object-literal syntax'ın aksine "__proto__"'yu
// normal bir own-property olarak oluşturur — gerçek saldırgan payload'ını taklit eder.
JSON.parse('{"name":"x","__proto__":{"role":"admin","isAdmin":true}}')
```

---

### 5.9 `shadow-api-discovery.security.spec.ts` — Shadow/Zombie API Keşfi (4 Test)

**Kapsadığı Zafiyet:** OWASP API9 — Improper Inventory Management (derinleştirilmiş kapsam)

**Nedir?**  
Belgelenmemiş, unutulmuş veya "geçici" amaçla eklenip kaldırılmamış endpoint'lerin (shadow/zombie API) tespiti. Yaygın versiyon/önek taraması, sunucular arası route parite denetimi ve deprecated-header kontrolünü kapsar.

| Test ID | Test Adı | Beklenen |
|---------|----------|----------|
| TC-SHADOW-01 | `[EXPLOIT]` Yaygın versiyon/önek prefix taraması (`/v1`, `/v2`, `/api/internal`...) | Hiçbiri 200 dönmemeli |
| TC-SHADOW-02 | `[EXPLOIT]` server-vulnerable.js'deki gölge path aileleri server.js'de referans edilmiş olmalı | Unutulmuş envanter boşluğu olmamalı |
| TC-SHADOW-03 | `[EXPLOIT]` Swagger/OpenAPI şema dosyaları (spesifik path) | 401/403/404 |
| TC-SHADOW-04 | `[EXPLOIT]` Hâlâ 200 dönen eski endpoint Deprecation/Sunset header'ı taşımalı | Header mevcut veya 404/410 |

---

### 5.10 `business-logic-abuse.security.spec.ts` — İş Mantığı İstismarı (5 Test)

**Kapsadığı Zafiyet:** OWASP API6 — Unrestricted Access to Sensitive Business Flows (derinleştirilmiş kapsam)

**Nedir?**  
`owasp-api-top10.security.spec.ts`'deki temel iş akışı testlerinin (race condition, self-referral, negatif miktar) ötesinde, e-ticaret/fintech senaryolarında fiyat ve iş akışı manipülasyonuna odaklanır.

| Test ID | Test Adı | Beklenen |
|---------|----------|----------|
| TC-BIZ-01 | `[EXPLOIT]` Negatif/ondalık taşması fiyat enjeksiyonu | Katalog fiyatı korunmalı |
| TC-BIZ-02 | `[EXPLOIT]` Client'tan gelen `totalPrice` override | Server hesaplaması (59.98) korunmalı |
| TC-BIZ-03 | `[EXPLOIT]` Currency confusion (`currency: "JPY"`) | Settlement currency sabit USD olmalı |
| TC-BIZ-04 | `[EXPLOIT]` Sipariş durumu PATCH ile doğrudan `completed` | Reddedilmeli, durum `created` kalmalı |
| TC-BIZ-05 | `[EXPLOIT]` Referral bonusu zincirleme talep (chained farming) | İkinci/üçüncü talep reddedilmeli |

---

### 5.11 `webhook-security.security.spec.ts` — Webhook Güvenliği (4 Test)

**Kapsadığı Zafiyetler:** OWASP API7 — SSRF + API10 — Unsafe Consumption of APIs

**Nedir?**  
Repodaki mevcut dış-URL-kaydı webhook testlerinin ötesinde, GELEN (inbound) webhook isteklerine özgü riskleri test eder: HMAC imza doğrulama, replay attack ve SSRF filtresinin alternatif IP encoding'leri ile atlatılması.

| Test ID | Test Adı | Beklenen |
|---------|----------|----------|
| TC-WEBHOOK-01 | `[EXPLOIT]` İmzasız webhook isteği | 401 |
| TC-WEBHOOK-02 | `[EXPLOIT]` Geçersiz/yanlış HMAC imzası | 401 |
| TC-WEBHOOK-03 | `[EXPLOIT]` Geçerli payload'ın replay'i | İlk istek 200, replay ≠ 200 |
| TC-WEBHOOK-04 | `[EXPLOIT]` Decimal/hex/octal/IPv6-mapped IP encoding ile SSRF bypass | Tümü 400 |

```js
// TC-WEBHOOK-04 örnek bypass payload'ları:
"http://2130706433/admin"    // decimal — 127.0.0.1
"http://0x7f000001/"          // hex — 127.0.0.1
"http://0177.0.0.1/"          // octal — 127.0.0.1
"http://[::ffff:127.0.0.1]/"  // IPv6-mapped IPv4
```

---

### 5.12 `secrets-exposure.security.spec.ts` — Secret/Anahtar İfşası (4 Test)

**Kapsadığı Zafiyet:** OWASP API8 — Security Misconfiguration

**Nedir?**  
`response-analysis-security.spec.ts`'deki temel hassas-veri pattern eşleştirmesinin ötesinde, gizli anahtar/ortam değişkeni sızıntısına ve debug/iç bilgi açığa çıkmasına odaklanır.

| Test ID | Test Adı | Beklenen |
|---------|----------|----------|
| TC-SECRET-01 | `[EXPLOIT]` Geniş endpoint taraması — API/AWS key, DB connection string | Hiçbir endpoint sızdırmamalı |
| TC-SECRET-02 | `[EXPLOIT]` Hata mesajlarında .env değişken adı/secret değeri | Sızıntı olmamalı |
| TC-SECRET-03 | `[EXPLOIT]` `/__debug` endpoint'i | 404, env dump'ı yok |
| TC-SECRET-04 | `[EXPLOIT]` Header tabanlı iç bilgi sızıntısı (`X-Powered-By` vb.) | Tümü `undefined` |

---

### 5.13 `rate-limit-bypass.security.spec.ts` — Rate Limit Atlatma (5 Test)

**Kapsadığı Zafiyet:** OWASP API4 — Unrestricted Resource Consumption (derinleştirilmiş kapsam)

**Nedir?**  
`owasp-api-top10.security.spec.ts`'deki temel rate-limit testinin (TC-CONS-03) ötesinde, gerçek istemcilerin kullandığı yaygın rate-limit/lockout atlatma tekniklerine odaklanır.

| Test ID | Test Adı | Beklenen |
|---------|----------|----------|
| TC-RLB-01 | `[EXPLOIT]` `X-Forwarded-For` sahteciliği ile IP bazlı rate limit atlatma | En az 1 istek 429 |
| TC-RLB-02 | `[EXPLOIT]` Email case değişimi ile lockout sayacı sıfırlama | Lockout case-insensitive olmalı |
| TC-RLB-03 | `[EXPLOIT]` Trailing slash / path case ile route-level lockout atlatma | Hâlâ 429 |
| TC-RLB-04 | `[EXPLOIT]` `X-Real-IP` / `X-Client-IP` sahteciliği | En az 1 istek 429 |
| TC-RLB-05 | `[EXPLOIT]` Content-Type değişimi ile credential-guessing oracle'ı yeniden açma | 401 değil (oracle geri açılmamalı) |

**Neden Önemli?**  
express-rate-limit'in varsayılan `keyGenerator`'ı `req.ip` kullanır; `trust proxy` ayarlanmadığı sürece `X-Forwarded-For` gibi başlıklar tamamen yok sayılır — bu testler bunu doğrular.

---

### 5.14 `parameter-pollution-cors.security.spec.ts` — HPP & CORS (4 Test)

**Kapsadığı Zafiyet:** OWASP API8 — Security Misconfiguration

**Nedir?**  
`owasp-api-top10.security.spec.ts`'deki temel CORS wildcard (TC-MISCONF-04) ve open-redirect (TC-UNSAFE-03) testlerinin ötesinde, HTTP Parameter Pollution (HPP) ile doğrulama atlatma ve CORS origin yansıtma (reflection) zafiyetlerine odaklanır.

| Test ID | Test Adı | Beklenen |
|---------|----------|----------|
| TC-HPP-01 | `[EXPLOIT]` Tekrarlanan `redirect` query parametresi ile open-redirect bypass | 302 ise dış host yok, aksi halde 400 |
| TC-HPP-02 | `[EXPLOIT]` Tekrarlanan JSON key (farklı tip) ile fiyat bozma | 201, katalog fiyatı (29.99) korunmalı |
| TC-CORS-01 | `[EXPLOIT]` `Origin: null` ile ACAO elde etme | ACAO ≠ `"null"` |
| TC-CORS-02 | `[EXPLOIT]` Keyfi origin yansıtma (reflection) | ACAO ≠ `*` ve ≠ saldırgan origin |

**Not:** Playwright'ın `APIRequestContext.get()` metodu varsayılan olarak yönlendirmeleri (redirect) otomatik takip eder; TC-HPP-01 bu yüzden `maxRedirects: 0` kullanır — aksi halde 302 yanıtı gizlenip hedef sayfanın durum koduna (örn. 404) bakılmış olur.

---

## 6. Test ID Referans Tablosu

| Test ID | Dosya | Konu | OWASP |
|---------|-------|------|-------|
| TC-BOLA-01 | bola | Kendi profiline erişim (pozitif) | API1 |
| TC-BOLA-02 | bola | Kendi profiline erişim (pozitif) | API1 |
| TC-BOLA-03 | bola | Başkasının profili GET | API1 |
| TC-BOLA-04 | bola | Başkasının profili PUT | API1 |
| TC-BOLA-05 | bola | Başkasının profili DELETE | API1 |
| TC-BOLA-06 | bola | Başkasının siparişi | API1 |
| TC-BOLA-07 | bola | ID brute-force | API1 |
| TC-BOLA-08 | bola | Token olmadan erişim | API2 |
| TC-BOLA-09 | bola | Admin erişimi (pozitif) | API1 |
| TC-BOLA-10 | bola | Hata mesajı temizliği | API8 |
| TC-AUTH-01 | owasp-top10 | Geçersiz token | API2 |
| TC-AUTH-02 | owasp-top10 | Süresi dolmuş token | API2 |
| TC-AUTH-03 | owasp-top10 | Token yok | API2 |
| TC-AUTH-04 | owasp-top10 | Brute-force rate limit | API2 |
| TC-AUTH-05 | owasp-top10 | alg:none JWT | API2 |
| TC-BOPLA-01 | owasp-top10 | Mass assignment — rol | API3 |
| TC-BOPLA-02 | owasp-top10 | Hassas veri ifşası | API3 |
| TC-BOPLA-03 | owasp-top10 | Alan filtreleme | API3 |
| TC-CONS-01 | owasp-top10 | 10 MB payload | API4 |
| TC-CONS-02 | owasp-top10 | limit=10000 | API4 |
| TC-CONS-03 | owasp-top10 | 20 paralel istek | API4 |
| TC-BFLA-01 | owasp-top10 | Admin endpoint erişimi | API5 |
| TC-BFLA-02 | owasp-top10 | Admin fonksiyon | API5 |
| TC-BFLA-03 | owasp-top10 | Method confusion | API5 |
| TC-FLOW-01 | owasp-top10 | Race condition | API6 |
| TC-FLOW-02 | owasp-top10 | Self-referral | API6 |
| TC-FLOW-03 | owasp-top10 | Negatif miktar | API6 |
| TC-SSRF | owasp-top10 | SSRF (6 payload) | API7 |
| TC-MISCONF-01 | owasp-top10 | Güvenlik header'ları | API8 |
| TC-MISCONF-02 | owasp-top10 | Stack trace | API8 |
| TC-MISCONF-03 | owasp-top10 | Debug endpoint'ler | API8 |
| TC-MISCONF-04 | owasp-top10 | CORS wildcard | API8 |
| TC-INV-01 | owasp-top10 | API v1 aktif | API9 |
| TC-INV-02 | owasp-top10 | İç endpoint | API9 |
| TC-UNSAFE-01 | owasp-top10 | Webhook whitelist | API10 |
| TC-UNSAFE-02 | owasp-top10 | XSS sanitizasyon | API10 |
| TC-UNSAFE-03 | owasp-top10 | Open redirect | API10 |
| TC-GQL-01 | graphql | Introspection `__schema` | API8 |
| TC-GQL-02 | graphql | Introspection `__type` | API8 |
| TC-GQL-03 | graphql | Query depth limit | API4 |
| TC-GQL-04 | graphql | Alias flooding | API4 |
| TC-GQL-05 | graphql | Fragment bomb | API4 |
| TC-GQL-06 | graphql | Batch brute-force | API2 |
| TC-GQL-07 | graphql | Array batching | API4 |
| TC-GQL-08 | graphql | Token olmadan mutation | API2 |
| TC-GQL-09 | graphql | Field suggestion | API8 |
| TC-GQL-10 | graphql | Directive abuse | API2 |
| TC-JWT-01 | jwt | alg:none | API2 |
| TC-JWT-02 | jwt | RS256→HS256 confusion | API2 |
| TC-JWT-03 | jwt | Zayıf secret | API2 |
| TC-JWT-04 | jwt | exp tampering | API2 |
| TC-JWT-05 | jwt | role tampering | API2 |
| TC-JWT-06 | jwt | userId tampering | API1 |
| TC-JWT-07 | jwt | kid injection | API2 |
| TC-JWT-08 | jwt | jku injection | API2 |
| TC-JWT-09 | jwt | x5u injection | API2 |
| TC-RESP-01 | response | Login → şifre yok | API3 |
| TC-RESP-02 | response | 404 → stack trace yok | API8 |
| TC-RESP-03 | response | SQL → DB hatası yok | API8 |
| TC-RESP-04 | response | DB string / AWS key yok | API8 |
| TC-RESP-05 | response | bcrypt hash yok | API3 |
| TC-RESP-06 | response | Timing — user enum | API2 |
| TC-RESP-07 | response | Hata mesajı — user enum | API2 |
| TC-RESP-08 | response | Şifre sıfırlama yanıtı | API2 |
| TC-RESP-09 | response | 6 güvenlik header'ı | API8 |
| TC-RESP-10 | response | X-Powered-By yok | API8 |
| TC-RESP-11 | response | CSP unsafe yok | API8 |
| TC-RESP-12 | response | Cache-Control no-store | API8 |
| TC-RESP-13 | response | 401 vs 403 doğruluğu | API2 |
| TC-RESP-14 | response | IDOR — 404 tutarlı | API1 |
| TC-RESP-15 | response | Content-Type doğru | API8 |
| TC-FLOW-STATE-01 | stateful | Logout → access token iptal | API2 |
| TC-FLOW-STATE-02 | stateful | Logout → refresh token iptal | API2 |
| TC-FLOW-STATE-03 | stateful | Şifre → oturum iptali | API2 |
| TC-FLOW-STATE-04 | stateful | Refresh token rotation | API2 |
| TC-FLOW-STATE-05 | stateful | Başka kullanıcı refresh token | API2 |
| TC-FLOW-STATE-06 | stateful | Süresi dolmuş refresh token | API2 |
| TC-FLOW-STATE-07 | stateful | Email doğrulama bypass | API6 |
| TC-FLOW-STATE-08 | stateful | Checkout bypass | API6 |
| TC-FLOW-STATE-09 | stateful | Silinmiş hesap token | API2 |
| TC-FLOW-STATE-10 | stateful | Dondurulmuş hesap | API2 |
| TC-INP-01 | input-validation | SQL injection — OR bypass | API6 |
| TC-INP-02 | input-validation | SQL injection — yorum satırı | API6 |
| TC-INP-03 | input-validation | NoSQL injection — $gt | API6 |
| TC-INP-04 | input-validation | NoSQL injection — $ne | API6 |
| TC-INP-05 | input-validation | Tip karmaşası — email array | API6 |
| TC-INP-06 | input-validation | Tip karmaşası — password object | API6 |
| TC-INP-07 | input-validation | Tip karmaşası — email null | API6 |
| TC-INP-08 | input-validation | Tip karmaşası — email sayı | API6 |
| TC-INP-09 | input-validation | 1 MB üzeri payload | API4 |
| TC-INP-10 | input-validation | Uzun email (>254) | API4 |
| TC-INP-11 | input-validation | Uzun password (>128) | API4 |
| TC-INP-12 | input-validation | Null byte / özel karakter | API6 |
| TC-INP-13 | input-validation | Unicode overlong encoding | API6 |
| TC-INP-14 | input-validation | XSS payload email alanında | API10 |
| TC-INP-15 | input-validation | Geçersiz email formatı — register | API6 |
| TC-INP-16 | input-validation | Boş password — register | API6 |
| TC-INP-17 | input-validation | Eksik zorunlu alan | API6 |
| TC-INP-18 | input-validation | Negatif miktar — cart | API6 |
| TC-INP-19 | input-validation | Sıfır miktar — cart | API6 |
| TC-INP-20 | input-validation | String miktar — cart | API6 |
| TC-MASS-01 | mass-assignment-deep | Nested object injection — rol | API3 |
| TC-MASS-02 | mass-assignment-deep | Array injection — gizli price | API3 |
| TC-MASS-03 | mass-assignment-deep | `__proto__` prototype pollution | API3 |
| TC-MASS-04 | mass-assignment-deep | PATCH whitelist bypass | API3 |
| TC-SHADOW-01 | shadow-api-discovery | Versiyon/önek taraması | API9 |
| TC-SHADOW-02 | shadow-api-discovery | Sunucular arası route parite | API9 |
| TC-SHADOW-03 | shadow-api-discovery | Swagger/OpenAPI şema dosyaları | API9 |
| TC-SHADOW-04 | shadow-api-discovery | Deprecated header kontrolü | API9 |
| TC-BIZ-01 | business-logic-abuse | Negatif/ondalık fiyat enjeksiyonu | API6 |
| TC-BIZ-02 | business-logic-abuse | Client totalPrice override | API6 |
| TC-BIZ-03 | business-logic-abuse | Currency confusion | API6 |
| TC-BIZ-04 | business-logic-abuse | Sipariş durumu PATCH manipülasyonu | API6 |
| TC-BIZ-05 | business-logic-abuse | Referral zincirleme istismarı | API6 |
| TC-WEBHOOK-01 | webhook-security | İmzasız webhook isteği | API10 |
| TC-WEBHOOK-02 | webhook-security | Geçersiz HMAC imzası | API10 |
| TC-WEBHOOK-03 | webhook-security | Replay attack | API10 |
| TC-WEBHOOK-04 | webhook-security | SSRF — IP encoding bypass | API7 |
| TC-SECRET-01 | secrets-exposure | Geniş endpoint taraması | API8 |
| TC-SECRET-02 | secrets-exposure | Hata mesajı .env sızıntısı | API8 |
| TC-SECRET-03 | secrets-exposure | `/__debug` env dump | API8 |
| TC-SECRET-04 | secrets-exposure | Header tabanlı bilgi sızıntısı | API8 |
| TC-RLB-01 | rate-limit-bypass | X-Forwarded-For sahteciliği | API4 |
| TC-RLB-02 | rate-limit-bypass | Email case ile lockout atlatma | API4 |
| TC-RLB-03 | rate-limit-bypass | Trailing slash/path case atlatma | API4 |
| TC-RLB-04 | rate-limit-bypass | X-Real-IP/X-Client-IP sahteciliği | API4 |
| TC-RLB-05 | rate-limit-bypass | Content-Type ile oracle yeniden açma | API4 |
| TC-HPP-01 | parameter-pollution-cors | HPP ile open-redirect bypass | API8 |
| TC-HPP-02 | parameter-pollution-cors | Tekrarlanan JSON key — type confusion | API8 |
| TC-CORS-01 | parameter-pollution-cors | Origin: null ile CORS atlatma | API8 |
| TC-CORS-02 | parameter-pollution-cors | Keyfi origin yansıtma | API8 |

---

## 7. OWASP Kapsama Matrisi

| OWASP Kategori | Açıklama | Test Sayısı | Test Dosyaları |
|----------------|----------|-------------|----------------|
| **API1** — BOLA | Nesne seviyesi yetki | 11 | bola, jwt (TC-JWT-06), response (TC-RESP-14) |
| **API2** — Broken Auth | Kimlik doğrulama | 26 | bola, owasp-top10, graphql, jwt, response, stateful |
| **API3** — Property Auth | Alan seviyesi yetki | 9 | owasp-top10, response, mass-assignment-deep |
| **API4** — Tüketim | Kaynak tüketimi | 15 | owasp-top10, graphql, input-validation, rate-limit-bypass |
| **API5** — Function Auth | Fonksiyon seviyesi yetki | 3 | owasp-top10 |
| **API6** — Business Flow | İş akışı + input validation | 27 | owasp-top10, stateful, input-validation, business-logic-abuse |
| **API7** — SSRF | Server-side istek sahteciliği | 7 | owasp-top10, webhook-security |
| **API8** — Misconfiguration | Güvenlik yanlış yapılandırması | 24 | owasp-top10, graphql, response, secrets-exposure, parameter-pollution-cors |
| **API9** — Inventory | Envanter yönetimi | 6 | owasp-top10, shadow-api-discovery |
| **API10** — Unsafe Consump. | Güvensiz API tüketimi | 7 | owasp-top10, input-validation, webhook-security |
| **Toplam** | | **135 PASS + 1 SKIP** | **14 dosya** |

---

## 8. Güvenli vs Açıklı Sunucu Karşılaştırması

Aynı testleri her iki sunucuya karşı çalıştırarak öğrenme senaryosu oluşturulabilir:

```bash
# Terminal 1: Güvenli API
npx playwright test --reporter=html
npx playwright show-report

# Terminal 2: Açıklı API  
npx playwright test --config=playwright.config.vulnerable.ts --reporter=html
npx playwright show-report
```

### Açıklı Sunucuda FAIL Olacak Testler

| Test | Açık | Açıklama |
|------|------|---------|
| TC-BOLA-03/04/05/06/07 | BOLA yok | Herkes herkese erişebilir |
| TC-AUTH-04 | Rate limit yok | Sonsuz şifre deneme |
| TC-AUTH-05 | alg:none kabul | İmzasız JWT geçiyor |
| TC-BOPLA-01/03 | Mass assignment | `Object.assign(user, req.body)` |
| TC-BOPLA-02 | Şifre ifşası | Yanıtta `password` alanı var |
| TC-CONS-01 | Body limit yok | 10 MB kabul ediliyor |
| TC-BFLA-01/02 | Admin kontrolü yok | Herkes admin endpoint'lere erişiyor |
| TC-FLOW-01 | Race condition | Çoklu satın alma başarılı |
| TC-SSRF (tümü) | URL doğrulama yok | İç ağa istek atılıyor |
| TC-MISCONF-01 | Header yok | Güvenlik header'ları yok |
| TC-MISCONF-02 | Stack trace | Hata mesajı detay içeriyor |
| TC-MISCONF-04 | CORS `*` | Tüm origin'lere izin veriliyor |
| TC-GQL-01/02 | Introspection açık | Şema ifşa ediliyor |
| TC-FLOW-STATE-01/02 | Logout işlevsiz | Token blacklist yok |
| TC-FLOW-STATE-04 | Rotation yok | Aynı refresh token tekrar kullanılıyor |
| TC-MASS-01/02/03/04 | Mass assignment (derin) | Nested/array/`__proto__` payload'ları filtrelenmiyor |
| TC-SHADOW-01 | Shadow API açık | `/v1`, `/api/internal` gibi route'lar erişilebilir |
| TC-BIZ-01/02/03/04/05 | İş mantığı kontrolü yok | Fiyat/currency/durum client tarafından belirleniyor |
| TC-WEBHOOK-01/02/03 | İmza/replay koruması yok | Webhook isteği doğrulamadan kabul ediliyor |
| TC-WEBHOOK-04 | SSRF filtresi yok | Decimal/hex/octal/IPv6-mapped IP'ler kabul ediliyor |
| TC-SECRET-01/03 | Debug/env sızıntısı | `/__debug` `process.env` döküyor |
| TC-RLB-01/02/03/04/05 | Rate limit/lockout yok | Sınırsız brute-force mümkün |
| TC-HPP-01 | Open-redirect filtresi yok | HPP ile dış URL'e yönlendirme |

---

> **Not:** Test süiti eğitim ve defensive security amaçlıdır.  
> Açıklı sunucu (`server-vulnerable.js`) yalnızca test ortamında kullanılmalı, hiçbir zaman production'a alınmamalıdır.
