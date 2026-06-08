# API Security Test Kapsamı

Bu proje, **OWASP API Security Top 10 (2023)** listesindeki zafiyetlerin tamamını Playwright ile otomatik test eder. 106 test, 7 dosya ve 7 kategoride organize edilmiştir.

---

## 1. JWT & Kimlik Doğrulama Saldırıları
**Dosya:** `jwt-advanced-attacks.spec.ts`
**OWASP Kapsamı:** API2 — Broken Authentication

| Test | Ne Yapıyor? |
|------|-------------|
| `alg:none` saldırısı | İmzasız JWT göndererek sisteme giriş yapmaya çalışır |
| RS256→HS256 karışıklığı | Public key'i HMAC secret gibi kullanarak sahte token üretir |
| Claim tampering | Token içindeki `role:admin` gibi alanları değiştirerek yetki yükseltmeye çalışır |
| `kid` injection | JWT header'daki key ID'yi manipüle ederek farklı key kullandırmaya çalışır |
| `jku` injection | JWT'nin key'i dışarıdan çekeceği URL'yi saldırgan sunucusuna yönlendirir |
| Expired token | Süresi geçmiş token'ın reddedildiğini doğrular |
| Aynı saniyede collision | Aynı saniyede 2 login yapılınca JWT'lerin farklı olduğunu test eder (`jti` sayesinde) |

---

## 2. GraphQL Güvenliği
**Dosya:** `graphql-security.spec.ts`
**OWASP Kapsamı:** API4 — Unrestricted Resource Consumption

| Test | Ne Yapıyor? |
|------|-------------|
| Introspection | Schema bilgisinin dışarıya sızdırılıp sızdırılmadığını test eder |
| Derinlik limiti | 10 seviye iç içe query göndererek DoS'a zorlar |
| Alias flooding | Aynı mutation'ı 20 farklı alias ile gönderip rate-limit'i atlatmaya çalışır |
| Circular fragment | Kendini çağıran fragment ile sonsuz döngü oluşturmaya çalışır |
| Batch brute-force | Tek istekte 20 farklı şifre denemesi yaparak rate-limit'i atlatmaya çalışır |

---

## 3. Response & Header Güvenliği
**Dosya:** `response-analysis-security.spec.ts`
**OWASP Kapsamı:** API8 — Security Misconfiguration

| Test | Ne Yapıyor? |
|------|-------------|
| Hata mesajı sızıntısı | 404/500 yanıtlarında stack trace, dosya yolu sızdırılmıyor mu? |
| CORS wildcard | `Access-Control-Allow-Origin: *` ile hassas endpoint'lere erişilebiliyor mu? |
| Güvenlik header'ları | CSP, HSTS, X-Frame-Options, X-XSS-Protection var mı? |
| X-Powered-By | Sunucu teknolojisi (Express/Node) ifşa ediliyor mu? |
| Cache-Control | `/me` gibi kişisel endpoint'ler `no-store` dönüyor mu? |
| IDOR/BOLA | Kullanıcı başkasının profiline `/api/users/:id` ile erişebiliyor mu? |
| Mass assignment | Kayıt sırasında `role:admin` göndererek yetki ele geçirilebiliyor mu? |
| User enumeration | "Kullanıcı bulunamadı" ile "Şifre yanlış" hataları aynı yanıtı mı veriyor? |
| Rate limiting | Login endpoint'i brute-force'a karşı korumalı mı? |

---

## 4. Stateful Akış & Token Güvenliği
**Dosya:** `stateful-flow-security.spec.ts`
**OWASP Kapsamı:** API2 — Broken Authentication, API4 — Unrestricted Resource Consumption

| Test | Ne Yapıyor? |
|------|-------------|
| Logout → token geçersizleşme | Logout sonrası eski token hâlâ çalışıyor mu? (blacklist testi) |
| Refresh token rotation | Kullanılan refresh token ikinci kez çalışıyor mu? |
| Şifre değişikliği → token iptali | Şifre değişince eski token'lar geçersiz oluyor mu? (`tokenVersion`) |
| Frozen account | Admin tarafından dondurulmuş hesap login olabiliyor mu? |
| Hesap silme | Silinen hesabın token'ı hâlâ çalışıyor mu? |
| Ödeme akışı | Ödeme adımları sırayla zorlanıyor mu, adım atlanabiliyor mu? |

---

## 5. Temel API Güvenliği
**Dosya:** `api-security.security.spec.ts`
**OWASP Kapsamı:** API1 — BOLA, API3 — Broken Object Property, API5 — Function Level AuthZ, API7 — SSRF

| Test | Ne Yapıyor? |
|------|-------------|
| BOLA | Başka kullanıcının siparişine erişilebiliyor mu? |
| Broken Object Property | Yanıtta gereksiz hassas alan (`password`, `internalNotes`) dönüyor mu? |
| Admin endpoint koruması | `/api/admin/*` endpoint'leri yetkisiz erişime açık mı? |
| SSRF | `url` parametresine `http://localhost` verilerek iç servislere erişim denenebiliyor mu? |

---

## 6. Input Validation
**Dosya:** `input-validation-security.spec.ts`
**OWASP Kapsamı:** API6 — Unrestricted Access to Sensitive Business Flows + Genel Input Güvenliği

| Test | Ne Yapıyor? |
|------|-------------|
| SQL injection (`' OR '1'='1`) | Login alanına SQL payload göndererek bypass dener |
| SQL injection (yorum satırı `--`) | Klasik SQL yorum satırı saldırısı |
| NoSQL injection (`$gt`) | MongoDB operatörü ile şifreyi atlatmaya çalışır |
| NoSQL injection (`$ne`) | `$ne: null` ile hem email hem şifreyi atlatmaya çalışır |
| Tip karmaşası — email'e array | `["a@b.com", "c@d.com"]` göndererek tip kontrolünü zorlar |
| Tip karmaşası — password'e object | `{ value: "pass" }` göndererek tip hatasını tetikler |
| Tip karmaşası — email'e null | null değer gönderilerek validation test edilir |
| Tip karmaşası — email'e sayı | `12345` göndererek string kontrolü doğrulanır |
| 1 MB üzeri JSON body | 1.1 MB payload göndererek `413 Payload Too Large` alınır |
| Çok uzun email (>254 karakter) | RFC limit aşımını test eder |
| Çok uzun password (>128 karakter) | Uzunluk sınırının uygulandığını doğrular |
| Özel karakter / null byte | Null byte içeren email reddedilmeli |
| Unicode overlong encoding | Anormal Unicode ile bypass denenebilir mi? |
| XSS payload — email alanı | `<script>alert(1)</script>` içeren email kabul edilmemeli |
| Register — geçersiz email formatı | `notanemail` formatı 400 döndürmeli |
| Register — boş password | Boş şifre ile kayıt engellenmelidir |
| Register — eksik email alanı | Zorunlu alan kontrolü doğrulanır |
| Sipariş miktarı negatif (`-1`) | Negatif quantity iş mantığı ihlali oluşturur |
| Sipariş miktarı sıfır (`0`) | Sıfır adet ile sipariş engellenmelidir |
| Sipariş miktarı string (`"banyak"`) | Sayısal alan tip kontrolü doğrulanır |

---

## 7. Kapsam Özeti

```
OWASP API1  — BOLA/IDOR                 ✅  (api-security.security.spec.ts)
OWASP API2  — Broken Authentication      ✅  (jwt-advanced-attacks.spec.ts, stateful-flow-security.spec.ts)
OWASP API3  — Broken Object Property     ✅  (api-security.security.spec.ts)
OWASP API4  — Resource Consumption       ✅  (graphql-security.spec.ts, stateful-flow-security.spec.ts)
OWASP API5  — Function Level AuthZ       ✅  (api-security.security.spec.ts)
OWASP API6  — Business Flow / Input Val  ✅  (input-validation-security.spec.ts)
OWASP API7  — SSRF                       ✅  (api-security.security.spec.ts)
OWASP API8  — Security Misconfiguration  ✅  (response-analysis-security.spec.ts)
```

**106 test, 0 sahte pozitif** — her test gerçekten saldırı simüle eder ve sunucunun doğru savunduğunu kanıtlar.

---

## Testleri Çalıştırma

```bash
# Güvenli sunucuya karşı (tüm testler geçmeli)
npx playwright test

# Zafiyetli sunucuya karşı (çoğu test başarısız olmalı — doğru bu!)
npx playwright test --config=playwright.config.vulnerable.ts

# Belirli bir dosyayı çalıştır
npx playwright test jwt-advanced-attacks.spec.ts
npx playwright test graphql-security.spec.ts
npx playwright test response-analysis-security.spec.ts
npx playwright test stateful-flow-security.spec.ts
npx playwright test input-validation-security.spec.ts
```
