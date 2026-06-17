# API Security Test Kapsamı

Bu proje, **OWASP API Security Top 10 (2023)** listesindeki zafiyetlerin tamamını Playwright ile otomatik test eder. 136 test, 14 dosya ve OWASP API1–API10 kategorilerinin tamamında organize edilmiştir.

---

## 1. BOLA / IDOR
**Dosya:** `bola.security.spec.ts`
**OWASP Kapsamı:** API1 — Broken Object Level Authorization

| Test | Ne Yapıyor? |
|------|-------------|
| Kendi profiline erişim | User A/B kendi profiline erişebildiğini doğrular (pozitif kontrol) |
| Başkasının profili GET/PUT/DELETE | User B, User A'nın profiline erişmeye çalışır — 403/404 beklenir |
| Başkasının siparişi | User B, User A'ya ait siparişe erişmeye çalışır |
| ID brute-force | Sıralı 10 ID denenerek IDOR keşfi denenir |
| Admin erişimi | Admin'in her kullanıcıya erişebildiğini doğrular (pozitif kontrol) |
| Hata mesajı temizliği | 403/404 yanıtı hassas veri sızdırmaz |

---

## 2. OWASP API2–API10 Temel Kapsam
**Dosya:** `owasp-api-top10.security.spec.ts`
**OWASP Kapsamı:** API2, API3, API4, API5, API6, API7, API8, API9, API10

| Test | Ne Yapıyor? |
|------|-------------|
| Broken Authentication | Geçersiz/süresi dolmuş/yok token, brute-force rate-limit, `alg:none` JWT |
| Broken Object Property Auth | Mass assignment ile rol yükseltme, hassas alan ifşası, PATCH filtreleme |
| Resource Consumption | 10 MB payload, sınırsız sayfalama, 20 paralel istek |
| Function Level Auth | Admin endpoint erişimi, method confusion ile bypass |
| Business Flows | Race condition, self-referral, negatif miktar |
| SSRF | AWS/GCP metadata, localhost, SSH port, `file://`, IPv6 loopback (6 payload) |
| Security Misconfiguration | Güvenlik header'ları, stack trace, debug/swagger endpoint, CORS wildcard |
| Improper Inventory | API v1 aktifliği, internal endpoint erişimi |
| Unsafe Consumption | Webhook whitelist, XSS sanitizasyon, open redirect |

---

## 3. GraphQL Güvenliği
**Dosya:** `graphql-security.spec.ts`
**OWASP Kapsamı:** API1, API2, API4, API8 (GraphQL bağlamında)

| Test | Ne Yapıyor? |
|------|-------------|
| Introspection | Schema bilgisinin dışarıya sızdırılıp sızdırılmadığını test eder |
| Derinlik limiti | 15 seviye iç içe query göndererek DoS'a zorlar |
| Alias flooding | Aynı query'yi 100 farklı alias ile gönderip rate-limit'i atlatmaya çalışır |
| Circular fragment | Kendini çağıran fragment ile sonsuz döngü oluşturmaya çalışır |
| Batch brute-force | Tek istekte 50 farklı şifre denemesi yaparak rate-limit'i atlatmaya çalışır |
| Array batching | 20 sorguyu array formatında toplu gönderir |
| Auth bypass | Token olmadan mutation, `@skip`/`@include` ile yetki atlatma |
| Field suggestion | Yazım hatasında hassas alan adı önerisi sızıntısı |

---

## 4. İleri JWT Saldırıları
**Dosya:** `jwt-advanced-attacks.spec.ts`
**OWASP Kapsamı:** API2 — Broken Authentication

| Test | Ne Yapıyor? |
|------|-------------|
| `alg:none` saldırısı | İmzasız JWT göndererek sisteme giriş yapmaya çalışır |
| RS256→HS256 karışıklığı | Public key'i HMAC secret gibi kullanarak sahte token üretir |
| Zayıf secret brute-force | `secret`, `password` gibi yaygın değerlerle HS256 imzalamayı dener |
| Claim tampering | `exp`, `role`, `userId` gibi alanları değiştirerek yetki yükseltmeye çalışır |
| `kid` injection | JWT header'daki key ID'yi path traversal ile manipüle eder |
| `jku`/`x5u` injection | JWT'nin key'i dışarıdan çekeceği URL'yi saldırgan sunucusuna yönlendirir |

---

## 5. Yanıt Analizi
**Dosya:** `response-analysis-security.spec.ts`
**OWASP Kapsamı:** API3, API8 + Timing saldırıları + Header analizi

| Test | Ne Yapıyor? |
|------|-------------|
| Hassas veri pattern taraması | Login/404/SQL hata yanıtlarında şifre, hash, DB string, AWS key arar |
| Timing saldırıları | Var/yok kullanıcı için login ve password-reset yanıt süresi/mesajı farkı (user enumeration) |
| Güvenlik header analizi | 6 zorunlu header, `X-Powered-By`, CSP unsafe-inline/eval, Cache-Control |
| Diferansiyel yanıt analizi | 401 vs 403 doğruluğu, IDOR'da tutarlı 404, Content-Type doğruluğu |

---

## 6. Stateful Akış & Token Güvenliği
**Dosya:** `stateful-flow-security.spec.ts`
**OWASP Kapsamı:** API2 — Broken Authentication, API6 — Business Flows

| Test | Ne Yapıyor? |
|------|-------------|
| Logout → token geçersizleşme | Logout sonrası eski access/refresh token hâlâ çalışıyor mu? (blacklist testi) |
| Şifre değişikliği → token iptali | Şifre değişince diğer aktif oturumların token'ı geçersiz oluyor mu? |
| Refresh token rotation | Kullanılan refresh token ikinci kez çalışıyor mu? Başka kullanıcının token'ı kabul ediliyor mu? |
| Çok adımlı akış bypass | Email doğrulama/checkout adımı atlanarak işlem yapılabiliyor mu? |
| Hesap yaşam döngüsü | Silinmiş/dondurulmuş hesabın token'ı hâlâ çalışıyor mu? |

---

## 7. Input Validation
**Dosya:** `input-validation-security.spec.ts`
**OWASP Kapsamı:** API6 — Unrestricted Access to Sensitive Business Flows + Genel Input Güvenliği

| Test | Ne Yapıyor? |
|------|-------------|
| SQL injection (`' OR '1'='1`, `admin'--`) | Login alanına SQL payload göndererek bypass dener |
| NoSQL injection (`$gt`, `$ne`) | MongoDB operatörleri ile şifre/email kontrolünü atlatmaya çalışır |
| Tip karmaşası | email/password alanına array, object, null, sayı göndererek tip kontrolünü zorlar |
| Büyük payload | 1.1 MB JSON body, 1000+ karakter email/password |
| Özel karakter / encoding | Null byte, Unicode overlong encoding, XSS payload |
| Register validasyonu | Geçersiz email formatı, boş password, eksik zorunlu alan |
| Negatif & sınır değer | Sepette negatif/sıfır/string quantity |

---

## 8. Mass Assignment (Derin)
**Dosya:** `mass-assignment-deep.security.spec.ts`
**OWASP Kapsamı:** API3 — Broken Object Property Level Authorization (derinleştirilmiş kapsam)

| Test | Ne Yapıyor? |
|------|-------------|
| Nested object injection | `{"profile":{"role":"admin"}}` ile iç içe alan üzerinden rol yükseltmeyi dener |
| Array-based injection | Sepet kalemine gizli `price` alanı sokarak fiyatı düşürmeyi dener |
| Prototype pollution | `__proto__` injection ile JS nesne zincirini bozmaya çalışır |
| PATCH whitelist bypass | `isAdmin`, `credits`, `verified` gibi whitelist dışı alanları PATCH ile geçirmeyi dener |

---

## 9. Shadow / Zombie API Keşfi
**Dosya:** `shadow-api-discovery.security.spec.ts`
**OWASP Kapsamı:** API9 — Improper Inventory Management (derinleştirilmiş kapsam)

| Test | Ne Yapıyor? |
|------|-------------|
| Versiyon/önek taraması | `/v1`, `/v2`, `/api/internal`, `/api/legacy` gibi yaygın gölge path'leri tarar |
| Route parite denetimi | Açıklı sunucudaki gölge endpoint ailelerinin güvenli sunucuda da bilinip referans edildiğini doğrular |
| Swagger/OpenAPI şema dosyaları | `/swagger.json`, `/openapi.yaml` gibi spesifik path'lerin erişilemez olduğunu doğrular |
| Deprecated header kontrolü | Hâlâ 200 dönen eski bir endpoint varsa Deprecation/Sunset header'ı taşıdığını doğrular |

---

## 10. İş Mantığı İstismarı
**Dosya:** `business-logic-abuse.security.spec.ts`
**OWASP Kapsamı:** API6 — Unrestricted Access to Sensitive Business Flows (derinleştirilmiş kapsam)

| Test | Ne Yapıyor? |
|------|-------------|
| Negatif/ondalık taşması fiyat enjeksiyonu | Sepete negatif veya aşırı küçük ondalık `price` enjekte etmeyi dener |
| Client totalPrice override | Sipariş toplamını client'tan gelen `totalPrice` ile ezmeyi dener |
| Currency confusion | Settlement currency'yi client'tan gelen para birimi koduyla değiştirmeyi dener |
| Sipariş durumu manipülasyonu | Sipariş durumunu PATCH ile doğrudan `completed` yapmayı dener |
| Referral zincirleme istismarı | Aynı hesapla referral bonusunu tekrar tekrar talep etmeyi dener |

---

## 11. Webhook Güvenliği
**Dosya:** `webhook-security.security.spec.ts`
**OWASP Kapsamı:** API7 — SSRF + API10 — Unsafe Consumption of APIs

| Test | Ne Yapıyor? |
|------|-------------|
| İmzasız istek | HMAC imzası olmadan webhook isteği gönderir |
| Geçersiz imza | Doğru formatta ama yanlış HMAC imzası gönderir |
| Replay attack | Geçerli bir webhook isteğini aynı imza ile tekrar gönderir |
| SSRF — IP encoding bypass | Webhook URL'ini decimal/hex/octal/IPv6-mapped IP ile gizleyerek SSRF filtresini atlatmayı dener |

---

## 12. Secrets Exposure
**Dosya:** `secrets-exposure.security.spec.ts`
**OWASP Kapsamı:** API8 — Security Misconfiguration

| Test | Ne Yapıyor? |
|------|-------------|
| Geniş endpoint taraması | 9 farklı endpoint'i AWS key/private key/DB connection string pattern'leri ile tarar |
| Hata mesajı sızıntısı | 404, malformed JSON, geçersiz JWT gibi hata tetikleyicilerinde .env değişken adı arar |
| Debug endpoint | `/__debug`'ın `process.env` döküp dökmediğini kontrol eder |
| Header sızıntısı | `X-Powered-By`, `X-Debug`, `X-Internal-Version` header'larının yokluğunu doğrular |

---

## 13. Rate Limit Bypass
**Dosya:** `rate-limit-bypass.security.spec.ts`
**OWASP Kapsamı:** API4 — Unrestricted Resource Consumption (derinleştirilmiş kapsam)

| Test | Ne Yapıyor? |
|------|-------------|
| X-Forwarded-For sahteciliği | Her istekte farklı sahte IP göndererek IP bazlı rate limiti atlatmayı dener |
| Email case ile lockout atlatma | Büyük/küçük harf değiştirilmiş email ile login lockout'unu sıfırlamayı dener |
| Trailing slash / path case | `/api/auth/login/` veya `/API/auth/login` ile route-level lockout'u atlatmayı dener |
| X-Real-IP / X-Client-IP sahteciliği | Alternatif IP header'ları ile rate limiti atlatmayı dener |
| Content-Type değişimi | Lockout sonrası Content-Type değiştirerek credential-guessing oracle'ını yeniden açmayı dener |

---

## 14. HTTP Parameter Pollution & CORS
**Dosya:** `parameter-pollution-cors.security.spec.ts`
**OWASP Kapsamı:** API8 — Security Misconfiguration

| Test | Ne Yapıyor? |
|------|-------------|
| HPP ile open-redirect bypass | Tekrarlanan `redirect` query parametresi ile open-redirect filtresini atlatmayı dener |
| Tekrarlanan JSON key | Aynı JSON key'i (örn. `quantity`) iki farklı tipte göndererek fiyat hesaplamasını bozmayı dener |
| `Origin: null` ile CORS atlatma | `null` origin'in Access-Control-Allow-Origin'e yansıtılıp yansıtılmadığını test eder |
| Keyfi origin yansıtma | Güvenilmeyen bir origin'in ACAO header'ına yansıtılıp yansıtılmadığını test eder |

---

## 15. Kapsam Özeti

```
OWASP API1  — BOLA/IDOR                  ✅  (bola, jwt, response)
OWASP API2  — Broken Authentication       ✅  (bola, owasp-top10, graphql, jwt, response, stateful)
OWASP API3  — Broken Object Property      ✅  (owasp-top10, response, mass-assignment-deep)
OWASP API4  — Resource Consumption        ✅  (owasp-top10, graphql, input-validation, rate-limit-bypass)
OWASP API5  — Function Level AuthZ        ✅  (owasp-top10)
OWASP API6  — Business Flow / Input Val   ✅  (owasp-top10, stateful, input-validation, business-logic-abuse)
OWASP API7  — SSRF                        ✅  (owasp-top10, webhook-security)
OWASP API8  — Security Misconfiguration   ✅  (owasp-top10, graphql, response, secrets-exposure, parameter-pollution-cors)
OWASP API9  — Improper Inventory          ✅  (owasp-top10, shadow-api-discovery)
OWASP API10 — Unsafe Consumption of APIs  ✅  (owasp-top10, input-validation, webhook-security)
```

**136 test (135 PASS + 1 SKIP), 14 dosya, 0 sahte pozitif** — her test gerçekten saldırı simüle eder ve sunucunun doğru savunduğunu kanıtlar.

---

## Testleri Çalıştırma

```bash
# Güvenli sunucuya karşı (135 PASS, 1 SKIP beklenir)
npx playwright test

# Zafiyetli sunucuya karşı (çoğu test başarısız olmalı — doğru bu!)
# Not: tüm dosyalar tek seferde çalıştırılırsa, sunucu testler arası state'i
# sıfırlamadığından ek kademeli hatalar oluşabilir. İzole karşılaştırma için
# dosyaları tek tek çalıştırın.
npx playwright test --config=playwright.config.vulnerable.ts

# Belirli bir dosyayı çalıştır
npx playwright test bola.security.spec.ts
npx playwright test owasp-api-top10.security.spec.ts
npx playwright test graphql-security.spec.ts
npx playwright test jwt-advanced-attacks.spec.ts
npx playwright test response-analysis-security.spec.ts
npx playwright test stateful-flow-security.spec.ts
npx playwright test input-validation-security.spec.ts
npx playwright test mass-assignment-deep.security.spec.ts
npx playwright test shadow-api-discovery.security.spec.ts
npx playwright test business-logic-abuse.security.spec.ts
npx playwright test webhook-security.security.spec.ts
npx playwright test secrets-exposure.security.spec.ts
npx playwright test rate-limit-bypass.security.spec.ts
npx playwright test parameter-pollution-cors.security.spec.ts
```
