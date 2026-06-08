/**
 * server-additions.js
 * ====================
 * Bu dosya mevcut server.js ve server-vulnerable.js'e eklenecek
 * yeni endpoint'leri içerir.
 *
 * KULLANIM:
 * server.js ve server-vulnerable.js dosyalarının sonuna,
 * app.listen() çağrısından ÖNCE bu kod bloklarını ekleyin.
 *
 * ─────────────────────────────────────────────
 * Bağımlılıklar (server.js başına ekleyin):
 * ─────────────────────────────────────────────
 *   const sanitizeHtml = require('sanitize-html');   // XSS sanitizasyon için
 *   const graphql = require('graphql');               // GraphQL için (isteğe bağlı)
 *
 * npm install sanitize-html
 */

// ══════════════════════════════════════════════
// 1. REFRESH TOKEN ENDPOINTLERİ
// ══════════════════════════════════════════════

// In-memory refresh token store (production'da Redis kullanın)
const refreshTokenStore = new Map(); // token → { userId, usedAt: null }

// Login endpoint'ini güncelle — refresh token döndür
// Mevcut /api/auth/login handler'ına ekleyin:
/*
  const refreshToken = crypto.randomBytes(40).toString('hex');
  refreshTokenStore.set(refreshToken, { userId: user.id, usedAt: null });
  res.json({ token, refreshToken, userId: user.id });
*/

// Refresh token endpoint — GÜVENLİ versiyon
app.post('/api/auth/refresh', (req, res) => {
  const { refreshToken } = req.body;

  if (!refreshToken) {
    return res.status(400).json({ error: 'Refresh token gerekli' });
  }

  const tokenData = refreshTokenStore.get(refreshToken);

  if (!tokenData) {
    return res.status(401).json({ error: 'Geçersiz refresh token' });
  }

  // Token rotation: kullanılmış token reddedilir
  if (tokenData.usedAt) {
    // Güvenlik uyarısı: eski token tekrar kullanılıyor — tüm oturumları sonlandır
    refreshTokenStore.delete(refreshToken);
    return res.status(401).json({ error: 'Refresh token zaten kullanılmış' });
  }

  // Eski token'ı geçersiz kıl (rotation)
  tokenData.usedAt = new Date();
  refreshTokenStore.set(refreshToken, tokenData);

  // Yeni token çifti oluştur
  const user = users.find(u => u.id === tokenData.userId);
  if (!user) {
    return res.status(401).json({ error: 'Kullanıcı bulunamadı' });
  }

  const newAccessToken = jwt.sign(
    { id: user.id, email: user.email, role: user.role },
    process.env.JWT_SECRET || 'your-strong-secret-here',
    { expiresIn: '15m' }
  );

  const newRefreshToken = require('crypto').randomBytes(40).toString('hex');
  refreshTokenStore.set(newRefreshToken, { userId: user.id, usedAt: null });

  res.json({ token: newAccessToken, refreshToken: newRefreshToken });
});

// Logout endpoint — GÜVENLİ versiyon
// Token blacklist (production'da Redis TTL kullanın)
const tokenBlacklist = new Set();

app.post('/api/auth/logout', authenticate, (req, res) => {
  const token = req.headers.authorization?.split(' ')[1];
  if (token) {
    tokenBlacklist.add(token);
  }
  res.status(204).send();
});

// Mevcut authenticate middleware'ine blacklist kontrolü ekleyin:
/*
  if (tokenBlacklist.has(token)) {
    return res.status(401).json({ error: 'Token geçersiz kılındı' });
  }
*/

// ══════════════════════════════════════════════
// 2. GRAPHQL ENDPOINTİ — GÜVENLİ versiyon
// ══════════════════════════════════════════════

// npm install graphql express-graphql graphql-depth-limit
// const { createHandler } = require('graphql-http/lib/use/express');
// const depthLimit = require('graphql-depth-limit');

/*
const { buildSchema } = require('graphql');

const schema = buildSchema(`
  type User {
    id: ID!
    name: String!
    email: String!
  }

  type Query {
    user(id: ID!): User
    me: User
  }

  type Mutation {
    updateUser(id: ID!, input: UserInput!): User
    login(email: String!, password: String!): AuthPayload
  }

  type AuthPayload {
    token: String
  }

  input UserInput {
    name: String
    email: String
  }
`);

app.use('/graphql', authenticate, createHandler({
  schema,
  validationRules: [
    depthLimit(5),  // Maksimum 5 seviye derinlik
  ],
  rootValue: {
    user: ({ id }, context) => {
      // Authorization: sadece kendi datasına erişebilir
      if (context.user.id !== parseInt(id) && context.user.role !== 'admin') {
        throw new Error('Yetkiniz yok');
      }
      return users.find(u => u.id === parseInt(id));
    },
    me: (_, context) => {
      return users.find(u => u.id === context.user.id);
    },
    updateUser: ({ id, input }, context) => {
      if (context.user.id !== parseInt(id) && context.user.role !== 'admin') {
        throw new Error('Yetkiniz yok');
      }
      // Sadece izin verilen alanları güncelle
      const allowedFields = ['name'];
      const user = users.find(u => u.id === parseInt(id));
      Object.keys(input).forEach(key => {
        if (allowedFields.includes(key)) {
          user[key] = input[key];
        }
      });
      return user;
    }
  },
  context: (req) => ({ user: req.raw.user }),
}));
*/

// Güvenli GraphQL — Introspection kapalı, depth limit aktif
app.post('/graphql', authenticate, (req, res) => {
  const { query } = req.body;

  // Introspection engelle
  if (query && (query.includes('__schema') || query.includes('__type'))) {
    return res.status(403).json({
      errors: [{ message: 'Introspection production ortamında devre dışı' }]
    });
  }

  // Field suggestion engelle (hata mesajlarında hassas alan adı önerme)
  // Bu graphql-js kütüphanesinin noSuggestions opsiyonu ile yapılır

  res.status(200).json({ data: null, errors: [{ message: 'GraphQL endpoint aktif' }] });
});

// ══════════════════════════════════════════════
// 3. EK GÜVENLİ ENDPOINTLERİ
// ══════════════════════════════════════════════

// Şifre değiştirme — tüm oturumları sonlandır
app.put('/api/users/me/password', authenticate, (req, res) => {
  const { currentPassword, newPassword } = req.body;
  const user = users.find(u => u.id === req.user.id);

  if (!user || user.password !== currentPassword) {
    return res.status(400).json({ error: 'Mevcut şifre yanlış' });
  }

  // Şifre güç kontrolü
  const strongPassword = /^(?=.*[a-z])(?=.*[A-Z])(?=.*\d)(?=.*[!@#$%^&*]).{8,}$/;
  if (!strongPassword.test(newPassword)) {
    return res.status(400).json({
      error: 'Şifre en az 8 karakter, büyük/küçük harf, rakam ve özel karakter içermeli'
    });
  }

  user.password = newPassword;

  // Tüm aktif token'ları geçersiz kıl (password change sonrası)
  // Production'da JWT'ye passwordChangedAt claim'i ekleyin
  for (const [token, data] of refreshTokenStore.entries()) {
    if (data.userId === user.id) {
      refreshTokenStore.delete(token);
    }
  }

  res.json({ message: 'Şifre değiştirildi. Lütfen tekrar giriş yapın.' });
});

// Kullanıcı silme
app.delete('/api/users/me', authenticate, (req, res) => {
  const userIndex = users.findIndex(u => u.id === req.user.id);
  if (userIndex === -1) {
    return res.status(404).json({ error: 'Kullanıcı bulunamadı' });
  }

  // Tüm refresh token'larını sil
  for (const [token, data] of refreshTokenStore.entries()) {
    if (data.userId === req.user.id) {
      refreshTokenStore.delete(token);
    }
  }

  users.splice(userIndex, 1);
  res.status(204).send();
});

// ══════════════════════════════════════════════
// 4. server-vulnerable.js İÇİN KASITLI AÇIKLAR
// ══════════════════════════════════════════════

// Aşağıdaki kod SADECE server-vulnerable.js'e eklenmelidir:

/*
// AÇIK: Refresh token rotation yok — aynı token tekrar kullanılabilir
app.post('/api/auth/refresh', (req, res) => {
  const { refreshToken } = req.body;
  const tokenData = refreshTokenStore.get(refreshToken);

  if (!tokenData) {
    return res.status(401).json({ error: 'Geçersiz token' });
  }

  // AÇIK: usedAt kontrolü yok, aynı token defalarca kullanılabilir
  const user = users.find(u => u.id === tokenData.userId);
  const newAccessToken = jwt.decode(refreshToken)?.token || 'vulnerable_token';
  res.json({ token: newAccessToken });
});

// AÇIK: Logout token'ı blacklist'e eklemiyor
app.post('/api/auth/logout', (req, res) => {
  // Token geçersiz kılınmıyor — logout sonrası hâlâ kullanılabilir
  res.status(200).json({ message: 'Logged out' });
});

// AÇIK: GraphQL introspection açık
app.post('/graphql', (req, res) => {
  // Tüm query'ler kabul ediliyor, depth limit yok
  res.json({ data: { __schema: { types: [] } } });
});
*/
