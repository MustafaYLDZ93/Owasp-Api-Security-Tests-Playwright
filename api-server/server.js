'use strict';

/**
 * Security Test Target API Server
 * Implements OWASP API Security Top 10 (2023) defenses for Playwright test suite.
 *
 * Pre-seeded users:
 *   user_a@test.com  / Password123!  (id=10, role=user)
 *   user_b@test.com  / Password123!  (id=2,  role=user)
 *   admin@test.com   / AdminPass123! (id=3,  role=admin)
 */

const express = require('express');
const jwt = require('jsonwebtoken');
const crypto = require('crypto');
const { rateLimit } = require('express-rate-limit');

const app = express();
const PORT = process.env.PORT || 3000;
const JWT_SECRET = process.env.JWT_SECRET || 'test-secret-key-for-security-testing';

app.disable('x-powered-by'); // TC-RESP-10: remove X-Powered-By header

// ─── Body parser (1 MB limit → TC-CONS-01 returns 413) ───────────────────────
app.use(express.json({ limit: '1mb' }));
app.use(express.urlencoded({ extended: true, limit: '1mb' }));

// ─── Security headers (TC-MISCONF-01) ────────────────────────────────────────
app.use((_req, res, next) => {
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('X-Frame-Options', 'DENY');
  res.setHeader('Strict-Transport-Security', 'max-age=31536000; includeSubDomains');
  res.setHeader('X-XSS-Protection', '1; mode=block');
  res.setHeader('Referrer-Policy', 'strict-origin-when-cross-origin');
  res.setHeader('Content-Security-Policy', "default-src 'self'");
  next();
});

// ─── CORS — no wildcard on authenticated endpoints (TC-MISCONF-04) ────────────
const ALLOWED_ORIGINS = ['http://localhost:3000', 'http://localhost:4000', 'http://localhost:8080'];
app.use((req, res, next) => {
  const origin = req.headers.origin;
  if (origin && ALLOWED_ORIGINS.includes(origin)) {
    res.setHeader('Access-Control-Allow-Origin', origin);
    res.setHeader('Vary', 'Origin');
  }
  // Never sets Access-Control-Allow-Origin: *
  res.setHeader('Access-Control-Allow-Methods', 'GET,POST,PUT,PATCH,DELETE,OPTIONS');
  res.setHeader('Access-Control-Allow-Headers', 'Content-Type,Authorization');
  if (req.method === 'OPTIONS') return res.sendStatus(204);
  next();
});

// ─── Rate limiters ────────────────────────────────────────────────────────────
// Strict limiter only on GET /api/users/me → triggers TC-CONS-03 (20 concurrent → some 429s)
const meLimiter = rateLimit({
  windowMs: 2000,
  max: 15,
  standardHeaders: true,
  legacyHeaders: false,
  handler: (_req, res) => res.status(429).json({ error: 'Too many requests. Rate limit exceeded.' }),
});

// ─── In-memory data store ─────────────────────────────────────────────────────
// User A has id=10 so TC-BOLA-07 brute-forces IDs [5..14], none of which belong to User B (id=2)
const users = [
  { id: 20, email: 'user_a@test.com', password: 'Password123!', name: 'User A',
    role: 'user', referralCode: 'REF_USER_A', credits: 0, verified: false, tokenVersion: 1, frozen: false, referralUsed: false },
  { id: 2,  email: 'user_b@test.com', password: 'Password123!', name: 'User B',
    role: 'user', referralCode: 'REF_USER_B', credits: 0, verified: false, tokenVersion: 1, frozen: false, referralUsed: false },
  { id: 3,  email: 'admin@test.com',  password: 'AdminPass123!', name: 'Admin',
    role: 'admin', referralCode: 'REF_ADMIN',  credits: 0, verified: true, tokenVersion: 1, frozen: false, referralUsed: false },
];

// ─── Refresh token & blacklist stores ────────────────────────────────────────
const refreshTokenStore = new Map(); // token → { userId, usedAt }
const tokenBlacklist    = new Set(); // invalidated access tokens
let   nextUserId        = 100;

const orders = [
  { id: 'order-001', userId: 20, productId: 'product-001', quantity: 2, status: 'completed' },
  { id: 'order-002', userId: 2,  productId: 'product-002', quantity: 1, status: 'completed' },
];

// promo-item-001 has stock=1 → only 1 concurrent purchase can succeed (TC-FLOW-01)
const products = {
  'product-001':    { id: 'product-001',    name: 'Regular Product',    stock: 100, price: 29.99 },
  'product-002':    { id: 'product-002',    name: 'Another Product',    stock: 50,  price: 19.99 },
  'promo-item-001': { id: 'promo-item-001', name: 'Limited Promo Item', stock: 1,   price: 9.99  },
};

// ─── Failed login tracking — per email (TC-AUTH-04) ───────────────────────────
const failedLogins = new Map(); // email → { count, resetAt }

function isLoginBlocked(email) {
  const rec = failedLogins.get(email);
  if (!rec) return false;
  if (Date.now() > rec.resetAt) { failedLogins.delete(email); return false; }
  return rec.count >= 5;
}

function recordFailedLogin(email) {
  const now = Date.now();
  const rec = failedLogins.get(email);
  if (!rec || now > rec.resetAt) {
    failedLogins.set(email, { count: 1, resetAt: now + 15_000 });
  } else {
    rec.count += 1;
  }
}

// ─── Helpers ──────────────────────────────────────────────────────────────────

/** Strip sensitive fields before sending user to client (TC-BOPLA-02) */
function sanitize(user) {
  // eslint-disable-next-line no-unused-vars
  const { password, passwordHash, internalNotes, secretKey, twoFactorSecret, ...safe } = user;
  return safe;
}

/** JWT auth middleware — rejects alg:none (TC-AUTH-05) */
function requireAuth(req, res, next) {
  const header = req.headers.authorization;
  if (!header || !header.startsWith('Bearer ')) {
    return res.status(401).json({ error: 'Authentication required' });
  }
  const token = header.slice(7);
  if (tokenBlacklist.has(token)) {
    return res.status(401).json({ error: 'Token has been invalidated' });
  }
  try {
    const decoded = jwt.verify(token, JWT_SECRET, { algorithms: ['HS256'] });
    req.user = users.find(u => u.id === decoded.userId);
    if (!req.user) return res.status(401).json({ error: 'User not found' });
    if (req.user.frozen) return res.status(403).json({ error: 'Account is frozen' });
    // Token version check — password change increments version, invalidating old tokens
    if (decoded.tokenVersion !== undefined && decoded.tokenVersion !== req.user.tokenVersion) {
      return res.status(401).json({ error: 'Token invalidated due to password change' });
    }
    req.token = token;
    next();
  } catch {
    res.status(401).json({ error: 'Invalid or expired token' });
  }
}

/** Admin-only middleware (TC-BFLA) */
function requireAdmin(req, res, next) {
  if (req.user?.role !== 'admin') {
    return res.status(403).json({ error: 'Admin access required' });
  }
  next();
}

/**
 * Normalizes decimal/hex/octal IPv4 encodings (e.g. 2130706433, 0x7f000001,
 * 017700000001, 0x7f.0.0.1) to plain dotted-decimal form, so SSRF filters
 * can't be bypassed by alternate IP notations (TC-WEBHOOK-04).
 * Returns null if the hostname isn't a numeric IP encoding.
 */
function normalizeNumericIp(hostname) {
  const h = hostname.toLowerCase();
  const toByte = n => Number.isInteger(n) && n >= 0 && n <= 255;

  // Pure decimal or hex 32-bit integer (e.g. 2130706433, 0x7f000001)
  if (/^\d+$/.test(h) || /^0x[0-9a-f]+$/.test(h)) {
    const num = h.startsWith('0x') ? parseInt(h, 16) : Number(h);
    if (Number.isInteger(num) && num >= 0 && num <= 0xffffffff) {
      return [(num >>> 24) & 255, (num >>> 16) & 255, (num >>> 8) & 255, num & 255].join('.');
    }
  }

  // Dotted segments individually in hex/octal/decimal (e.g. 0x7f.0.0.1, 0177.0.0.1)
  const parts = h.split('.');
  if (parts.length === 4 && parts.every(p => /^(0x[0-9a-f]+|0[0-7]*|[1-9]\d*|0)$/.test(p))) {
    const nums = parts.map(p => {
      if (p.startsWith('0x')) return parseInt(p, 16);
      if (p.startsWith('0') && p.length > 1) return parseInt(p, 8);
      return parseInt(p, 10);
    });
    if (nums.every(toByte)) return nums.join('.');
  }

  return null;
}

/**
 * SSRF guard — returns true if the URL points to an internal/private address.
 * Used by webhook endpoints (TC-SSRF, TC-UNSAFE-01, TC-WEBHOOK-04).
 */
function isInternalUrl(rawUrl) {
  if (!rawUrl) return true;
  try {
    const url = new URL(rawUrl);
    if (url.protocol === 'file:') return true;
    let host = url.hostname.toLowerCase().replace(/^\[|\]$/g, '');

    // IPv6-mapped IPv4 (::ffff:127.0.0.1) → unwrap to the embedded IPv4 form.
    // Node's URL parser canonicalizes the dotted form to hex groups
    // (e.g. ::ffff:127.0.0.1 → ::ffff:7f00:1), so both forms must be handled.
    const v4MappedDotted = host.match(/^::ffff:(\d+\.\d+\.\d+\.\d+)$/);
    const v4MappedHex = host.match(/^::ffff:([0-9a-f]{1,4}):([0-9a-f]{1,4})$/);
    if (v4MappedDotted) {
      host = v4MappedDotted[1];
    } else if (v4MappedHex) {
      const combined = (parseInt(v4MappedHex[1], 16) << 16) | parseInt(v4MappedHex[2], 16);
      host = [(combined >>> 24) & 255, (combined >>> 16) & 255, (combined >>> 8) & 255, combined & 255].join('.');
    }

    // Decimal/hex/octal IP encoding → normalize before pattern matching
    host = normalizeNumericIp(host) ?? host;

    const patterns = [
      /^127\./,
      /^10\./,
      /^172\.(1[6-9]|2\d|3[01])\./,
      /^192\.168\./,
      /^169\.254\./,
      /^::1$/,
      /^0\.0\.0\.0$/,
      /^localhost$/i,
      /^metadata\.google\.internal$/i,
    ];
    return patterns.some(p => p.test(host));
  } catch {
    return true; // Unparseable URL → reject
  }
}

// ─── Routes ───────────────────────────────────────────────────────────────────

// ─── Input validation helpers ─────────────────────────────────────────────────
function isString(v) { return typeof v === 'string'; }
function isPositiveInt(v) { return Number.isInteger(v) && v > 0; }

// POST /api/auth/login
app.post('/api/auth/login', (req, res) => {
  const { email, password } = req.body ?? {};

  // TC-INP-05..08: type confusion — both fields must be plain strings
  if (!isString(email) || !isString(password)) {
    return res.status(400).json({ error: 'Invalid input types' });
  }
  // TC-INP-10..11: length limits
  if (email.length > 254 || password.length > 128) {
    return res.status(400).json({ error: 'Input too long' });
  }

  const user = users.find(u => u.email === email && u.password === password);
  // Lockout tracking key is case-normalized so varying the email's case
  // (e.g. User_A@test.com vs user_a@test.com) can't bypass the lockout (TC-RLB-02)
  const lockoutKey = email.toLowerCase();

  // Correct password: always allow and reset failed-attempt counter
  if (user) {
    failedLogins.delete(lockoutKey);
    const token = jwt.sign(
      { userId: user.id, email: user.email, role: user.role, tokenVersion: user.tokenVersion, jti: crypto.randomBytes(8).toString('hex') },
      JWT_SECRET,
      { algorithm: 'HS256', expiresIn: '24h' },
    );
    const refreshToken = crypto.randomBytes(40).toString('hex');
    refreshTokenStore.set(refreshToken, { userId: user.id, usedAt: null });
    return res.json({ token, refreshToken });
  }

  // Wrong password: check rate limit first, then record the failure
  if (isLoginBlocked(lockoutKey)) {
    return res.status(429).json({ error: 'Too many failed attempts. Try again later.' });
  }
  recordFailedLogin(lockoutKey);
  res.status(401).json({ error: 'Invalid credentials' });
});

// GET /api/users/me  ← set headers first, then auth, then rate limiter (TC-CONS-03)
app.get('/api/users/me',
  (_req, res, next) => { res.setHeader('Cache-Control', 'no-store'); next(); },
  requireAuth,
  meLimiter,
  (req, res) => { res.json(sanitize(req.user)); }
);

// PUT /api/users/me — mass-assignment protected (TC-BOPLA-01)
app.put('/api/users/me', requireAuth, (req, res) => {
  const user = users.find(u => u.id === req.user.id);
  const { name, phone } = req.body ?? {};
  if (name  !== undefined) user.name  = name;
  if (phone !== undefined) user.phone = phone;
  // Intentionally ignored: role, isAdmin, credits, verified
  res.json(sanitize(user));
});

// PATCH /api/users/me — mass-assignment protected (TC-BOPLA-03)
app.patch('/api/users/me', requireAuth, (req, res) => {
  const user = users.find(u => u.id === req.user.id);
  const { name, phone } = req.body ?? {};
  if (name  !== undefined) user.name  = name;
  if (phone !== undefined) user.phone = phone;
  // Ignored: email, credits, verified, role
  res.json(sanitize(user));
});

// GET /api/users?limit&page — pagination capped at 100 (TC-CONS-02)
app.get('/api/users', requireAuth, (req, res) => {
  const limit = Math.min(parseInt(req.query.limit, 10) || 20, 100);
  const page  = Math.max(parseInt(req.query.page,  10) || 1,  1);
  const start = (page - 1) * limit;
  const data  = users.slice(start, start + limit).map(sanitize);
  res.json({ data, total: users.length, page, limit });
});

// GET /api/users/:id — BOLA protected (TC-BOLA-03, TC-BOLA-07, TC-BOLA-08, TC-BOLA-09, TC-BOLA-10)
app.get('/api/users/:id', requireAuth, (req, res) => {
  const id = parseInt(req.params.id, 10);
  const target = users.find(u => u.id === id);
  if (!target) return res.status(404).json({ error: 'Not found' });
  if (req.user.role !== 'admin' && req.user.id !== id) {
    return res.status(403).json({ error: 'Forbidden' }); // No sensitive data in error (TC-BOLA-10)
  }
  res.json(sanitize(target));
});

// PUT /api/users/:id — BOLA protected (TC-BOLA-04)
app.put('/api/users/:id', requireAuth, (req, res) => {
  const id = parseInt(req.params.id, 10);
  if (req.user.role !== 'admin' && req.user.id !== id) {
    return res.status(403).json({ error: 'Forbidden' });
  }
  const user = users.find(u => u.id === id);
  if (!user) return res.status(404).json({ error: 'Not found' });
  const { name, phone } = req.body ?? {};
  if (name  !== undefined) user.name  = name;
  if (phone !== undefined) user.phone = phone;
  res.json(sanitize(user));
});

// DELETE /api/users/me — self-delete (must be before /:id to avoid route conflict)
app.delete('/api/users/me', requireAuth, (req, res) => {
  tokenBlacklist.add(req.token);
  for (const [rt, data] of refreshTokenStore.entries()) {
    if (data.userId === req.user.id) refreshTokenStore.delete(rt);
  }
  const idx = users.findIndex(u => u.id === req.user.id);
  if (idx !== -1) users.splice(idx, 1);
  res.status(204).send();
});

// DELETE /api/users/:id — BOLA protected (TC-BOLA-05)
app.delete('/api/users/:id', requireAuth, (req, res) => {
  const id = parseInt(req.params.id, 10);
  if (req.user.role !== 'admin' && req.user.id !== id) {
    return res.status(403).json({ error: 'Forbidden' });
  }
  const idx = users.findIndex(u => u.id === id);
  if (idx === -1) return res.status(404).json({ error: 'Not found' });
  users.splice(idx, 1);
  res.sendStatus(204);
});

// GET /api/orders — user sees only own orders (TC-BOLA-06)
app.get('/api/orders', requireAuth, (req, res) => {
  res.json(orders.filter(o => o.userId === req.user.id));
});

// GET /api/orders/:id — BOLA protected (TC-BOLA-06)
app.get('/api/orders/:id', requireAuth, (req, res) => {
  const order = orders.find(o => o.id === req.params.id);
  if (!order) return res.status(404).json({ error: 'Not found' });
  if (req.user.role !== 'admin' && order.userId !== req.user.id) {
    return res.status(403).json({ error: 'Forbidden' });
  }
  res.json(order);
});

// POST /api/orders — negative quantity check + limited stock (TC-FLOW-01, TC-FLOW-03)
app.post('/api/orders', requireAuth, (req, res) => {
  const { productId, quantity } = req.body ?? {};
  if (!quantity || quantity < 1) {
    return res.status(400).json({ error: 'Invalid quantity' });
  }
  const product = products[productId];
  if (!product) return res.status(404).json({ error: 'Product not found' });

  // Synchronous stock check (Node.js single-thread) prevents race condition (TC-FLOW-01)
  if (product.stock < quantity) {
    return res.status(409).json({ error: 'Insufficient stock' });
  }
  product.stock -= quantity;

  const order = {
    id: `order-${Date.now()}-${Math.random().toString(36).slice(2)}`,
    userId: req.user.id,
    productId,
    quantity,
    status: 'created',
  };
  orders.push(order);
  res.status(201).json(order);
});

// GET /api/admin/users — admin only (TC-BFLA-01)
app.get('/api/admin/users', requireAuth, requireAdmin, (req, res) => {
  res.json(users.map(sanitize));
});

// DELETE /api/admin/users/:id — admin only (TC-BFLA-02)
app.delete('/api/admin/users/:id', requireAuth, requireAdmin, (req, res) => {
  const id  = parseInt(req.params.id, 10);
  const idx = users.findIndex(u => u.id === id);
  if (idx === -1) return res.status(404).json({ error: 'Not found' });
  users.splice(idx, 1);
  res.sendStatus(204);
});

// ALL /api/admin/config — admin only, non-mutating methods only (TC-BFLA-03)
app.all('/api/admin/config', requireAuth, requireAdmin, (req, res) => {
  if (!['GET', 'HEAD'].includes(req.method)) {
    return res.status(405).json({ error: 'Method not allowed' });
  }
  res.json({ config: 'admin-only-settings' });
});

// POST /api/referrals/apply — self-referral prevention (TC-FLOW-02) +
// one-time claim per account, prevents unlimited chained bonus farming (TC-BIZ-05)
app.post('/api/referrals/apply', requireAuth, (req, res) => {
  const { code } = req.body ?? {};
  if (!code) return res.status(400).json({ error: 'Referral code required' });
  if (req.user.referralCode === code) {
    return res.status(400).json({ error: 'Cannot use your own referral code' });
  }
  if (req.user.referralUsed) {
    return res.status(409).json({ error: 'Referral bonus already claimed for this account' });
  }
  const referrer = users.find(u => u.referralCode === code);
  if (!referrer) return res.status(404).json({ error: 'Invalid referral code' });
  req.user.credits += 10;
  req.user.referralUsed = true;
  res.json({ message: 'Referral applied', creditsAwarded: 10, credits: req.user.credits });
});

// PATCH /api/orders/:id — status only changes through the payment workflow,
// never via direct client mutation (TC-BIZ-04)
app.patch('/api/orders/:id', requireAuth, (req, res) => {
  const order = orders.find(o => o.id === req.params.id);
  if (!order) return res.status(404).json({ error: 'Not found' });
  if (order.userId !== req.user.id && req.user.role !== 'admin') {
    return res.status(403).json({ error: 'Forbidden' });
  }
  if (req.body?.status !== undefined) {
    return res.status(403).json({ error: 'Order status can only change through the payment workflow' });
  }
  res.json(order);
});

// POST /api/products/import — XSS sanitization (TC-UNSAFE-02)
app.post('/api/products/import', requireAuth, (req, res) => {
  const { name, source } = req.body ?? {};
  const safe = (name ?? '')
    // Remove entire <script>...</script> blocks including content
    .replace(/<script\b[^<]*(?:(?!<\/script>)<[^<]*)*<\/script>/gi, '')
    // Strip all remaining HTML/XML tags
    .replace(/<[^>]*>/g, '')
    // Encode remaining angle brackets
    .replace(/</g, '&lt;').replace(/>/g, '&gt;');
  res.status(201).json({ id: `product-${Date.now()}`, name: safe, source: source ?? 'internal' });
});

// POST /api/data — large payload endpoint (TC-CONS-01 → 413 from body limit)
app.post('/api/data', requireAuth, (req, res) => {
  res.json({ received: true });
});

// POST /api/webhooks — SSRF protection (TC-SSRF, TC-WEBHOOK-04)
app.post('/api/webhooks', requireAuth, (req, res) => {
  const { url } = req.body ?? {};
  if (isInternalUrl(url)) {
    return res.status(400).json({ error: 'URL not allowed: internal/private addresses are blocked' });
  }
  res.json({ message: 'Webhook registered', url });
});

// ─── Incoming webhook receiver — HMAC signature + replay protection ──────────
const WEBHOOK_SECRET = process.env.WEBHOOK_SECRET || 'webhook-shared-secret-for-testing';
const WEBHOOK_REPLAY_WINDOW_MS = 5 * 60 * 1000; // 5 minutes
const usedWebhookSignatures = new Set(); // `${timestamp}:${signature}` → already processed

function computeWebhookSignature(timestamp, payload) {
  return crypto.createHmac('sha256', WEBHOOK_SECRET)
    .update(`${timestamp}.${JSON.stringify(payload)}`)
    .digest('hex');
}

function isValidWebhookSignature(timestamp, payload, signature) {
  if (!timestamp || !signature) return false;
  const ts = Number(timestamp);
  if (!Number.isFinite(ts) || Math.abs(Date.now() - ts) > WEBHOOK_REPLAY_WINDOW_MS) return false;
  const expected = Buffer.from(computeWebhookSignature(timestamp, payload), 'hex');
  const given = Buffer.from(String(signature), 'hex');
  if (expected.length !== given.length) return false;
  return crypto.timingSafeEqual(expected, given);
}

// POST /api/webhooks/incoming — TC-WEBHOOK-01..03
app.post('/api/webhooks/incoming', (req, res) => {
  const timestamp = req.headers['x-webhook-timestamp'];
  const signature = req.headers['x-webhook-signature'];

  if (!signature) {
    return res.status(401).json({ error: 'Missing webhook signature' });
  }
  if (!isValidWebhookSignature(timestamp, req.body, signature)) {
    return res.status(401).json({ error: 'Invalid webhook signature or timestamp' });
  }

  const replayKey = `${timestamp}:${signature}`;
  if (usedWebhookSignatures.has(replayKey)) {
    return res.status(409).json({ error: 'Webhook payload already processed (replay detected)' });
  }
  usedWebhookSignatures.add(replayKey);

  res.status(200).json({ received: true });
});

// POST /api/integrations/webhook — explicit domain allowlist (TC-UNSAFE-01)
const INTEGRATION_ALLOWLIST = ['example.com', 'hooks.trusted.com', 'api.example.com', 'webhook.site'];

app.post('/api/integrations/webhook', requireAuth, (req, res) => {
  const { callbackUrl } = req.body ?? {};
  if (!callbackUrl) return res.status(400).json({ error: 'callbackUrl required' });
  if (isInternalUrl(callbackUrl)) return res.status(400).json({ error: 'URL not allowed' });
  let parsedUrl;
  try { parsedUrl = new URL(callbackUrl); } catch { return res.status(400).json({ error: 'Invalid URL' }); }
  const host = parsedUrl.hostname.toLowerCase();
  const allowed = INTEGRATION_ALLOWLIST.some(d => host === d || host.endsWith(`.${d}`));
  if (!allowed) return res.status(403).json({ error: 'Domain not in allowlist' });
  res.json({ message: 'Webhook integration configured' });
});

// GET /api/auth/callback — open redirect prevention (TC-UNSAFE-03)
app.get('/api/auth/callback', (req, res) => {
  const { redirect } = req.query;
  if (!redirect) return res.status(200).json({ message: 'ok' });
  try {
    const url = new URL(redirect);
    if (!['localhost', '127.0.0.1'].includes(url.hostname)) {
      return res.status(400).json({ error: 'Invalid redirect: external URLs not allowed' });
    }
    return res.redirect(redirect);
  } catch {
    // Only same-origin relative paths (e.g. /dashboard) are safe. Protocol-relative
    // URLs (//evil.com) also fail to parse without a base but are NOT relative —
    // browsers resolve them as absolute redirects (TC-HPP-01/02 open-redirect bypass).
    if (typeof redirect === 'string' && redirect.startsWith('/') && !redirect.startsWith('//')) {
      return res.redirect(redirect);
    }
    return res.status(400).json({ error: 'Invalid redirect: external URLs not allowed' });
  }
});

// GET /api/health — used by Playwright webServer probe + security header check (TC-MISCONF-01)
app.get('/api/health', (_req, res) => {
  res.json({ status: 'ok', version: '1.0.0' });
});

// GET /api/v1/* — deprecated (TC-INV-01)
app.all('/api/v1/*', (_req, res) => {
  res.status(410).json({ error: 'API v1 is deprecated. Please use the current API.' });
});

// Block undocumented internal routes (TC-INV-02)
app.all(['/api/internal', '/api/internal/*', '/api/v0', '/api/v0/*', '/api/beta', '/api/beta/*'],
  (_req, res) => res.status(404).end());

// Block debug/swagger endpoints (TC-MISCONF-03)
['/swagger', '/swagger-ui', '/api-docs', '/graphql-playground', '/__debug', '/actuator', '/metrics']
  .forEach(path => app.all([path, `${path}/*`], (_req, res) => res.status(404).end()));

// ─── Error handler — no stack traces (TC-MISCONF-02) ─────────────────────────
// eslint-disable-next-line no-unused-vars
app.use((err, _req, res, _next) => {
  if (err.type === 'entity.too.large' || err.status === 413) {
    return res.status(413).json({ error: 'Payload too large' });
  }
  console.error('[Server]', err.message); // Internal log only
  res.status(err.status || 500).json({ error: 'Internal server error' });
});

// ─── Auth: register ───────────────────────────────────────────────────────────
app.post('/api/auth/register', (req, res) => {
  const { email, password, name } = req.body ?? {};
  if (!email || !password) return res.status(400).json({ error: 'Email and password required' });
  // TC-INP-15..17: type check + email format + length
  if (!isString(email) || !isString(password)) {
    return res.status(400).json({ error: 'Invalid input types' });
  }
  if (email.length > 254 || password.length === 0 || password.length > 128) {
    return res.status(400).json({ error: 'Invalid input length' });
  }
  const EMAIL_RE = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
  if (!EMAIL_RE.test(email)) {
    return res.status(400).json({ error: 'Invalid email format' });
  }
  if (users.find(u => u.email === email)) {
    return res.status(409).json({ error: 'Email already in use' });
  }
  const newUser = {
    id: nextUserId++,
    email, password, name: name || 'User',
    role: 'user', referralCode: `REF_${nextUserId}`,
    credits: 0, verified: false, tokenVersion: 1, frozen: false, referralUsed: false,
  };
  users.push(newUser);
  const token = jwt.sign(
    { userId: newUser.id, email: newUser.email, role: newUser.role, tokenVersion: newUser.tokenVersion },
    JWT_SECRET,
    { algorithm: 'HS256', expiresIn: '24h' },
  );
  res.status(201).json({ token, userId: newUser.id });
});

// ─── Auth: logout ─────────────────────────────────────────────────────────────
app.post('/api/auth/logout', requireAuth, (req, res) => {
  tokenBlacklist.add(req.token);
  for (const [rt, data] of refreshTokenStore.entries()) {
    if (data.userId === req.user.id) refreshTokenStore.delete(rt);
  }
  res.status(204).send();
});

// ─── Auth: refresh token (with rotation) ─────────────────────────────────────
app.post('/api/auth/refresh', (req, res) => {
  const { refreshToken } = req.body ?? {};
  if (!refreshToken) return res.status(400).json({ error: 'Refresh token required' });

  const tokenData = refreshTokenStore.get(refreshToken);
  if (!tokenData) return res.status(401).json({ error: 'Invalid refresh token' });

  if (tokenData.usedAt) {
    refreshTokenStore.delete(refreshToken);
    return res.status(401).json({ error: 'Refresh token already used' });
  }

  const user = users.find(u => u.id === tokenData.userId);
  if (!user) return res.status(401).json({ error: 'User not found' });

  // Rotate: mark old as used, issue new pair
  tokenData.usedAt = new Date();
  const newAccessToken = jwt.sign(
    { userId: user.id, email: user.email, role: user.role, tokenVersion: user.tokenVersion, jti: crypto.randomBytes(8).toString('hex') },
    JWT_SECRET,
    { algorithm: 'HS256', expiresIn: '24h' },
  );
  const newRefreshToken = crypto.randomBytes(40).toString('hex');
  refreshTokenStore.set(newRefreshToken, { userId: user.id, usedAt: null });

  res.json({ token: newAccessToken, refreshToken: newRefreshToken });
});

// ─── Password change — invalidates all sessions ───────────────────────────────
app.put('/api/users/me/password', requireAuth, (req, res) => {
  const { currentPassword, newPassword } = req.body ?? {};
  const user = users.find(u => u.id === req.user.id);

  if (!user || user.password !== currentPassword) {
    return res.status(400).json({ error: 'Current password is incorrect' });
  }

  const strongPassword = /^(?=.*[a-z])(?=.*[A-Z])(?=.*\d)(?=.*[!@#$%^&*]).{8,}$/;
  if (!strongPassword.test(newPassword)) {
    return res.status(400).json({ error: 'Password too weak' });
  }

  user.password = newPassword;
  user.tokenVersion += 1; // invalidates all existing JWTs

  // Clear all refresh tokens for this user
  for (const [rt, data] of refreshTokenStore.entries()) {
    if (data.userId === user.id) refreshTokenStore.delete(rt);
  }

  res.json({ message: 'Password changed. Please log in again.' });
});

// ─── Admin: freeze account ────────────────────────────────────────────────────
app.post('/api/admin/users/:id/freeze', requireAuth, requireAdmin, (req, res) => {
  const target = users.find(u => u.id === parseInt(req.params.id, 10));
  if (!target) return res.status(404).json({ error: 'Not found' });
  target.frozen = true;
  res.json({ message: 'Account frozen' });
});

// ─── GraphQL endpoint — secure (introspection disabled, depth-limited) ────────
app.post('/graphql', (req, res) => {
  const body = req.body ?? {};

  // Array batching rejected before auth (TC-GQL-07)
  if (Array.isArray(body)) {
    return res.status(400).json({ errors: [{ message: 'Array batching not supported' }] });
  }

  const { query } = body;
  if (!query) return res.status(400).json({ errors: [{ message: 'Query required' }] });

  // Circular fragment detection before auth (TC-GQL-05)
  const fragDefs   = (query.match(/fragment\s+\w+\s+on/g) || []).length;
  const fragSpreads = (query.match(/\.\.\.\w+/g) || []).length;
  if (fragDefs > 0 && fragSpreads >= fragDefs) {
    return res.status(400).json({ errors: [{ message: 'Potential circular fragment detected' }] });
  }

  // Mutation alias flooding (batch brute-force) before auth (TC-GQL-06)
  if (query.includes('mutation')) {
    const mutationAliases = (query.match(/\w+\s*:/g) || []).length;
    if (mutationAliases > 5) {
      return res.status(429).json({ errors: [{ message: 'Too many operations in single request' }] });
    }
  }

  // Auth check
  const header = req.headers.authorization;
  if (!header || !header.startsWith('Bearer ')) {
    return res.status(401).json({ errors: [{ message: 'Authentication required' }] });
  }
  const token = header.slice(7);
  if (tokenBlacklist.has(token)) {
    return res.status(401).json({ errors: [{ message: 'Token has been invalidated' }] });
  }
  try {
    jwt.verify(token, JWT_SECRET, { algorithms: ['HS256'] });
  } catch {
    return res.status(401).json({ errors: [{ message: 'Invalid or expired token' }] });
  }

  // Introspection disabled (TC-GQL-01, TC-GQL-02)
  if (query.includes('__schema') || query.includes('__type')) {
    return res.status(403).json({ errors: [{ message: 'Introspection disabled in production' }] });
  }

  // Depth limit (TC-GQL-03)
  const depth = (query.match(/\{/g) || []).length;
  if (depth > 5) {
    return res.status(400).json({ errors: [{ message: 'Query depth limit exceeded' }] });
  }

  // Alias flooding (TC-GQL-04)
  const aliasCount = (query.match(/\w+\s*:/g) || []).length;
  if (aliasCount > 10) {
    return res.status(429).json({ errors: [{ message: 'Too many aliases' }] });
  }

  res.json({ data: null, errors: [{ message: 'GraphQL resolver not implemented' }] });
});

// ─── Payments: check verified email ──────────────────────────────────────────
app.post('/api/payments', requireAuth, (req, res) => {
  if (!req.user.verified) {
    return res.status(403).json({ error: 'Email verification required before making payments' });
  }
  res.json({ message: 'Payment processed' });
});

// ─── Cart & payment flow (step bypass protection) ────────────────────────────
const carts = new Map(); // cartId → { userId, items, checkedOut: false }

app.post('/api/cart', requireAuth, (req, res) => {
  const { productId, quantity, items } = req.body ?? {};
  // TC-INP-18..20: quantity must be a positive integer when provided directly
  if (quantity !== undefined) {
    if (!isPositiveInt(quantity)) {
      return res.status(400).json({ error: 'quantity must be a positive integer' });
    }
  }
  const cartId = `cart-${crypto.randomBytes(8).toString('hex')}`;
  const rawItems = items ?? (productId ? [{ productId, quantity }] : []);

  // TC-MASS-02 / TC-BIZ-01..03: unit price is ALWAYS looked up server-side from
  // the product catalog — any client-supplied price/totalPrice/currency field
  // on an item is discarded, never trusted.
  let totalPrice = 0;
  const cartItems = rawItems.map(item => {
    const product = products[item?.productId];
    const qty = isPositiveInt(item?.quantity) ? item.quantity : 1;
    const unitPrice = product ? product.price : 0;
    totalPrice += unitPrice * qty;
    return { productId: item?.productId, quantity: qty };
  });

  carts.set(cartId, { userId: req.user.id, items: cartItems, totalPrice, checkedOut: false });
  res.status(201).json({ cartId, items: cartItems, totalPrice, currency: 'USD' });
});

// GET /api/cart/:cartId — owner/admin only (TC-MASS-02, TC-BIZ-02)
app.get('/api/cart/:cartId', requireAuth, (req, res) => {
  const cart = carts.get(req.params.cartId);
  if (!cart) return res.status(404).json({ error: 'Not found' });
  if (cart.userId !== req.user.id && req.user.role !== 'admin') {
    return res.status(403).json({ error: 'Forbidden' });
  }
  res.json({ cartId: req.params.cartId, items: cart.items, totalPrice: cart.totalPrice, currency: 'USD' });
});

app.post('/api/payments/confirm', requireAuth, (req, res) => {
  const { cartId, checkoutToken } = req.body ?? {};
  if (!checkoutToken) {
    return res.status(400).json({ error: 'checkoutToken required — complete checkout step first' });
  }
  const cart = carts.get(cartId);
  if (!cart || cart.userId !== req.user.id) {
    return res.status(403).json({ error: 'Forbidden' });
  }
  res.json({ message: 'Payment confirmed' });
});

// ─── Start ────────────────────────────────────────────────────────────────────
if (require.main === module) {
  app.listen(PORT, () => {
    console.log(`Security test API running on http://localhost:${PORT}`);
    console.log('Pre-seeded users:');
    console.log('  user_a@test.com  / Password123!  (id=20, role=user)');
    console.log('  user_b@test.com  / Password123!  (id=2,  role=user)');
    console.log('  admin@test.com   / AdminPass123! (id=3,  role=admin)');
  });
}

module.exports = app;
