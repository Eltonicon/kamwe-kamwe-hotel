require('dotenv').config();
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const express = require('express');
const cors = require('cors');
const { DatabaseSync } = require('node:sqlite');

const app = express();
const PORT = process.env.PORT || 3000;
const ADMIN_PASSCODE = process.env.ADMIN_PASSCODE || 'change-this-passcode';
const ADMIN_TOKEN_SECRET = process.env.ADMIN_TOKEN_SECRET || 'change-this-secret';
const DB_PATH = process.env.DB_PATH || path.join(__dirname, 'data', 'kamwe.db');

fs.mkdirSync(path.dirname(DB_PATH), { recursive: true });
const db = new DatabaseSync(DB_PATH);

db.exec(`
  CREATE TABLE IF NOT EXISTS orders (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    guest_name TEXT NOT NULL,
    phone TEXT NOT NULL,
    room_or_table TEXT NOT NULL,
    service_type TEXT NOT NULL,
    items_json TEXT NOT NULL,
    total_ugx INTEGER NOT NULL DEFAULT 0,
    status TEXT NOT NULL DEFAULT 'pending',
    notes TEXT DEFAULT '',
    created_at TEXT NOT NULL DEFAULT (datetime('now'))
  );
`);

const ALLOWED_ORIGINS = [
  'https://kamwe-kamwe-hotel-ocip.onrender.com',
  'http://localhost:3000',
  'http://127.0.0.1:5500'
];

app.use(cors({
  origin(origin, callback) {
    if (!origin || ALLOWED_ORIGINS.includes(origin)) return callback(null, true);
    return callback(new Error('Origin not allowed'));
  }
}));
app.use(express.json({ limit: '256kb' }));

function signToken(payload) {
  const body = Buffer.from(JSON.stringify(payload)).toString('base64url');
  const sig = crypto.createHmac('sha256', ADMIN_TOKEN_SECRET).update(body).digest('base64url');
  return `${body}.${sig}`;
}

function verifyToken(token) {
  if (!token || !token.includes('.')) return null;
  const [body, sig] = token.split('.');
  const expected = crypto.createHmac('sha256', ADMIN_TOKEN_SECRET).update(body).digest('base64url');
  if (!crypto.timingSafeEqual(Buffer.from(sig), Buffer.from(expected))) return null;
  const data = JSON.parse(Buffer.from(body, 'base64url').toString('utf8'));
  if (Date.now() > data.exp) return null;
  return data;
}

function requireAdmin(req, res, next) {
  const auth = req.headers.authorization || '';
  const token = auth.startsWith('Bearer ') ? auth.slice(7) : '';
  if (!verifyToken(token)) {
    return res.status(401).json({ error: 'Unauthorized' });
  }
  return next();
}

// Public guest endpoint (called by index.html / PWABuilder APK)
app.post('/api/orders', (req, res) => {
  const { guest_name, phone, room_or_table, service_type, items, total_ugx, notes } = req.body || {};
  if (!guest_name || !phone || !room_or_table || !Array.isArray(items) || items.length === 0) {
    return res.status(400).json({ error: 'Missing required guest or order fields.' });
  }

  const stmt = db.prepare(`
    INSERT INTO orders (guest_name, phone, room_or_table, service_type, items_json, total_ugx, notes)
    VALUES (?, ?, ?, ?, ?, ?, ?)
  `);
  const info = stmt.run(
    String(guest_name).trim(),
    String(phone).trim(),
    String(room_or_table).trim(),
    String(service_type || 'Order').trim(),
    JSON.stringify(items),
    Number(total_ugx) || 0,
    String(notes || '').trim()
  );

  return res.status(201).json({ id: info.lastInsertRowid, status: 'pending' });
});

// Staff login
app.post('/api/admin/login', (req, res) => {
  const { passcode } = req.body || {};
  if (typeof passcode !== 'string' || passcode !== ADMIN_PASSCODE) {
    return res.status(401).json({ error: 'Invalid passcode' });
  }
  const token = signToken({ role: 'admin', exp: Date.now() + 1000 * 60 * 60 * 12 });
  return res.json({ token });
});

// Protected staff routes
app.get('/api/admin/orders', requireAdmin, (req, res) => {
  const rows = db.prepare('SELECT * FROM orders ORDER BY id DESC').all().map((row) => ({
    ...row,
    items: JSON.parse(row.items_json)
  }));
  return res.json({ orders: rows });
});

app.patch('/api/admin/orders/:id', requireAdmin, (req, res) => {
  const allowed = ['pending', 'preparing', 'completed', 'cancelled'];
  const status = String(req.body?.status || '');
  if (!allowed.includes(status)) {
    return res.status(400).json({ error: 'Invalid status' });
  }
  const info = db.prepare('UPDATE orders SET status = ? WHERE id = ?').run(status, Number(req.params.id));
  if (info.changes === 0) return res.status(404).json({ error: 'Order not found' });
  return res.json({ ok: true, status });
});

// Serve standalone admin dashboard only from this service
app.use(express.static(path.join(__dirname, 'public')));

app.listen(PORT, () => {
  console.log(`Kamwe Kamwe API running on port ${PORT}`);
});