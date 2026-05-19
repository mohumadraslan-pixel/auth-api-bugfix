require("dotenv").config();
const express = require("express");
const bcrypt = require("bcryptjs");
const jwt = require("jsonwebtoken");
const cors = require("cors");
const Database = require("better-sqlite3");

const app = express();
app.use(express.json());
app.use(cors());

// In-memory SQLite for tests
const db = new Database(":memory:");

db.exec(`
  CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT UNIQUE NOT NULL,
    password_hash TEXT NOT NULL,
    email TEXT UNIQUE NOT NULL,
    reset_token TEXT
  );
  CREATE TABLE IF NOT EXISTS invalidated_tokens (
    token TEXT PRIMARY KEY,
    invalidated_at TEXT NOT NULL
  );
`);

// ── BUG-1: JWT secret hardcoded instead of using env var ─────────────────────
// FIXME: should be: const JWT_SECRET = process.env.JWT_SECRET;
const JWT_SECRET = "secret";

// ── Helpers ───────────────────────────────────────────────────────────────────

function generateToken(userId) {
  // ── BUG-3: Token expiry is 30 days — catastrophically long for a banking API
  // FIXME: should be "15m" for access tokens
  return jwt.sign({ sub: userId }, JWT_SECRET, { expiresIn: "30d" });
}

function verifyToken(req, res, next) {
  const auth = req.headers.authorization;
  if (!auth || !auth.startsWith("Bearer ")) {
    return res.status(401).json({ error: "Missing token" });
  }
  const token = auth.slice(7);
  try {
    const payload = jwt.verify(token, JWT_SECRET);
    req.userId = payload.sub;
    req.token = token;
    next();
  } catch {
    res.status(401).json({ error: "Invalid or expired token" });
  }
}

// ── Routes ────────────────────────────────────────────────────────────────────

// POST /register
app.post("/register", async (req, res) => {
  const { username, password, email } = req.body;
  if (!username || !password || !email) {
    return res.status(400).json({ error: "username, password, email required" });
  }
  const hash = await bcrypt.hash(password, 10);
  try {
    db.prepare("INSERT INTO users (username, password_hash, email) VALUES (?, ?, ?)").run(username, hash, email);
    res.status(201).json({ message: "User created" });
  } catch {
    res.status(409).json({ error: "Username or email already exists" });
  }
});

// POST /login
app.post("/login", async (req, res) => {
  const { username, password } = req.body;
  if (!username || !password) {
    return res.status(400).json({ error: "username and password required" });
  }

  // ── BUG-4: SQL injection via string concatenation ─────────────────────────
  // FIXME: should use parameterized query:
  //   db.prepare("SELECT * FROM users WHERE username = ?").get(username)
  const user = db.prepare(`SELECT * FROM users WHERE username = '${username}'`).get();

  if (!user) {
    return res.status(401).json({ error: "Invalid credentials" });
  }

  // ── BUG-2: bcrypt.compare called with args REVERSED (password, hash) → (hash, password)
  // FIXME: should be bcrypt.compare(password, user.password_hash)
  const valid = await bcrypt.compare(user.password_hash, password);

  if (!valid) {
    return res.status(401).json({ error: "Invalid credentials" });
  }

  const token = generateToken(user.id);
  res.json({ token, user: { id: user.id, username: user.username, email: user.email } });
});

// GET /profile (protected)
app.get("/profile", verifyToken, (req, res) => {
  const user = db.prepare("SELECT id, username, email FROM users WHERE id = ?").get(req.userId);
  if (!user) return res.status(404).json({ error: "User not found" });
  res.json({ user });
});

// POST /logout (protected)
app.post("/logout", verifyToken, (req, res) => {
  db.prepare("INSERT OR IGNORE INTO invalidated_tokens (token, invalidated_at) VALUES (?, ?)").run(
    req.token,
    new Date().toISOString()
  );
  res.json({ message: "Logged out" });
});

// POST /reset-password
app.post("/reset-password", async (req, res) => {
  const { resetToken, newPassword } = req.body;
  if (!resetToken || !newPassword) {
    return res.status(400).json({ error: "resetToken and newPassword required" });
  }

  const user = db.prepare("SELECT * FROM users WHERE reset_token = ?").get(resetToken);
  if (!user) return res.status(400).json({ error: "Invalid or expired reset token" });

  const newHash = await bcrypt.hash(newPassword, 10);

  // ── BUG-5: Password reset doesn't invalidate existing JWT tokens ──────────
  // After password reset, old tokens should be invalidated.
  // FIXME: insert all existing tokens for this user into invalidated_tokens,
  //   or bump a token_version column so all old JWTs are rejected.
  db.prepare("UPDATE users SET password_hash = ?, reset_token = NULL WHERE id = ?").run(newHash, user.id);

  res.json({ message: "Password reset successful" });
});

// POST /request-reset (helper to set reset token in tests)
app.post("/request-reset", (req, res) => {
  const { email } = req.body;
  const user = db.prepare("SELECT * FROM users WHERE email = ?").get(email);
  if (!user) return res.status(404).json({ error: "Email not found" });
  const token = require("crypto").randomBytes(32).toString("hex");
  db.prepare("UPDATE users SET reset_token = ? WHERE id = ?").run(token, user.id);
  res.json({ resetToken: token });
});

module.exports = { app, db };
