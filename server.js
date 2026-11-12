const express = require("express");
const session = require("express-session");
const SQLiteStore = require("better-sqlite3");
const bcrypt = require("bcryptjs");
const helmet = require("helmet");
const rateLimit = require("express-rate-limit");
const path = require("path");
require("dotenv").config?.();

const app = express();
const PORT = Number(process.env.PORT || 3000);
const SECRET = process.env.SESSION_SECRET;
if (!SECRET || SECRET.length < 32) {
  console.error("ضع SESSION_SECRET بطول 32 حرفاً على الأقل في متغيرات البيئة.");
  process.exit(1);
}
if (!process.env.ADMIN_PASSWORD || process.env.ADMIN_PASSWORD.length < 12) {
  console.error("ضع ADMIN_PASSWORD قوية بطول 12 حرفاً على الأقل.");
  process.exit(1);
}

const db = new SQLiteStore("data.sqlite");
db.pragma("journal_mode = WAL");
db.exec(`
CREATE TABLE IF NOT EXISTS users (
 id INTEGER PRIMARY KEY AUTOINCREMENT,
 username TEXT NOT NULL UNIQUE,
 password_hash TEXT NOT NULL,
 role TEXT NOT NULL DEFAULT 'user',
 created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS campaigns (
 id INTEGER PRIMARY KEY AUTOINCREMENT,
 title TEXT NOT NULL,
 description TEXT NOT NULL,
 status TEXT NOT NULL DEFAULT 'draft',
 created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
`);

const adminName = process.env.ADMIN_USERNAME || "admin";
const adminExists = db.prepare("SELECT id FROM users WHERE username=?").get(adminName);
if (!adminExists) {
  const hash = bcrypt.hashSync(process.env.ADMIN_PASSWORD, 12);
  db.prepare("INSERT INTO users(username,password_hash,role) VALUES(?,?, 'admin')")
    .run(adminName, hash);
}

app.use(helmet({ contentSecurityPolicy: false }));
app.use(express.json({ limit: "20kb" }));
app.use(session({
  name: "umg.sid",
  secret: SECRET,
  resave: false,
  saveUninitialized: false,
  cookie: {
    httpOnly: true,
    sameSite: "lax",
    secure: process.env.NODE_ENV === "production",
    maxAge: 1000 * 60 * 60 * 8
  }
}));
app.use(express.static(path.join(__dirname, "public")));

const authLimiter = rateLimit({ windowMs: 15 * 60 * 1000, limit: 12, standardHeaders: true, legacyHeaders: false });
const requireUser = (req, res, next) => req.session.user ? next() : res.status(401).json({ error: "يلزم تسجيل الدخول." });
const requireAdmin = (req, res, next) => req.session.user?.role === "admin" ? next() : res.status(403).json({ error: "هذه الصفحة للإدارة فقط." });

app.get("/api/me", (req, res) => {
  if (!req.session.user) return res.json({ user: null });
  res.json({ user: req.session.user });
});

app.post("/api/register", authLimiter, async (req, res) => {
  const username = String(req.body.username || "").trim();
  const password = String(req.body.password || "");
  if (!/^[\p{L}\p{N}_-]{3,24}$/u.test(username))
    return res.status(400).json({ error: "اسم المستخدم يجب أن يكون من 3 إلى 24 حرفاً أو رقماً." });
  if (password.length < 12)
    return res.status(400).json({ error: "استخدم كلمة مرور من 12 حرفاً على الأقل." });
  const hash = await bcrypt.hash(password, 12);
  try {
    const info = db.prepare("INSERT INTO users(username,password_hash) VALUES(?,?)").run(username, hash);
    req.session.user = { id: Number(info.lastInsertRowid), username, role: "user" };
    res.status(201).json({ user: req.session.user });
  } catch {
    res.status(409).json({ error: "اسم المستخدم مستخدم مسبقاً." });
  }
});

app.post("/api/login", authLimiter, async (req, res) => {
  const username = String(req.body.username || "").trim();
  const password = String(req.body.password || "");
  const user = db.prepare("SELECT id,username,password_hash,role FROM users WHERE username=?").get(username);
  if (!user || !(await bcrypt.compare(password, user.password_hash)))
    return res.status(401).json({ error: "اسم المستخدم أو كلمة المرور غير صحيحة." });
  req.session.user = { id: user.id, username: user.username, role: user.role };
  res.json({ user: req.session.user });
});

app.post("/api/logout", (req, res) => req.session.destroy(() => res.json({ ok: true })));

app.get("/api/campaigns", (req, res) => {
  const rows = db.prepare("SELECT id,title,description,status,created_at FROM campaigns WHERE status='published' ORDER BY id DESC").all();
  res.json({ campaigns: rows });
});

app.get("/api/admin/users", requireUser, requireAdmin, (req, res) => {
  res.json({ users: db.prepare("SELECT id,username,role,created_at FROM users ORDER BY id DESC").all() });
});

app.get("/api/admin/campaigns", requireUser, requireAdmin, (req, res) => {
  res.json({ campaigns: db.prepare("SELECT * FROM campaigns ORDER BY id DESC").all() });
});

app.post("/api/admin/campaigns", requireUser, requireAdmin, (req, res) => {
  const title = String(req.body.title || "").trim().slice(0, 90);
  const description = String(req.body.description || "").trim().slice(0, 500);
  if (!title || !description) return res.status(400).json({ error: "أدخل عنوان الحملة ووصفها." });
  const info = db.prepare("INSERT INTO campaigns(title,description,status) VALUES(?,?,'draft')").run(title, description);
  res.status(201).json({ id: Number(info.lastInsertRowid), status: "draft" });
});

app.patch("/api/admin/campaigns/:id/publish", requireUser, requireAdmin, (req, res) => {
  const info = db.prepare("UPDATE campaigns SET status='published' WHERE id=?").run(Number(req.params.id));
  if (!info.changes) return res.status(404).json({ error: "الحملة غير موجودة." });
  res.json({ ok: true });
});

app.delete("/api/admin/campaigns/:id", requireUser, requireAdmin, (req, res) => {
  db.prepare("DELETE FROM campaigns WHERE id=?").run(Number(req.params.id));
  res.json({ ok: true });
});

app.listen(PORT, () => console.log(`UMG demo running on http://localhost:${PORT}`));
