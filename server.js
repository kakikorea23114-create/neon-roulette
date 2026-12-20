import crypto from "node:crypto";
import path from "node:path";
import { fileURLToPath } from "node:url";
import express from "express";
import helmet from "helmet";
import rateLimit from "express-rate-limit";
import pg from "pg";

const { Pool } = pg;
const __dirname = path.dirname(fileURLToPath(import.meta.url));

const PORT = Number(process.env.PORT || 3000);
const SESSION_SECRET = process.env.SESSION_SECRET;
const DATABASE_URL = process.env.DATABASE_URL;
const ADMIN_TOKEN = process.env.ADMIN_TOKEN;
const SPIN_COST = 500;

if (!SESSION_SECRET || SESSION_SECRET.length < 32) {
  throw new Error("SESSION_SECRET must be at least 32 characters.");
}
if (!DATABASE_URL) {
  throw new Error("DATABASE_URL is required.");
}
if (!ADMIN_TOKEN || ADMIN_TOKEN.length < 12) {
  throw new Error("ADMIN_TOKEN must be at least 12 characters.");
}

const pool = new Pool({
  connectionString: DATABASE_URL,
  max: 20,
  idleTimeoutMillis: 30_000,
  connectionTimeoutMillis: 5_000,
  ssl: { rejectUnauthorized: false },
});

const PRIZES = Object.freeze([
  { id: "r1",   label: "1등", points: 10000, code: "PNT-10000", weight: 0.5,  dailyLimit: 2 },
  { id: "r2",   label: "2등", points: 5000,  code: "PNT-05000", weight: 2.0,  dailyLimit: 3 },
  { id: "r3",   label: "3등", points: 2000,  code: "PNT-02000", weight: 5.0,  dailyLimit: 3 },
  { id: "r4",   label: "4등", points: 1000,  code: "PNT-01000", weight: 10.0, dailyLimit: 5 },
  { id: "r5",   label: "5등", points: 500,   code: "PNT-00500", weight: 15.0, dailyLimit: 10 },
  { id: "miss", label: "꽝",  points: 0,     code: "PNT-00000", weight: 67.5, dailyLimit: Infinity },
]);

const UUID_RE =
  /^[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;

function getKstDateString(date = new Date()) {
  return new Intl.DateTimeFormat("en-CA", {
    timeZone: "Asia/Seoul",
    year: "numeric",
    month: "2-digit",
    day: "2-digit",
  }).format(date);
}

function signSession(userId) {
  const exp = Date.now() + 1000 * 60 * 60 * 24;
  const payload = Buffer.from(JSON.stringify({ uid: userId, exp })).toString("base64url");
  const sig = crypto
    .createHmac("sha256", SESSION_SECRET)
    .update(payload)
    .digest("base64url");
  return `${payload}.${sig}`;
}

function verifySession(token) {
  if (!token || typeof token !== "string") return null;
  const parts = token.split(".");
  if (parts.length !== 2) return null;
  const [payload, sig] = parts;
  const expected = crypto
    .createHmac("sha256", SESSION_SECRET)
    .update(payload)
    .digest("base64url");
  const a = Buffer.from(sig);
  const b = Buffer.from(expected);
  if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) return null;
  try {
    const data = JSON.parse(Buffer.from(payload, "base64url").toString("utf8"));
    if (!data.uid || Date.now() > data.exp) return null;
    return Number(data.uid);
  } catch {
    return null;
  }
}

function parseCookies(req) {
  const header = req.header("cookie") || "";
  return Object.fromEntries(
    header
      .split(";")
      .map((part) => part.trim())
      .filter(Boolean)
      .map((part) => {
        const idx = part.indexOf("=");
        return idx === -1 ? [part, ""] : [part.slice(0, idx), decodeURIComponent(part.slice(idx + 1))];
      })
  );
}

function requireAuth(req, res, next) {
  const cookies = parseCookies(req);
  const uid = verifySession(cookies.nr_session);
  if (!uid) return res.status(401).json({ error: "UNAUTHORIZED" });
  req.userId = uid;
  next();
}

function requireAdmin(req, res, next) {
  const supplied = String(req.header("x-admin-token") || "");
  const a = Buffer.from(supplied);
  const b = Buffer.from(ADMIN_TOKEN);
  if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) {
    return res.status(401).json({ error: "ADMIN_UNAUTHORIZED" });
  }
  next();
}

function weightedPick(candidates) {
  const total = candidates.reduce((acc, p) => acc + p.weight, 0);
  if (total <= 0) return null;
  const roll = (crypto.randomInt(0, 1_000_000) / 1_000_000) * total;
  let cursor = 0;
  for (const p of candidates) {
    cursor += p.weight;
    if (roll <= cursor) return p;
  }
  return candidates[candidates.length - 1];
}

const app = express();
app.set("trust proxy", 1);
app.use(helmet({ contentSecurityPolicy: false }));
app.use(express.json({ limit: "16kb" }));
app.use(express.static(path.join(__dirname, "public")));

app.get("/admin", (req, res) => {
  res.sendFile(path.join(__dirname, "public", "admin.html"));
});

const spinLimiter = rateLimit({
  windowMs: 60_000,
  max: 25,
  standardHeaders: true,
  legacyHeaders: false,
  keyGenerator: (req) => {
    const cookies = parseCookies(req);
    const uid = verifySession(cookies.nr_session);
    return uid ? `u:${uid}` : req.ip;
  },
  message: { error: "RATE_LIMIT_EXCEEDED" },
});

app.post("/api/auth/demo-login", async (req, res) => {
  const username = String(req.body?.username || "").trim().toLowerCase();
  if (!/^[a-z0-9_-]{3,24}$/.test(username)) {
    return res.status(400).json({ error: "INVALID_USERNAME" });
  }
  const client = await pool.connect();
  try {
    await client.query("BEGIN");
    const existing = await client.query(
      "SELECT id, is_blocked, points, username FROM users WHERE username = $1 FOR UPDATE",
      [username]
    );
    let user = existing.rows[0];
    if (!user) {
      const inserted = await client.query(
        "INSERT INTO users (username, points, is_blocked) VALUES ($1, 1000, false) RETURNING id, is_blocked, points, username",
        [username]
      );
      user = inserted.rows[0];
    }
    if (user.is_blocked) {
      await client.query("ROLLBACK");
      return res.status(403).json({ error: "USER_BLOCKED" });
    }
    await client.query("COMMIT");
    const token = signSession(user.id);
    res.cookie("nr_session", token, {
      httpOnly: true,
      sameSite: "lax",
      secure: process.env.NODE_ENV === "production",
      maxAge: 1000 * 60 * 60 * 24,
    });
    res.json({ ok: true, user });
  } catch (err) {
    await client.query("ROLLBACK");
    res.status(500).json({ error: "LOGIN_FAILED", detail: err.message });
  } finally {
    client.release();
  }
});

app.get("/api/me", requireAuth, async (req, res) => {
  try {
    const r = await pool.query(
      "SELECT id, username, points, is_blocked FROM users WHERE id = $1",
      [req.userId]
    );
    if (!r.rows[0]) return res.status(404).json({ error: "USER_NOT_FOUND" });
    res.json({ ok: true, user: r.rows[0] });
  } catch (err) {
    res.status(500).json({ error: "ME_FAILED", detail: err.message });
  }
});

app.post("/api/spin", requireAuth, spinLimiter, async (req, res) => {
  const rawRequestId = String(req.body?.requestId || crypto.randomUUID());
  const requestId = UUID_RE.test(rawRequestId) ? rawRequestId : crypto.randomUUID();
  const drawDate = getKstDateString();
  const client = await pool.connect();
  try {
    await client.query("BEGIN");
    const uRes = await client.query(
      "SELECT id, points, is_blocked FROM users WHERE id = $1 FOR UPDATE",
      [req.userId]
    );
    const user = uRes.rows[0];
    if (!user) {
      await client.query("ROLLBACK");
      return res.status(404).json({ error: "USER_NOT_FOUND" });
    }
    if (user.is_blocked) {
      await client.query("ROLLBACK");
      return res.status(403).json({ error: "USER_BLOCKED" });
    }
    if (user.points < SPIN_COST) {
      await client.query("ROLLBACK");
      return res.status(400).json({ error: "INSUFFICIENT_POINTS" });
    }

    const todayCountsRes = await client.query(
      "SELECT prize_id, COUNT(*)::int AS cnt FROM roulette_spins WHERE draw_date = $1 GROUP BY prize_id",
      [drawDate]
    );
    const countMap = new Map(todayCountsRes.rows.map((r) => [r.prize_id, r.cnt]));
    const candidates = PRIZES.filter((p) => (countMap.get(p.id) || 0) < p.dailyLimit);
    const prize = weightedPick(candidates) || PRIZES[PRIZES.length - 1];

    const nextPoints = user.points - SPIN_COST + prize.points;
    await client.query("UPDATE users SET points = $1 WHERE id = $2", [nextPoints, user.id]);
    await client.query(
      "INSERT INTO point_ledger (user_id, delta, reason, request_id) VALUES ($1, $2, $3, $4) ON CONFLICT DO NOTHING",
      [user.id, -SPIN_COST, "SPIN_COST", `${requestId}:cost`]
    );
    if (prize.points > 0) {
      await client.query(
        "INSERT INTO point_ledger (user_id, delta, reason, request_id) VALUES ($1, $2, $3, $4) ON CONFLICT DO NOTHING",
        [user.id, prize.points, "SPIN_PRIZE", `${requestId}:prize`]
      );
    }
    await client.query(
      "INSERT INTO roulette_spins (request_id, user_id, draw_date, prize_id, prize_code, points_awarded, ip_address) VALUES ($1, $2, $3, $4, $5, $6, $7) ON CONFLICT DO NOTHING",
      [requestId, user.id, drawDate, prize.id, prize.code, prize.points, req.ip]
    );
    await client.query("COMMIT");
    res.json({ ok: true, prize, points: nextPoints, requestId });
  } catch (err) {
    await client.query("ROLLBACK");
    res.status(500).json({ error: "SPIN_FAILED", detail: err.message });
  } finally {
    client.release();
  }
});

app.post("/api/admin/grant", requireAdmin, async (req, res) => {
  const userId = Number(req.body?.userId);
  const delta = Number(req.body?.delta);
  if (!Number.isInteger(userId) || !Number.isFinite(delta) || delta === 0) {
    return res.status(400).json({ error: "INVALID_PAYLOAD" });
  }
  const client = await pool.connect();
  try {
    await client.query("BEGIN");
    const uRes = await client.query(
      "UPDATE users SET points = points + $1 WHERE id = $2 RETURNING id, username, points",
      [delta, userId]
    );
    if (!uRes.rows[0]) {
      await client.query("ROLLBACK");
      return res.status(404).json({ error: "USER_NOT_FOUND" });
    }
    await client.query(
      "INSERT INTO point_ledger (user_id, delta, reason, request_id) VALUES ($1, $2, $3, $4)",
      [userId, delta, "ADMIN_GRANT", crypto.randomUUID()]
    );
    await client.query("COMMIT");
    res.json({ ok: true, user: uRes.rows[0] });
  } catch (err) {
    await client.query("ROLLBACK");
    res.status(500).json({ error: "GRANT_FAILED", detail: err.message });
  } finally {
    client.release();
  }
});

app.get("/health", async (req, res) => {
  try {
    await pool.query("SELECT 1");
    res.json({ ok: true });
  } catch (err) {
    res.status(500).json({ ok: false, error: err.message });
  }
});
app.get("/api/roulette/state", requireAuth, async (req, res) => {
  try {
    const r = await pool.query(
      "SELECT id, username, points, is_blocked FROM users WHERE id = $1",
      [req.userId]
    );
    if (!r.rows[0]) return res.status(404).json({ error: "USER_NOT_FOUND" });
    res.json({ ok: true, user: r.rows[0], points: r.rows[0].points });
  } catch (err) {
    res.status(500).json({ error: "STATE_FAILED", detail: err.message });
  }
});
app.listen(PORT, () => {
  console.log(`Safe Roulette running on :${PORT}`);
});
