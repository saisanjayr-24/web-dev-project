require("dotenv").config();
const path = require("path");
const express = require("express");
const helmet = require("helmet");
const cors = require("cors");
const cookieParser = require("cookie-parser");
const rateLimit = require("express-rate-limit");
const { configured: SUPABASE_CONFIGURED, createSupabase } = require("./supabase");

const PROD = process.env.NODE_ENV === "production";
const PORT = process.env.PORT || 3000;
const ACCESS_COOKIE = "ph_access";
const REFRESH_COOKIE = "ph_refresh";
const REFRESH_MAX_AGE = 30 * 24 * 60 * 60 * 1000;

const app = express();
app.set("trust proxy", 1);
app.use(
  helmet({
    contentSecurityPolicy: {
      directives: {
        defaultSrc: ["'self'"],
        scriptSrc: ["'self'", "'unsafe-inline'"],
        styleSrc: ["'self'", "'unsafe-inline'", "https://fonts.googleapis.com"],
        fontSrc: ["https://fonts.gstatic.com"],
        imgSrc: ["'self'", "data:"],
        connectSrc: ["'self'"],
        upgradeInsecureRequests: null,
      },
    },
  })
);
if (process.env.CLIENT_ORIGIN) {
  app.use(cors({ origin: process.env.CLIENT_ORIGIN, credentials: true }));
}
app.use(express.json({ limit: "10kb" }));
app.use(cookieParser());
app.use("/api", rateLimit({ windowMs: 15 * 60 * 1000, max: 200, standardHeaders: true, legacyHeaders: false }));
app.use("/api/auth", rateLimit({ windowMs: 15 * 60 * 1000, max: 40, standardHeaders: true, legacyHeaders: false, message: { error: "Too many requests. Try again in a few minutes." } }));

// ---------- helpers ----------
const wrap = (fn) => (req, res, next) => fn(req, res, next).catch(next);
const bad = (res, msg, status = 400) => res.status(status).json({ error: msg });
const str = (v, max) => typeof v === "string" && v.length > 0 && v.length <= max;
const normEmail = (v) => (str(v, 254) ? v.trim().toLowerCase() : "");
const validEmail = (e) => /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(e);
const weakPassword = (p) => !str(p, 72) || p.length < 8 || !/\d/.test(p) || !/[a-z]/i.test(p);
const PASSWORD_MSG = "Use 8 to 72 characters with at least one letter and one number.";
const publicUser = (user) => ({
  id: user.id,
  name: user.user_metadata?.name || user.email?.split("@")[0] || "PitchHub user",
  email: user.email,
  verified: Boolean(user.email_confirmed_at || user.confirmed_at),
});

function siteUrl(req) {
  return (process.env.SITE_URL || `${req.protocol}://${req.get("host")}`).replace(/\/$/, "");
}

function setSession(res, session) {
  const options = {
    httpOnly: true,
    sameSite: "lax",
    secure: PROD,
    path: "/",
  };
  res.cookie(ACCESS_COOKIE, session.access_token, {
    ...options,
    maxAge: Math.max(Number(session.expires_in) || 3600, 60) * 1000,
  });
  res.cookie(REFRESH_COOKIE, session.refresh_token, {
    ...options,
    maxAge: REFRESH_MAX_AGE,
  });
}

function clearSession(res) {
  const options = { httpOnly: true, sameSite: "lax", secure: PROD, path: "/" };
  res.clearCookie(ACCESS_COOKIE, options);
  res.clearCookie(REFRESH_COOKIE, options);
}

const requireAuth = wrap(async (req, res, next) => {
  if (!SUPABASE_CONFIGURED) return bad(res, "Authentication service is not configured.", 503);
  const client = createSupabase();
  const accessToken = req.cookies[ACCESS_COOKIE];
  const refreshToken = req.cookies[REFRESH_COOKIE];
  let user = null;

  if (accessToken) {
    const result = await client.auth.getUser(accessToken);
    if (!result.error) user = result.data.user;
  }
  if (!user && refreshToken) {
    const result = await client.auth.refreshSession({ refresh_token: refreshToken });
    if (!result.error && result.data.session) {
      setSession(res, result.data.session);
      user = result.data.user;
      req.supabase = createSupabase(result.data.session.access_token);
    }
  }
  if (!user) {
    clearSession(res);
    return bad(res, "Please log in.", 401);
  }
  req.authUser = user;
  req.supabase ||= createSupabase(accessToken);
  next();
});

function authFailure(res, error) {
  const message = String(error?.message || "").toLowerCase();
  if (message.includes("email not confirmed")) {
    return bad(res, "Verify your email using the code we sent before logging in.", 403);
  }
  if (message.includes("invalid login credentials")) {
    return bad(res, "Email or password is incorrect.", 401);
  }
  if (message.includes("already registered") || message.includes("already been registered")) {
    return bad(res, "That email already has an account. Log in instead.", 409);
  }
  console.error("Supabase Auth request failed:", error?.code || "unknown");
  return bad(res, "Authentication or email delivery is temporarily unavailable.", 503);
}

// ---------- auth routes ----------
app.post("/api/auth/signup", wrap(async (req, res) => {
  const { name, password } = req.body || {};
  const email = normEmail(req.body?.email);
  if (!str(name, 60) || name.trim().length < 2) return bad(res, "Enter your name.");
  if (!validEmail(email)) return bad(res, "Enter a valid email address.");
  if (weakPassword(password)) return bad(res, PASSWORD_MSG);
  if (!SUPABASE_CONFIGURED) return bad(res, "Set SUPABASE_URL and SUPABASE_ANON_KEY in the deployment settings.", 503);
  const { data, error } = await createSupabase().auth.signUp({
    email,
    password,
    options: {
      data: { name: name.trim() },
      emailRedirectTo: `${siteUrl(req)}/#account`,
    },
  });
  if (error) return authFailure(res, error);
  if (data.user?.identities?.length === 0) return bad(res, "That email already has an account. Log in instead.", 409);
  if (data.session) setSession(res, data.session);
  res.json(data.session ? { user: publicUser(data.user) } : { step: "verify-email" });
}));

app.post("/api/auth/verify-email", wrap(async (req, res) => {
  const email = normEmail(req.body?.email);
  const code = typeof req.body?.code === "string" ? req.body.code.trim() : "";
  if (!validEmail(email) || !/^\d{6}$/.test(code)) return bad(res, "Enter the email address and 6-digit code.");
  if (!SUPABASE_CONFIGURED) return bad(res, "Authentication service is not configured.", 503);
  const { data, error } = await createSupabase().auth.verifyOtp({ email, token: code, type: "signup" });
  if (error || !data.session || !data.user) return bad(res, "That code is invalid or expired. Request a new one.", 401);
  setSession(res, data.session);
  res.json({ user: publicUser(data.user) });
}));

app.post("/api/auth/login", wrap(async (req, res) => {
  const email = normEmail(req.body?.email);
  const password = req.body?.password;
  if (!validEmail(email) || !str(password, 72)) return bad(res, "Enter a valid email and password.");
  if (!SUPABASE_CONFIGURED) return bad(res, "Authentication service is not configured.", 503);
  const { data, error } = await createSupabase().auth.signInWithPassword({ email, password });
  if (error) return authFailure(res, error);
  if (!data.session || !data.user) return bad(res, "Could not create a login session.", 503);
  setSession(res, data.session);
  res.json({ user: publicUser(data.user) });
}));

app.post("/api/auth/resend", wrap(async (req, res) => {
  const email = normEmail(req.body?.email);
  if (!validEmail(email)) return bad(res, "Enter a valid email address.");
  if (!SUPABASE_CONFIGURED) return bad(res, "Authentication service is not configured.", 503);
  const { error } = await createSupabase().auth.resend({
    type: "signup",
    email,
    options: { emailRedirectTo: `${siteUrl(req)}/#account` },
  });
  if (error) return authFailure(res, error);
  res.json({ ok: true });
}));

app.post("/api/auth/forgot", wrap(async (req, res) => {
  const email = normEmail(req.body?.email);
  if (!validEmail(email)) return bad(res, "Enter a valid email address.");
  if (!SUPABASE_CONFIGURED) return bad(res, "Authentication service is not configured.", 503);
  const { error } = await createSupabase().auth.resetPasswordForEmail(email, {
    redirectTo: `${siteUrl(req)}/#account`,
  });
  if (error) return authFailure(res, error);
  res.json({ ok: true });
}));

app.post("/api/auth/reset", wrap(async (req, res) => {
  const email = normEmail(req.body?.email);
  const { code, newPassword } = req.body || {};
  if (weakPassword(newPassword)) return bad(res, PASSWORD_MSG);
  if (!validEmail(email) || typeof code !== "string") return bad(res, "Enter the email address and recovery code.");
  if (!SUPABASE_CONFIGURED) return bad(res, "Authentication service is not configured.", 503);
  const client = createSupabase();
  const { data, error } = await client.auth.verifyOtp({ email, token: code.trim(), type: "recovery" });
  if (error || !data.session) return bad(res, "That recovery code is invalid or expired. Request a new one.", 401);
  const updated = await client.auth.updateUser({ password: newPassword });
  if (updated.error) return authFailure(res, updated.error);
  clearSession(res);
  res.json({ ok: true });
}));

app.post("/api/auth/logout", wrap(async (req, res) => {
  const accessToken = req.cookies[ACCESS_COOKIE];
  const refreshToken = req.cookies[REFRESH_COOKIE];
  if (SUPABASE_CONFIGURED && accessToken && refreshToken) {
    const client = createSupabase();
    const { error } = await client.auth.setSession({ access_token: accessToken, refresh_token: refreshToken });
    if (!error) await client.auth.signOut({ scope: "local" });
  }
  clearSession(res);
  res.json({ ok: true });
}));

// ---------- account and favourites ----------
app.get("/api/me", requireAuth, (req, res) => res.json({ user: publicUser(req.authUser) }));

app.get("/api/favourites", requireAuth, wrap(async (req, res) => {
  const { data, error } = await req.supabase
    .from("favourites")
    .select("player_id")
    .order("player_id");
  if (error) {
    console.error("Could not load favourites:", error.code || "unknown");
    return bad(res, "Could not load favourites.", 500);
  }
  res.json({ ids: data.map((row) => row.player_id) });
}));

app.put("/api/favourites", requireAuth, wrap(async (req, res) => {
  const ids = req.body?.ids;
  if (!Array.isArray(ids) || ids.length > 500 || !ids.every((i) => Number.isInteger(i) && i >= 0 && i < 100000)) {
    return bad(res, "ids must be a list of player numbers.");
  }
  const { error } = await req.supabase.rpc("replace_favourites", { p_player_ids: ids });
  if (error) {
    console.error("Could not replace favourites:", error.code || "unknown");
    return bad(res, "Could not save favourites.", 500);
  }
  res.json({ ids });
}));

// ---------- frontend ----------
app.use(express.static(path.join(__dirname, "public")));
app.use("/api", (req, res) => bad(res, "Not found.", 404));
app.use((err, req, res, next) => {
  console.error(err);
  bad(res, err.statusCode === 503 ? err.message : "Something went wrong on the server.", err.statusCode || 500);
});

if (require.main === module) {
  app.listen(PORT, () => console.log(`PitchHub running at http://localhost:${PORT}`));
}

module.exports = app;
