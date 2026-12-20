# PitchHub backend

Node + Express API for PitchHub. Supabase Auth handles accounts, email
verification, password recovery, sessions and persistent favourites. Resend
delivers Supabase Auth emails. Express also serves the website from `public/`.

## Run it

```bash
npm install
cp .env.example .env
npm run dev
```

Open http://localhost:3000 and use **Account** to sign up. Verification and
recovery codes are sent by Supabase Auth through the configured Resend SMTP
connection. There is no demo-code or console fallback in this version.

## Configure Supabase and Resend

1. Create a Supabase project and run [`supabase/schema.sql`](supabase/schema.sql)
  in its SQL Editor.
2. In Supabase **Authentication > Providers > Email**, enable email
  confirmations. In **Authentication > URL Configuration**, set the Site URL
  to `https://pitchhub-backend.vercel.app` and add
  `https://pitchhub-backend.vercel.app/**` plus `http://localhost:3000/**` to
  the allowed redirect URLs.
3. Verify a domain you control in Resend. In Supabase **Project Settings > Auth >
  SMTP Settings**, enable custom SMTP and use `smtp.resend.com`, port `465`,
  username `resend`, the Resend API key as the password, and a sender address
  on the verified domain. Resend's test sender is limited and cannot deliver
  to arbitrary signup addresses.
4. In Supabase **Authentication > Email Templates**, make sure the signup and
  password recovery templates include `{{ .Token }}` so users receive a code
  accepted by the website's code form.
5. From the project root, run `scripts/configure-vercel-supabase.ps1` in
  PowerShell. Enter the Supabase project URL and anon/publishable key when
  prompted. The script sets the Vercel Production variables and deploys. Do
  not put the Supabase service-role key or Resend API key in Vercel.

The Resend API key is stored only in Supabase's SMTP settings. Supabase's
anonymous/publishable key is used by the server, and the favourites table uses
row-level security so a user can only access their own rows.

## Endpoints

| Method | Path | Body | What it does |
|---|---|---|---|
| POST | /api/auth/signup | name, email, password | Creates a Supabase account and requests an email confirmation |
| POST | /api/auth/verify-email | email, code | Verifies the signup code and sets secure session cookies |
| POST | /api/auth/login | email, password | Signs in a confirmed Supabase user |
| POST | /api/auth/resend | email, purpose | Resends signup verification code |
| POST | /api/auth/forgot | email | Requests a password recovery code |
| POST | /api/auth/reset | email, code, newPassword | Verifies recovery code and changes password |
| POST | /api/auth/logout | none | Revokes the local Supabase session and clears cookies |
| GET | /api/me | none | Current user (needs login) |
| GET / PUT | /api/favourites | ids (PUT) | Read or atomically replace saved player ids (needs login) |

## How the security works

- Password hashes, confirmation/recovery code expiry and attempt limits are
  managed by Supabase Auth.
- Supabase access and refresh tokens are held in Secure, HttpOnly,
  SameSite=Lax cookies in production. Expired access tokens are refreshed.
- Favourites are stored in Supabase Postgres and protected by row-level security.
- Auth routes are rate-limited; Helmet headers and a Content-Security-Policy
  are enabled.

## Before going live

1. Configure Supabase Auth email confirmation, redirect URLs and Resend SMTP
  before accepting real accounts.
2. Keep Resend and Supabase secrets out of source control; only the Supabase
  URL and anonymous/publishable key belong in Vercel for this implementation.
3. Player, fixture and lineup data are still sample data inside `public/index.html`.
   The next step is moving them into API routes.
# web-dev-project
