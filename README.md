# Secure JWT refresh auth (reference API)

Express + TypeScript API demonstrating **refresh token rotation**, **server-side session storage** (Prisma + SQLite), **logout revocation**, **reuse / replay detection**, optional **access-token denylist** on logout, and **rate limiting** on refresh.

## Prerequisites

- **Node.js** 20+ (recommended)

## Setup

From the project root:

```bash
npm install
cp .env.example .env
```

Edit `.env` and set long, random values for `JWT_ACCESS_SECRET` and `JWT_REFRESH_SECRET` (use different secrets for each).

Apply the database schema (creates `prisma/dev.db` when using the default `DATABASE_URL`):

```bash
npx prisma migrate deploy
```

Generate the Prisma client (usually already done after `migrate deploy`):

```bash
npm run db:generate
```

## Run

**Development** (auto-reload):

```bash
npm run dev
```

**Production-style** (compile then run):

```bash
npm run build
npm start
```

Default URL: `http://127.0.0.1:3000` (override with `PORT` in `.env`).

## API

| Method | Path | Auth | Description |
|--------|------|------|-------------|
| `POST` | `/auth/register` | — | Create user `{ "email", "password" }` (password min 8 chars) |
| `POST` | `/auth/login` | — | Returns `accessToken`, `refreshToken`, `userId`, `email` |
| `POST` | `/auth/refresh` | — | Body `{ "refreshToken" }` — returns **new** access + refresh (rotation) |
| `POST` | `/auth/logout` | Optional `Authorization: Bearer <access>` | Body `{ "refreshToken" }` — revokes refresh family; denylists access token if header sent |
| `GET` | `/auth/me` | Bearer access | Current user profile |
| `GET` | `/protected` | Bearer access | Sample protected route |

Refresh responses use **401** when the token is invalid, expired, revoked, or **reused** after rotation (replay detection).

## Quick test with `curl`

Replace values as needed; assumes server on port `3000`.

**1. Register**

```bash
curl -sS -X POST http://127.0.0.1:3000/auth/register \
  -H 'Content-Type: application/json' \
  -d '{"email":"demo@example.com","password":"password12"}'
```

**2. Login** (save tokens from the response)

```bash
curl -sS -X POST http://127.0.0.1:3000/auth/login \
  -H 'Content-Type: application/json' \
  -d '{"email":"demo@example.com","password":"password12"}'
```

**3. Call a protected route**

```bash
export ACCESS='<paste accessToken>'
curl -sS http://127.0.0.1:3000/auth/me -H "Authorization: Bearer $ACCESS"
```

**4. Refresh** (copy `refreshToken` from login into `REFRESH`)

```bash
export REFRESH='<paste refreshToken>'
curl -sS -X POST http://127.0.0.1:3000/auth/refresh \
  -H 'Content-Type: application/json' \
  -d "{\"refreshToken\":\"$REFRESH\"}"
```

**5. Rotation + reuse**

After login you have refresh token `R1`. Call `/auth/refresh` with `R1` once; the response contains a new refresh token `R2` (and `R1` is revoked server-side). Calling `/auth/refresh` again with **`R1`** should return **401** and `Refresh token reuse detected` (and active sessions in that token family are revoked).

```bash
export R1='<refreshToken from login>'
RESP=$(curl -sS -X POST http://127.0.0.1:3000/auth/refresh \
  -H 'Content-Type: application/json' \
  -d "{\"refreshToken\":\"$R1\"}")
echo "$RESP"

curl -sS -w "\nHTTP %{http_code}\n" -X POST http://127.0.0.1:3000/auth/refresh \
  -H 'Content-Type: application/json' \
  -d "{\"refreshToken\":\"$R1\"}"
```

If you stop after the first refresh, use **`R2`** from `$RESP` for the next refresh. The second `curl` (replay of **`R1`**) demonstrates detection: it returns **401** and revokes the rest of that session family, so **`R2` will no longer work** after that—log in again to continue.

**6. Logout** (send both refresh body and current access header to revoke refresh chain and block the access JWT until it expires)

```bash
curl -sS -w "\nHTTP %{http_code}\n" -X POST http://127.0.0.1:3000/auth/logout \
  -H "Authorization: Bearer $ACCESS" \
  -H 'Content-Type: application/json' \
  -d "{\"refreshToken\":\"$REFRESH\"}"
```

Then `/auth/me` with the same access token should return **401** (`Access token revoked`), and `/auth/refresh` with that refresh token should return **401**.

## Configuration notes

| Variable | Purpose |
|----------|---------|
| `DATABASE_URL` | SQLite file (default under `prisma/` for `file:./dev.db`) |
| `JWT_ACCESS_SECRET` | HS256 secret for access tokens |
| `JWT_REFRESH_SECRET` | HS256 secret for refresh tokens (must differ in production) |
| `ACCESS_TOKEN_TTL_SEC` | Access token lifetime (default 900) |
| `REFRESH_TOKEN_TTL_SEC` | Refresh token lifetime (default 604800) |
| `IDLE_TIMEOUT_SEC` | Optional idle limit between refreshes; `0` disables |
| `PORT` | HTTP port |

## Scripts

| Command | Description |
|---------|-------------|
| `npm run dev` | Run API with `tsx watch` |
| `npm run build` | Compile TypeScript to `dist/` |
| `npm start` | Run `dist/server.js` |
| `npm run db:migrate` | Create/apply migrations in dev (`prisma migrate dev`) |
| `npm run db:push` | Push schema without migration files (prototyping) |
