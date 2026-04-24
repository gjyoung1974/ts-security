# TypeScript Security Lab

A hands-on exploration of TypeScript-specific security pitfalls in the context of AI product stacks. Built on the [T3 Stack](https://create.t3.gg/) — Next.js, tRPC, Prisma, NextAuth, Tailwind — because that's the layer where the risk actually lives.

## Motivation

Security engineering at AI companies increasingly means reasoning about risk inside the application layer: LLM calls, user sessions, API keys, agent workflows, and streaming responses all living together in the same TypeScript codebase. Python and Go muscle memory doesn't transfer. The pitfalls are non-obvious and genuinely dangerous.

## Setup

### 1. Clone and install

```bash
git clone <repo>
cd learning-ts
npm install
```

### 2. Create a GitHub OAuth app

Go to **github.com/settings/developers → OAuth Apps → New OAuth App** and set:

| Field | Value |
|---|---|
| Application name | TypeScript Security Lab (or anything) |
| Homepage URL | `http://localhost:3000` |
| Authorization callback URL | `http://localhost:3000/api/auth/callback/github` |

Click **Register application**, then generate a client secret.

### 3. Configure environment variables

```bash
cp .env.example .env
```

Edit `.env`:

```bash
# Generate with: npx auth secret
AUTH_SECRET="paste-output-here"

# From your GitHub OAuth app
AUTH_GITHUB_ID="your_client_id"
AUTH_GITHUB_SECRET="your_client_secret"

# SQLite — no changes needed for local dev
DATABASE_URL="file:./db.sqlite"
```

To generate `AUTH_SECRET`:

```bash
npx auth secret
```

### 4. Set up the database

```bash
npm run db:push
```

This creates a local SQLite file at `prisma/db.sqlite` with the NextAuth schema (users, sessions, accounts).

### 5. Run

```bash
npm run dev
```

Open `http://localhost:3000` — it redirects to `/security-lab`.

Sign in with GitHub to unlock the race condition demo (section 4).

---

## The Lab

Five interactive demos at `/security-lab`. Each has a **Vulnerable** panel and a **Hardened** panel — fire real tRPC requests and see the difference.

### 1. Runtime Type Enforcement Gap
TypeScript types are compile-time annotations — they disappear at runtime. An `as SomeType` cast on an unvalidated webhook payload or LLM function-call response gives zero runtime protection. Zod validates at the wire boundary; TypeScript does not.

### 2. Prototype Pollution via Deep Merge
Custom deep-merge functions are a common pattern for "configurable agents" — merging LLM-generated JSON into application config. When `key === "__proto__"`, a naive deep merge recurses into `Object.prototype`, poisoning every plain object in the process for the lifetime of the server instance. Fix: validate against an explicit allow-list schema before any merge.

### 3. Prompt Injection via Template Literals
String interpolation into a prompt is the LLM-era equivalent of SQL concatenation. The tRPC `hello` procedure in this app does exactly this: `` `Hello ${input.text}` `` — harmless for a greeting, lethal as a system prompt. Fix: use a structured message array so the LLM API enforces role boundaries, not a string parser.

### 4. Async Race Condition (TOCTOU) — requires sign-in
Read → check → async work → write is not atomic. Two simultaneous requests both read `credits = 1`, both pass the guard, and both succeed. In AI products this applies to usage credits, LLM rate-limit slots, and subscription seat checks. Fix: a single atomic DB operation (`UPDATE ... WHERE credits > 0`) rather than two separate queries.

### 5. JWT & Session Footguns
JWT mode in NextAuth skips the DB on every request — convenient, but revocation stops working, stale roles persist until token expiry, and a leaked `AUTH_SECRET` lets an attacker self-sign tokens with elevated claims. This app uses database sessions (safer); the lab explains the tradeoffs and what to do if you move to JWT mode.

---

## Stack

- [Next.js 15](https://nextjs.org) — App Router, server components
- [tRPC 11](https://trpc.io) — end-to-end typesafe APIs
- [Prisma](https://prisma.io) — SQLite in dev, swap for Postgres in prod
- [NextAuth v5](https://authjs.dev) — GitHub OAuth, database sessions via Prisma adapter
- [Zod](https://zod.dev) — runtime validation at every API boundary
- [Tailwind CSS v4](https://tailwindcss.com)

## Project Structure

```
src/
  app/
    page.tsx                        # Redirects to /security-lab
    security-lab/page.tsx           # Lab entry point (server component)
    _components/
      security-lab.tsx              # Interactive lab UI (client component)
  server/
    api/
      routers/
        post.ts                     # Original T3 post router
        security-lab.ts             # Lab tRPC router — all demo endpoints
      root.ts
      trpc.ts
    auth/
      config.ts                     # NextAuth config — GitHub provider
      index.ts
    db.ts
  trpc/
prisma/schema.prisma
```
