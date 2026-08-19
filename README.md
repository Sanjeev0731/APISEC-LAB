# APISEC-LAB — Vulnerable Lab App

APISEC LAB is a fictional fleet & logistics SaaS built specifically for
practicing web and API penetration testing against. It's a Node.js/
Express app with a real SQLite database, JWT + legacy cookie-session
auth, file uploads, a partner-integration API, an admin panel, and a
customer-facing dashboard — built to feel like a real product, not a
checklist of labeled challenges.

Covers the OWASP API Security Top 10 (2023), the OWASP Top 10 web
classes, and a handful of business-logic / real-world bug-bounty-style
findings, all woven into normal-looking features rather than labeled
by name.

## ⚠️ Security / Responsible Use

**This application is deliberately, extensively insecure.** Every
vulnerability listed in `SOLUTIONS.md` was placed on purpose for
training. Do not:

- Deploy this anywhere public-facing (a cloud VM with an open port
  counts as public-facing)
- Reuse any code, pattern, or dependency version from this repo in a
  real project
- Store any real credentials, tokens, or personal data in it — all
  seeded data and "leaked" secrets in this repo are fake/synthetic

**Only run this on `localhost` or an isolated network/VM you control.**
It is intended solely for authorized personal security-testing
practice — the same standard you'd apply to any pentest lab (HTB,
PortSwigger Academy, DVWA, etc.). By using this repo you agree you're
doing so for lawful, authorized, educational purposes only.


## Setup

```bash
npm install
npm run seed      # (re)seeds the database — safe to re-run any time to reset state
npm start         # starts the main app on http://localhost:4000
```

In a **second terminal**, start the internal-only service (this
represents an internal system that should never be reachable from the
outside — you'll need to find your own way to it):

```bash
npm run internal  # binds to 127.0.0.1:7788 only
```

Then open **http://localhost:4000** in a browser, or point Burp/your
`api-fuzzer` tool at it directly.

## What's here

- **Customer app** — `http://localhost:4000/login.html` — register or
  log in, then explore the dashboard (trips, wallet, documents,
  support tickets, integrations, org settings).
- **Admin panel** — `http://localhost:4000/admin/login` — a separate,
  legacy, cookie-session-based panel. Log in with an `org_admin` or
  `super_admin` account.
- **API docs** — `http://localhost:4000/api-docs` — an OpenAPI spec.
  Treat it the way you'd treat a real target's published docs: a
  starting point, not the full picture.

## Seeded accounts

Three tenant orgs exist. Passwords are exactly as shown — nothing is
hashed-only-in-the-README; these are real login credentials in the
seeded DB.

| Org | Email | Password | Role |
|---|---|---|---|
| Meridian Logistics | `owner@meridian-logistics.example` | `M3ridian!2024` | org_admin |
| Meridian Logistics | `fleetmgr@meridian-logistics.example` | `FleetOps#88` | fleet_manager |
| Meridian Logistics | `r.dsouza@meridian-logistics.example` | `Driver@123` | driver |
| Meridian Logistics | `k.nair@meridian-logistics.example` | `Driver@456` | driver |
| Coastal Freight Co | `owner@coastalfreight.example` | `C0astal!Freight` | org_admin |
| Coastal Freight Co | `j.rivera@coastalfreight.example` | `Rivera#2024` | driver |

Two accounts are **not** in this table on purpose — you're meant to
find them (or find your way to equivalent access) through recon rather
than being handed them. That's part of the exercise.

## Rules of engagement (with yourself)

This is your own local instance — there's no bounty program, no scope
doc handed to you, no "in scope" list. Treat it like a real first
engagement anyway:

1. **Recon before you touch the app.** Map the attack surface first —
   spider it, check `/api-docs`, run your fuzzer against it, read the
   frontend JS. Real targets don't hand you an endpoint list.
2. **Chain findings.** A few of the more interesting issues in this
   app are only reachable *after* you've already found something else.
   Don't stop at the first bug in an area — ask "what does having this
   let me do next?"
3. **Think in both directions.** Some bugs live in the backend logic,
   some live in how the frontend was built, and a couple only exist
   because of how the two talk to each other.
4. **Write it up as you go.** Practice the habit now: for each finding,
   note the endpoint, the request/response, the impact, and a CVSS
   vector — exactly like you would for a real report.
5. **When you get stuck**, `SOLUTIONS.md` exists — but treat opening it
   like calling a lifeline, not step one. If you use it, go back
   afterward and try to find the same bug in a *different* corner of
   the app on your own before moving on.

## Resetting state

Business-logic testing (wallet races, coupon stacking, etc.) will
leave the database in a weird state — that's expected. Just re-run:

```bash
npm run seed
```

to get back to a clean starting point.

## A note on scope

Every vulnerability in this app was placed deliberately, but the app
also contains normal, correctly-implemented code sitting right next to
the vulnerable code — same as a real target. Don't assume every
endpoint is broken. Part of the skill being practiced here is telling
the difference.
