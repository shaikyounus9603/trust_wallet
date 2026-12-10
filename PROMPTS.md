# AI-assisted work log

This log records the prompts and corrections used while building the implementation in this workspace. The initial workspace was empty; these notes are not a claim that the app has been deployed or submitted.

## 9 December 2026 — initial build

**Prompt:** The TrustVault challenge brief pasted into the chat: build an app with private-by-default documents, server-side authorization, view/download grants, immediate revoke, owner-only controls, an append-only tamper-evident audit trail, tests, deployment material, `THREATS.md`, and `PROMPTS.md`.

**AI's initial approach:** Start a Flask/SQLite application with unguessable document IDs, authorization checks on each access, an HMAC-linked audit log, and a Render configuration. The workspace contained no existing project to extend.

**Correction / what I changed:** An early design used Flask's default cookie session, which is signed but stored in the browser. That does not meet the brief's server-side session requirement. I replaced it with a SQLite-backed session interface that keeps user state on the server, rotates the opaque session ID on login, expires sessions, and deletes them on logout.

**Another implementation mistake caught:** The first audit-chain outline read the previous hash before obtaining a write lock. Under simultaneous events, that can produce a stale chain head or a failed competing write. I made event appends acquire SQLite's `BEGIN IMMEDIATE` lock before reading the previous hash, serializing concurrent appends.

**Security review correction:** The first visual stylesheet referenced Google Fonts while the app's Content Security Policy only allows same-origin assets. I removed the remote font import instead of weakening the policy or sending visitor requests to a third party.

**Verification planned/implemented:** Focused pytest cases exercise private ID access, view/download level separation, old URLs after revoke, owner-only controls, HMAC tampering and audit-row triggers, login audit events, and server-side session rotation/invalidation. The tests must be run before describing these behaviors as verified.

**Validation performed:** `python -m pytest -q` completed with 10 passing tests; `python -m py_compile app.py tests\test_security.py` passed. These are local tests, not a live-host verification.

## Remaining human actions

The project has not been pushed to GitHub, deployed, or entered into the challenge portal from this environment. I do not have the owner's GitHub, hosting, or submission credentials. The account owner must verify the application, create and keep the repository private until the allowed date, deploy it, run the live two-account security checks, and submit the real URLs and form responses.
