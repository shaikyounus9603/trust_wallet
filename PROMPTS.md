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

## Deployment and current verification status

**GitHub:** The project has been pushed to the `main` branch of the TrustVault repository.

**Deployment:** The application was successfully deployed to Render.

**Live URL:** https://trust-wallet-58np.onrender.com

**Deployment evidence:** Render reported a successful build, Gunicorn started with two workers, and the root health check returned HTTP 200.

**Live verification still required:** Deployment success does not prove every security guarantee works on the hosted environment. Two-account tests must verify unauthorized access, immediate revocation, view/download restrictions, and owner-only controls.

**Remaining human actions:**
- Verify that the GitHub repository remains private until the challenge deadline.
- Verify persistent database and uploaded-file storage on Render.
- Run the security tests against the deployed application.
- Complete and verify all required documentation.
- Complete the challenge submission form with the actual repository and live website URLs.

The deployment status is confirmed by Render logs. Features not yet tested on the live deployment must not be described as independently verified.
