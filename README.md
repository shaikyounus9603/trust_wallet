# TrustVault

TrustVault is a small document-sharing application built around server-side authorization. Uploaded files live outside the static web root; each view or download request checks the current owner or share grant against SQLite. There are no bearer share links.

## Run locally

Requires Python 3.10 or later.

```powershell
py -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -r requirements-dev.txt
$env:TRUSTVAULT_SECRET_KEY = "use-a-long-random-secret-here"
$env:TRUSTVAULT_AUDIT_KEY = "use-a-different-long-random-secret-here"
python app.py
```

Open `http://127.0.0.1:5000`. Create two accounts to test sharing. Files and the SQLite database are kept under the Flask instance directory unless `TRUSTVAULT_UPLOADS` and `TRUSTVAULT_DATABASE` are set.

Run the security tests:

```powershell
python -m pytest -q
```

## Security behavior

- Password hashes use Werkzeug's password hashing. Login state is held in SQLite; the browser receives only a high-entropy opaque session identifier. The identifier rotates on successful login, has an eight-hour expiry, and is invalidated on logout.
- All state-changing forms require a session-bound CSRF token. Sessions use HttpOnly and SameSite=Lax cookies; production configuration enables Secure cookies.
- Files are private until shared. Every file request checks the current account and current grant. A `view` grant cannot use the download endpoint. Revocation deletes that grant, so old document IDs and URLs stop authorizing requests.
- Share, revoke, and delete operations require the document owner; an admin can be provisioned from a trusted server shell with `flask --app app:app make-admin user@example.com`.
- Deletion removes the stored file and all grants but retains the document's owner metadata and audit history so its deletion event remains reviewable; file routes reject the deleted document.
- Audit rows include the actor, action, document (when applicable), timestamp, previous hash, and an HMAC. SQLite triggers reject application-level audit-row updates and deletes; audit pages verify the chain. Keep `TRUSTVAULT_AUDIT_KEY` secret and persistent: key loss or rotation makes historical entries fail verification.
- Security headers, no-store caching for authenticated responses, and a sandboxed document-view response reduce browser-content risks. View permissions cannot prevent screenshots or copying content rendered on a recipient's device.

This is a challenge implementation, not a claim of end-to-end encryption or a guarantee against a host/database administrator. Back up the database, uploaded files, and audit key together, and restrict shell/database access.

## Deployment

`render.yaml` describes a Render web service with a persistent disk for SQLite and uploaded files. Create a private GitHub repository, push this project, then deploy that repository using Render's Blueprint flow. The deployment config generates independent session and audit keys and sets production mode. Keep the GitHub repository private until the challenge deadline; change its visibility only when permitted.

After deploying, create an account, then use the provider's shell to promote an administrator only if needed. The live URL, repository URL, profile, and submission form must be completed in the challenge portal by the account owner. This workspace has no access to those accounts or credentials.

Before any real confidential use, configure backups, TLS and provider access controls, verify the host's persistent disk and logging policies, and arrange a process for rotating the audit HMAC key without invalidating old audit entries.

See [THREATS.md](THREATS.md) for the threat-to-test mapping and [PROMPTS.md](PROMPTS.md) for the AI-assisted work log.
