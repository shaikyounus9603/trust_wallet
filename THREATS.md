# TrustVault Threat Model and Security Verification

## 1. Purpose

TrustVault is a private document-sharing application. Its primary security objective is to ensure that only authorized users can access confidential documents, that revoked access stops working on subsequent requests, and that security-relevant actions leave a tamper-evident audit trail.

This document describes the application's trust boundaries, threats, mitigations, verification tests, and remaining limitations.

## 2. Scope and Trust Boundaries

### Untrusted components

- User browsers and client-side JavaScript.
- User-supplied document IDs and URLs.
- Form fields and HTTP request parameters.
- Uploaded filenames and file contents.
- Requests made directly to application routes or APIs.

### Trusted components

- Flask server-side authorization logic.
- Authenticated server-side session records.
- Database server and its access controls.
- Application deployment secrets.
- Persistent storage configured for the deployment.
- Authorized administrator operations.

The application must never rely on hidden buttons or client-side checks as authorization controls.

## 3. Security Threats and Mitigations

### T1 — Broken Access Control / IDOR (G1)

**Threat:** An authenticated user changes a document ID or directly calls a document URL to access another user's private document.

**Mitigation:**
- Document access is checked on the server.
- Ownership and sharing permissions are obtained from the database.
- Unauthorized access is denied.
- Uploaded files are stored outside the public static directory.

**Verification:**
`test_private_document_cannot_be_opened_by_another_account`

### T2 — Access After Revocation (G2)

**Threat:** A recipient continues using an old document URL after the owner revokes access.

**Mitigation:**
- Access is checked against current database ownership and sharing records on each request.
- Revocation removes the relevant sharing permission.
- The application does not depend on long-lived public share URLs or bearer tokens.

**Verification:**
`test_download_grant_works_then_revoke_immediately_denies_old_urls`

**Limitation:** Revocation cannot retrieve document bytes already downloaded or copied by a recipient.

### T3 — View Permission Used to Download (G3)

**Threat:** A user with view-only permission directly calls the download endpoint.

**Mitigation:**
- Viewing and downloading use separate server-side permission checks.
- A view grant does not automatically grant download permission.

**Verification:**
`test_view_permission_allows_view_but_not_download`

### T4 — Unauthorized Sharing, Revocation or Deletion (G4)

**Threat:** A user submits another owner's document ID to share, revoke or delete that document.

**Mitigation:**
- Control operations verify document ownership on the server.
- Changing a document ID in a request does not grant ownership.
- Administrator audit privileges do not automatically grant document-management or content-access privileges.

**Verification:**
- `test_non_owner_cannot_share_revoke_or_delete_someone_elses_document`
- `test_admin_cannot_bypass_document_ownership_or_manage_documents`

### T5 — Unauthorized Administrator Audit Access

**Threat:** An ordinary user attempts to access administrator audit pages.

**Mitigation:**
- Administrator access is checked using the authenticated server-side role.
- Ordinary users cannot access administrator audit listings.

**Verification:**
`test_admin_can_list_and_read_audit_logs_but_regular_users_cannot`

### T6 — Deleted Document Remains Accessible

**Threat:** An old URL continues serving a document after deletion.

**Mitigation:**
- Deleted documents are no longer served by document-access routes.
- Related sharing permissions are removed.
- Audit evidence is retained.

**Verification:**
`test_deleted_file_stops_serving_but_its_audit_trail_remains`

### T7 — Audit Log Modification (G5)

**Threat:** An application user attempts to edit or delete audit entries.

**Mitigation:**
- Audit entries are append-only through application functionality.
- Database triggers reject UPDATE and DELETE operations.
- Audit entries contain a cryptographic HMAC linked to the preceding entry.
- Audit append operations verify the existing chain.
- New entries are rejected if integrity verification fails.

**Verification:**
- `test_audit_entries_are_chained_and_application_cannot_edit_or_delete_them`
- `test_audit_chain_detects_middle_entry_deletion`
- `test_audit_append_fails_closed_after_integrity_failure`

### T8 — Audit Event Completeness

**Threat:** An important action occurs without a corresponding audit event, or an action creates duplicate events.

**Mitigation:**
- The application records events for upload, share, revoke, view, download, login and other security-relevant operations.
- Audit entries record the actor, action, document reference where applicable, and timestamp.

**Verification:**
- `test_login_actions_are_audited_once`
- Additional dedicated exactly-once tests for upload, share, revoke, view and download should be maintained.

**Coverage limitation:** The current 16-test suite does not independently prove exactly one audit entry for every action type. This remains an explicit verification gap.

### T9 — Database or Audit Key Compromise

**Threat:** A privileged operator changes the database, deletes audit records, rolls back the database, or compromises the HMAC key.

**Mitigation:**
- The audit HMAC key is configured separately using `TRUSTVAULT_AUDIT_KEY`.
- Production requires configured application and audit secrets.
- The audit chain detects changes and missing interior entries when the key remains secret.

**Limitations:**
- A database-local hash chain cannot independently prove deletion of the final entry without an external checkpoint.
- A database administrator who can alter the database and disable triggers may bypass database-level controls.
- Full database rollback and audit-key compromise are outside the guarantees of this design.

### T10 — Session Forgery or Theft

**Threat:** An attacker attempts to reuse or manipulate a session to impersonate another user.

**Mitigation:**
- Session data is stored server-side through a custom database-backed session interface.
- Login rotates the session identifier.
- Logout removes the server-side session.
- Session cookies use HttpOnly and SameSite=Lax.
- Secure cookies are enabled in production.

**Verification:**
`test_sessions_are_server_stored_rotated_at_login_and_removed_at_logout`

### T11 — Cross-Site Request Forgery (CSRF)

**Threat:** A malicious website attempts to submit a state-changing request using a victim's authenticated browser session.

**Mitigation:**
- POST, PUT, PATCH and DELETE requests require CSRF validation.
- Tokens are generated and stored in the server-side session.
- Missing or invalid tokens are rejected.

**Verification:**
`test_missing_csrf_token_rejects_mutation_without_creating_a_document`

### T12 — Brute-Force Login Attempts

**Threat:** An attacker repeatedly guesses passwords.

**Mitigation:**
- Login attempts are rate-limited per email.
- Repeated failed attempts are rejected.
- Failed login attempts are recorded.

**Verification:**
- `test_login_is_blocked_after_five_failed_attempts`
- `test_login_rate_limit_is_isolated_per_email`

### T13 — Malicious File Uploads

**Threat:** An attacker uploads a file with a dangerous filename or attempts to exhaust storage or execute active content.

**Mitigation:**
- The request body has a configured 21 MiB size limit.
- Filenames are processed using Werkzeug's `secure_filename`.
- Files are stored using application-controlled storage names.
- Uploaded files are stored outside the static directory.
- Temporary file handling is used during upload.

**Limitations:**
- Filename sanitization does not validate file contents.
- No malware scanning or comprehensive file-format validation is claimed.
- Active content must be handled carefully when served to browsers.

### T14 — Browser Content Execution and Information Leakage

**Threat:** Uploaded active content or browser behavior exposes information or executes unwanted content.

**Mitigation:**
- Content Security Policy restricts resource loading.
- `X-Content-Type-Options: nosniff` is configured.
- `X-Frame-Options: DENY` is configured.
- `Referrer-Policy: no-referrer` is configured.
- Authenticated response caching restrictions are configured.

**Verification:** Production response headers and browser behavior still require deployment-level verification.

## 4. Database Architecture

The application supports PostgreSQL through `psycopg` and SQLite for local development and testing.

Production database selection is configured using `DATABASE_URL`.

PostgreSQL connections require SSL when the connection URL does not already specify an SSL mode.

Production configuration also requires:

- `TRUSTVAULT_SECRET_KEY`
- `TRUSTVAULT_AUDIT_KEY`

Persistent database and uploaded-file storage must be verified in the actual hosting environment.

## 5. Automated Security Test Inventory

The current test suite contains 16 tests:

1. `test_private_document_cannot_be_opened_by_another_account`
2. `test_view_permission_allows_view_but_not_download`
3. `test_download_grant_works_then_revoke_immediately_denies_old_urls`
4. `test_non_owner_cannot_share_revoke_or_delete_someone_elses_document`
5. `test_deleted_file_stops_serving_but_its_audit_trail_remains`
6. `test_admin_can_list_and_read_audit_logs_but_regular_users_cannot`
7. `test_audit_entries_are_chained_and_application_cannot_edit_or_delete_them`
8. `test_login_actions_are_audited_once`
9. `test_sessions_are_server_stored_rotated_at_login_and_removed_at_logout`
10. `test_missing_csrf_token_rejects_mutation_without_creating_a_document`
11. `test_admin_cannot_bypass_document_ownership_or_manage_documents`
12. `test_permission_downgrade_takes_effect_on_the_next_request`
13. `test_audit_chain_detects_middle_entry_deletion`
14. `test_audit_append_fails_closed_after_integrity_failure`
15. `test_login_is_blocked_after_five_failed_attempts`
16. `test_login_rate_limit_is_isolated_per_email`

**Latest local result:** 16 passed, 0 failed.

Command:

`python -m pytest -v`

These results describe local automated testing. They do not establish that every test has been run against the deployed production application.

## 6. Production Verification Still Required

Before submission:

- Test G1 using two independent user accounts on the live application.
- Test G2 by revoking access and retrying the old URL.
- Test G3 using a view-only account against the download endpoint.
- Test G4 by attempting owner-only operations with another user's document ID.
- Verify audit entries and chain integrity on the production database.
- Verify production secrets, PostgreSQL persistence and uploaded-file persistence.
- Verify the deployed application is running the latest GitHub commit.
- Verify the repository remains private until the permitted publication date.

## 7. Security Conclusion

TrustVault implements server-side authorization, database-backed sessions, permission-specific document access, revocation checks, owner-only document controls, CSRF validation, login rate limiting and a tamper-evident audit chain.

The local security test suite currently passes all 16 tests.

The application does not claim protection against every privileged infrastructure compromise, database rollback, leaked audit keys, or recovery of files already downloaded before revocation.

Production security guarantees must be verified against the deployed service before final submission.