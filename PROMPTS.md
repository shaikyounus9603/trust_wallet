# TrustVault â€” AI-Assisted Development Log

## 1. Purpose

This document records how AI assistance was used during TrustVault development, the problems identified, the corrections made, and the verification performed.

AI was used as a development assistant, not as a replacement for understanding or testing the application.

The implementation was reviewed through code inspection, terminal commands, automated tests and deployment checks.

This document distinguishes between completed local verification and production verification that remains outstanding.

## 2. Initial Development and Architecture

**Date:** 9 December 2026 onwards

**Development objective:**

Build a secure document-sharing application with:

- User registration and login.
- Private-by-default document uploads.
- Owner-controlled sharing.
- Separate view and download permissions.
- Immediate access revocation.
- Server-side authorization.
- Append-only, tamper-evident audit logging.
- Automated security tests.
- PostgreSQL support and public deployment.

**AI assistance used:**

AI helped design the Flask application structure, database access layer, document routes, session management, audit logging and deployment configuration.

The application was developed and modified incrementally. Suggestions were checked against the actual source code and test results.

## 3. Important AI Suggestions and Corrections

### 3.1 Session Storage

**Initial problem:**

The initial session design considered Flask's default cookie-based session mechanism.

**Why this was insufficient:**

A signed client-side session cookie does not satisfy a requirement for server-side session storage.

**Correction:**

The implementation was changed to use a custom `DatabaseSessionInterface`.

The revised design stores session information in the database, uses an opaque session identifier in the browser, rotates the identifier during login and removes the server-side session during logout.

**Verification:**

`test_sessions_are_server_stored_rotated_at_login_and_removed_at_logout`

### 3.2 Audit Chain Concurrency

**Problem identified:**

Reading the previous audit hash before obtaining the database write lock could cause concurrent audit operations to use an outdated chain head.

**Correction:**

The audit append operation was revised to serialize concurrent writes before reading the previous hash.

The implementation uses database transaction locking appropriate to the database backend.

**Verification:**

- `test_audit_entries_are_chained_and_application_cannot_edit_or_delete_them`
- `test_audit_append_fails_closed_after_integrity_failure`

### 3.3 Content Security Policy and External Fonts

**Problem identified:**

An early stylesheet referenced an external Google Fonts resource, while the Content Security Policy restricted resources to the application's own origin.

**Correction:**

The external font dependency was removed instead of weakening the Content Security Policy.

**Lesson:**

Security headers should not be weakened merely to accommodate an unnecessary third-party dependency.

### 3.4 PostgreSQL Migration and Dependency Handling

**Problem encountered:**

The application initially needed changes to support PostgreSQL alongside local SQLite development and testing.

Dependency installation and database connection handling also required verification.

**AI-assisted work:**

AI helped update the database connection layer, PostgreSQL connection handling and dependency configuration.

**Corrections and verification performed:**

- Checked the installed PostgreSQL driver.
- Verified the `psycopg` dependency.
- Updated the application to support PostgreSQL connection URLs.
- Reviewed lazy imports and PostgreSQL-specific exception handling.
- Checked signup exception handling.
- Reviewed the Render database environment configuration.

**Important distinction:**

SQLite remains supported for local testing. Production database selection is configured through `DATABASE_URL`.

The production database connection and persistence must be independently verified on Render.

### 3.5 CSRF Protection

**Problem addressed:**

State-changing requests must not be accepted merely because a browser has an authenticated session.

**Implementation:**

- Generate a CSRF token.
- Store the token in the server-side session.
- Validate the token on POST, PUT, PATCH and DELETE requests.
- Reject requests with missing or invalid tokens.

**Verification performed:**

Reviewed the request middleware and executed:

`test_missing_csrf_token_rejects_mutation_without_creating_a_document`

### 3.6 Authorization and Immediate Revocation

**Security objective:**

A user must not gain access by changing a document ID, directly calling a route or reusing an old URL after permission revocation.

**Implementation reviewed:**

- Server-side ownership checks.
- Database-backed sharing permissions.
- Separate view and download authorization.
- Owner-only sharing, revocation and deletion.
- Live permission checks on document requests.

**Verification performed:**

- `test_private_document_cannot_be_opened_by_another_account`
- `test_view_permission_allows_view_but_not_download`
- `test_download_grant_works_then_revoke_immediately_denies_old_urls`
- `test_non_owner_cannot_share_revoke_or_delete_someone_elses_document`
- `test_admin_cannot_bypass_document_ownership_or_manage_documents`

### 3.7 Audit Trail Integrity

**Security objective:**

An application user must not be able to silently change or delete audit history.

**Implementation reviewed:**

- HMAC-linked audit entries.
- Previous-entry hash verification.
- Database triggers rejecting audit updates and deletions.
- Refusal to append new events after chain integrity failure.
- Separate production audit secret.

**Verification performed:**

- `test_audit_entries_are_chained_and_application_cannot_edit_or_delete_them`
- `test_audit_chain_detects_middle_entry_deletion`
- `test_audit_append_fails_closed_after_integrity_failure`
- `test_login_actions_are_audited_once`

**Lesson:**

A hash chain provides tamper evidence, not absolute immutability against a privileged attacker who controls the database and audit key.

### 3.8 Login Rate Limiting

**Problem addressed:**

Repeated password guessing attempts.

**Implementation reviewed:**

The application uses a login attempt limit of five failed attempts and isolates rate limiting by email.

**Verification:**

- `test_login_is_blocked_after_five_failed_attempts`
- `test_login_rate_limit_is_isolated_per_email`

## 4. Automated Testing and Corrections

During development, automated tests were used to catch implementation problems before deployment.

An earlier recorded test run completed with 10 passing tests.

Subsequent security work expanded the suite to 16 tests.

**Latest local verification:**

Command:

`python -m pytest -v`

Result:

- Tests collected: 16
- Passed: 16
- Failed: 0
- Errors: 0

The following areas were covered:

- Document ownership.
- Permission enforcement.
- Revocation.
- Unauthorized document operations.
- Audit integrity.
- Server-side sessions.
- CSRF protection.
- Login rate limiting.

A passing local test suite is not treated as proof of production security.

## 5. Deployment and GitHub Work

**Application:** TrustVault

**Framework:** Flask

**Database support:** PostgreSQL and SQLite

**Deployment platform:** Render

**Repository:**

https://github.com/shaikyounus9603/trust_wallet

**Live application:**

https://trust-wallet-58np.onrender.com

Deployment configuration and environment variables were reviewed during development.

Git was used to track changes rather than fabricating or rewriting commit history.

A local backup-file handling issue was identified: two backup files were appearing as untracked files.

The `.gitignore` file was updated to exclude:

- `*.failed-deploy-backup`
- `*.sqlite-backup`

The documentation and Git changes were committed normally.

Latest known commit:

`970e011 Ignore local backup files`

The repository's private visibility and the live application's current deployment status must be checked before submission.

## 6. What I Learned from AI-Assisted Development

1. A session cookie being signed does not automatically mean session data is stored server-side.
2. Authorization must be checked on every protected server route.
3. Revocation must invalidate subsequent requests, including requests using previously valid URLs.
4. View and download permissions must be independently enforced.
5. Concurrent audit operations require careful database transaction handling.
6. HMAC audit chains require secret-key protection and have limitations against privileged infrastructure compromise.
7. Security headers must be compatible with application resources.
8. Automated tests are necessary to validate AI-generated code.
9. Database migration requires testing both application behavior and deployment configuration.
10. Documentation must describe actual implementation and limitations rather than assumed security features.

## 7. Remaining Verification

Before final submission, the following must be completed or independently confirmed:

- Verify G1 using separate accounts on the live application.
- Verify G2 using a previously valid URL after revocation.
- Verify G3 against the live download endpoint.
- Verify G4 using unauthorized owner-only operations.
- Verify G5 on the production database.
- Add dedicated exactly-once audit tests for all relevant document actions.
- Verify persistent PostgreSQL and upload storage on Render.
- Confirm production secrets and HTTPS cookie settings.
- Confirm the GitHub repository remains private until the permitted publication date.
- Complete the submission form.

## 8. Personal Responsibility

AI-assisted code was not accepted blindly.

The implementation was inspected, commands were executed, test failures and configuration issues were investigated, and changes were checked using automated tests.

I am responsible for understanding the application, its security decisions, its limitations and the code submitted as my own work.

The purpose of AI assistance was to improve development speed and help investigate problems, not to claim unverified functionality.
