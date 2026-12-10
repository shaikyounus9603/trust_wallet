# Threat model and verification

## Scope and trust boundaries

The browser is untrusted. Document IDs, form values, URLs, and client-side controls are attacker-controlled. Authorization is enforced by the Flask routes against the authenticated session and live SQLite owner/share rows. Uploaded content and static assets are stored separately. The application process, database host, persistent disk, deployment secrets, and administrator shell are trusted.

The app does not issue share tokens or public file URLs. This reduces bearer-token leakage and ensures revocation is checked against the database on each request. The HMAC chain is tamper-evident if its key remains secret; it is not an immutable external ledger and cannot protect against an attacker who controls both the application host and audit key.

## Threats and mitigations

| Threat | Mitigation | Test |
|---|---|---|
| An unauthenticated or unrelated account guesses a document ID or calls the file route directly | The view and download routes require login, then query the current owner/grant. Denials return 404. Upload files are not served from `/static`. | `test_private_document_cannot_be_opened_by_another_account` |
| A recipient keeps an old URL after revocation | Every request queries the live `shares` table; revoke removes the row. There are no signed, cached, or bearer share URLs. | `test_download_grant_works_then_revoke_immediately_denies_old_urls` |
| View-only user switches endpoints or edits UI | Download checks for owner/admin or a `download` grant independently of the view check. | `test_view_permission_allows_view_but_not_download` |
| A user or administrator names another owner's ID in share, revoke, or delete requests | Every control route filters by both document ID and authenticated owner ID. Admin role is not an ownership override; administrator access is limited to audit views. | `test_non_owner_cannot_share_revoke_or_delete_someone_elses_document`; `test_admin_cannot_bypass_document_ownership_or_manage_documents` |
| Deletion leaves an old URL or silently removes the evidence | Deletion removes grants and the file, marks the document unavailable to access routes, and retains ownership metadata and audit entries. | `test_deleted_file_stops_serving_but_its_audit_trail_remains` |
| An ordinary account uses admin audit access | The admin index and all-document audit view require the server-side admin role; admin promotion is a trusted-shell CLI operation. | `test_admin_can_list_and_read_audit_logs_but_regular_users_cannot` |
| Attacker steals or forges client session content | The cookie contains a random opaque identifier, while user ID and CSRF state live in SQLite. Login rotates the identifier; logout deletes the row. Cookies are HttpOnly/SameSite and Secure in production. | `test_sessions_are_server_stored_rotated_at_login_and_removed_at_logout` |
| Cross-site request triggers a share/revoke/delete/upload | All state-changing requests require a CSRF token stored in the server-side session. | `test_missing_csrf_token_rejects_mutation_without_creating_a_document` |
| Someone edits/removes audit events through application paths | No application route mutates or deletes audit rows; SQLite triggers reject updates/deletes. Each entry HMACs canonical event data and the previous event hash. Appending fails closed if existing chain verification fails. | `test_audit_entries_are_chained_and_application_cannot_edit_or_delete_them`; `test_audit_append_fails_closed_after_integrity_failure` |
| A privileged operator changes or removes an interior audit event in the database | The HMAC chain detects changed event content and deletion of an interior event, provided the audit key is held outside the database. Production requires a separately configured secret. A deletion of only the final event cannot be proven from a database-local chain without an independently stored checkpoint; full database rollback/deletion and key compromise are also outside this design's guarantee. | `test_audit_entries_are_chained_and_application_cannot_edit_or_delete_them`; `test_audit_chain_detects_middle_entry_deletion` |
| Login is omitted from the audit trail | Successful login records one actor/action/timestamp event; failed attempts also record a login_failed event with no document. | `test_login_actions_are_audited_once` |
| Malicious file content executes when viewed | The view response is sandboxed by CSP and served with `nosniff`; uploaded files are outside the static directory. This is defense-in-depth, not content sanitization. | Manual browser check recommended for HTML/SVG and other active formats. |
| CSRF token or session leaks through browser cache/referrer | No-referrer policy, no-store on authenticated responses, and HTTPS/Secure cookies in production. | Header behavior is configured in `app.py`; deployment verification remains necessary. |

## Guarantees and limits

- Share and access checks are row-based and happen on every route request. Revocation is immediate for subsequent server requests, but cannot retract bytes already downloaded or content already copied by a recipient.
- “View” means the server returns the document inline. It is not DRM; screenshots and manual copying cannot be prevented.
- Audit entries for successful upload, share, revoke, view, download, delete, and login actions are written in the same SQLite transaction as the corresponding mutation/request event where applicable. Failed login attempts are also logged. A rejected access attempt is not inserted into the document owner's audit trail to avoid allowing arbitrary users to pollute it.
- The database audit triggers protect against app-level SQL paths, not filesystem owners or database administrators. HMAC verification is needed to detect out-of-band changes.
- Backups must preserve the database, file store, and audit HMAC key. A multi-instance deployment needs a shared database/storage design; the provided Render configuration runs a single SQLite-backed service disk.

## Running the tests

```powershell
python -m pip install -r requirements-dev.txt
python -m pytest -q
```

The tests use isolated temporary SQLite databases and upload directories. Before deployment, also test the deployed service with two independent accounts: private ID guessing, view-only download, grant/revoke, owner-only controls, and audit verification.
