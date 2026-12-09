# Threat model

The browser and all submitted identifiers, titles, filenames and permission fields are untrusted. Trust HTTPS termination, the application, and the database operator. Treat a database owner or a host compromise as outside the runtime permission boundary.

| Threat | How an attacker tries it | Defence in this repo | Test |
| --- | --- | --- | --- |
| IDOR and ID guessing | Substitute an arbitrary UUID for a supplied document ID | `documents.authorize` resolves a live grant. Missing and inaccessible IDs return the same 404. | `test_endpoint_actor_matrix`, `test_share_upgrade_revoke_and_delete` |
| Forced browsing | Open protected document or management URLs directly | `documents.read_access` and `write_access` are FastAPI dependencies on document routes. | `test_route_coverage`, `test_endpoint_actor_matrix` |
| Direct API calls | Submit a POST outside the UI or attach a forged owner field | `security.current_user` resolves the actor server-side and `documents.authorize` uses persisted ownership. | `test_endpoint_actor_matrix` |
| View-to-download escalation | Use a view grant at the attachment URL | `policy.decide` returns 403 for view-only download attempts. | `test_share_upgrade_revoke_and_delete` |
| Unauthorized share, revoke, or delete | Send a mutation for someone else's document | `policy.decide` allows management only to the owner or admin. | `test_endpoint_actor_matrix` |
| Stale link after revocation | Reuse the original document URL | The URL identifies a document. The dependency reads the current grant for every request. | `test_share_upgrade_revoke_and_delete` |
| Session fixation or theft | Reuse a pre-rotation ID, logged-out ID, expired ID or modified cookie | `accounts.new_session` rotates IDs, `end_session` removes hashes, and `current_user` checks expiry. Secure host cookies reduce exposure. | `test_session_rotation_expiry_and_logout` |
| CSRF | Submit a mutation without the signed form token, or reuse a token from another session | `tokens.valid_csrf` checks cookie equality and the session-bound HMAC. | `test_upload_validation_xss_and_csrf`, `test_csrf_is_bound_to_session` |
| XSS via filename or file content | Include markup in metadata or send HTML as text | Jinja autoescape, sanitized filenames, a strict CSP, sandboxed preview and `nosniff`. | `test_upload_validation_xss_and_csrf`, `test_filename_and_content_validation` |
| Malicious upload | Submit unsupported or oversized content | `RequestProtection` bounds the HTTP body. `inputs.classify_file` checks the allowed extension, a file signature or UTF-8, and byte count. ZIP is attachment-only. | `test_upload_validation_xss_and_csrf`, `test_filename_and_content_validation` |
| SQL injection | Submit SQL fragments in credentials | Queries use bound ORM expressions. Input validation limits account identifiers. | `test_signup_login_generic_error_and_rate_limit` |
| Brute force and account enumeration | Guess passwords or vary the account identifier | `accounts.take_attempt` physically stores per-address buckets in PostgreSQL. Login checks Argon2id for known and unknown accounts and uses one rejection message. | `test_signup_login_generic_error_and_rate_limit` |
| Audit tampering | Modify, truncate or delete entries, or edit a row with an owner credential | Migration privileges and trigger protect the table. `audit.verify_chain` recomputes the chain. | `test_audit_entries_permissions_and_tamper_detection`, `test_hash_is_canonical_and_covers_content` |
| Missing audit entry after a mutation | Cause audit storage to fail during mutation | `record_access` commits the operation and audit append in one transaction. | `test_failed_audit_rolls_back_document_change` |
| Race between revoke and download | Fetch the file while the revoke is still running | `documents.authorize` takes the same document row lock before reading permissions or issuing a mutation. | `test_concurrent_revoke_serializes_download` |
| Admin abuse | Use administration access to fetch another owner's file | `policy.decide` restricts the administrator on others' documents to management and audit actions, even with a grant. | `test_endpoint_actor_matrix`, `test_admin_cannot_read_other_users_files_even_with_grant` |
| Information leak in errors | Compare missing and unauthorized documents or known and unknown login identifiers | Uniform status and message for unavailable documents and failed login, plus neutral validation errors. | `test_share_upgrade_revoke_and_delete`, `test_signup_login_generic_error_and_rate_limit` |

## Known limits

- View permission exposes inline preview bytes to the recipient's browser. The attachment endpoint enforces download permission. Screenshots, copying, browser saves and inspection of an authorized response are possible.
- Revocation denies requests authorized after commit. An earlier request can finish sending its response, and previously delivered bytes cannot be recalled.
- Format checks are lightweight. The app stores ZIP bytes without unpacking or scanning them. Browser viewers can restrict some sandboxed PDFs, and checks cannot guarantee file safety.
- The audit covers application-level attempts, including denied decisions. Rejected transport or parsing requests, requests dropped before routing, and operations rolled back during a database outage cannot all produce committed audit rows.
- The chain detects an edit or gap against its recorded hashes. An operator capable of rewriting the entire chain or removing a suffix can also change what head the database reports. Store a trusted head separately to detect this.
- A stolen valid session grants access until expiry or invalidation. No MFA, password reset, or email ownership verification is included. Share with accounts you have verified independently.
- Fixed-window limits can allow a burst near the boundary or be evaded by spreading attempts across addresses. Long-lived deployments need a retention policy for expired sessions and old rate buckets, regular backups, and upstream request controls.
