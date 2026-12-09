# AI assistance record

Tool used for this repository draft: ChatGPT Codex. The source prompt was the supplied TrustVault assignment. It requested a Python 3.12 and PostgreSQL implementation with centralized authorization, revocation, transaction-bound audit, tests and deployment instructions.

| Item | What happened | Correction and evidence |
| --- | --- | --- |
| Administrator and grantee permissions overlap | The first policy draft let an administrator fall through to grant-based byte access for someone else's file. | Codex reviewed the least-privilege requirement, made admin operations explicit in `policy.decide`, and added `test_admin_cannot_read_other_users_files_even_with_grant`. |
| Environment verification | The first package installs timed out and the workspace had no PostgreSQL server. | Codex retried package downloads, started a disposable PostgreSQL 17.12 instance, and ran the full suite and a local browser demo. The README records the observed result. |

Append your own review notes, fixes and test evidence as you validate the project. Record what you personally observed and changed before writing the submission form response.
