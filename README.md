# trustvault

A document-sharing vault with private uploads, per-account view and download permissions, immediate revocation, and an append-only, hash-chained audit log.

## Run locally

Install Python 3.12 and Docker with Compose. Run the setup from the repository root in Bash or Git Bash.

```bash
python -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements-dev.txt
python scripts/setup_local.py
docker compose up -d --wait db
alembic upgrade head
uvicorn trustvault.asgi:app --reload
```

On Windows PowerShell, activate with `.venv\Scripts\Activate.ps1` and run the remaining commands as shown. Open [the local app](http://127.0.0.1:8000/signup) and create two accounts. Compose persists the database in a named volume. `docker compose down` stops it and keeps that volume.

| Variable | Purpose |
| --- | --- |
| `DATABASE_URL` | Runtime URL for the restricted `trustvault_app` role |
| `MIGRATION_DATABASE_URL` | Schema owner URL used by Alembic on an operator machine or migration runner |
| `CSRF_SECRET` | Random secret used to sign form tokens |
| `SECURE_COOKIES` | Defaults to `true`. Set to `false` for local HTTP only |
| `POSTGRES_PASSWORD`, `APP_DB_PASSWORD` | Local Compose database role passwords |
| `PORT` | HTTP port used by the Docker container |
| `FORWARDED_ALLOW_IPS` | Uvicorn proxy trust list for deployments with known ingress addresses |

### Promote an admin

Sign up for the account, then connect as the migration owner in a trusted terminal.

```bash
docker compose exec db psql -U postgres -d vault
```

```sql
UPDATE users SET is_admin = true WHERE email = 'admin@example.com';
\q
```

Administrators can manage others’ shares, delete documents, and inspect the audit log. They can preview or download documents they own. Equal login and authorization rules apply to the admin UI and direct URLs.

## Verify the project

Run the full suite against a **disposable migrated PostgreSQL database**. The database tests temporarily modify one audit entry as the migration owner to exercise tamper detection. A fresh local Compose database is suitable before it contains real documents.

```bash
set -a
source .env
set +a
export TEST_DATABASE_URL="$DATABASE_URL"
export TEST_MIGRATION_DATABASE_URL="$MIGRATION_DATABASE_URL"
ruff check .
python -m pytest -q
```

The workflow provisions PostgreSQL 17, creates the runtime role, applies the migration, then runs Ruff and pytest on pushes and pull requests. The HTTP tests use FastAPI's in-process test client and the disposable database. They cover every document route × actor × document state, CSRF and session rotation, the next request after revocation, concurrent revoke/download, and audit integrity.

The following checks run with the Python standard library.

```bash
python -m unittest discover -s tests -p 'test_policy.py'
python -m unittest discover -s tests -p 'test_inputs.py'
python -m unittest discover -s tests -p 'test_chain.py'
```

## Deploy to Render with persistent PostgreSQL

1. Create a PostgreSQL database on an external provider that supports custom roles, for example Neon. Use its direct connection URL for migration and require TLS using the provider's connection options.
2. Connect as the schema owner to that database using `psql` and create a separate runtime role. `\password` prompts interactively.
   ```sql
   CREATE ROLE trustvault_app LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT;
   \password trustvault_app
   ```
3. Supply `MIGRATION_DATABASE_URL` locally and run `alembic upgrade head`. The migration sets table privileges and the audit trigger. Always run migrations before releasing compatible application code.
4. Create a Render Blueprint from this repository. Set `DATABASE_URL` to the **runtime role's** TLS URL. Percent-encode special characters in passwords. The blueprint generates the CSRF secret, enables secure cookies, and checks `/healthz`. Keep migration owner credentials in the migration environment.
5. Check the service's HTTPS `/healthz`, then follow the demo sequence in a private browser on another device. An uptime monitor can call `/healthz` and detect cold starts or availability issues. Configure Uvicorn to trust forwarded client IPs only when you know the trusted ingress addresses. With a shared proxy address and no trusted forwarding, account rate limits can affect multiple visitors.

Database bytes live in PostgreSQL and survive web redeploys. Keep a database backup and a separately recorded audit head. Render's free web services may sleep, and the live check may take longer after idle time.

## Architecture and interview walkthrough

| Path | What to explain |
| --- | --- |
| `trustvault/accounts.py`, `security.py`, `tokens.py` | Argon2id verifies a stored or dummy hash. Login rotates a random session ID. PostgreSQL stores only its hash and expiry. Form tokens are signed and bound to the session ID. |
| `trustvault/documents.py`, `policy.py` | All document routes attach an authorization dependency. The dependency derives identity from the session, locks the document row, then reads the active grant. A later read observes a committed revoke. |
| `trustvault/app.py`, `templates/` | Jinja renders by default with escaping. List queries are scoped to the owner or recipient. Preview responses are sandboxed. The download endpoint checks its own permission before loading bytes. |
| `trustvault/audit.py`, `chain.py` | The audit append is part of the operation's transaction. A PostgreSQL transaction-scoped advisory lock serializes writers. The locked head supplies the next sequence, so a rolled-back write leaves no sequence gap. |
| `migrations/versions/0001_initial.py` | The schema owner installs an append-only trigger and grants the runtime role `SELECT` and `INSERT` on the audit table. A role owner can disable a trigger, so external checkpoints matter. |

Owners can review the actions on their own documents, including deleted documents, plus their successful logins. Administrators can review every entry. Failed logins have no authenticated actor. Verification recomputes the global chain and reports its last verified hash and first broken sequence, so the verification status is visible to signed-in users even when entries are scoped.

PDF, PNG, JPEG and UTF-8 TXT support inline previews. ZIP uploads expose metadata to view-only recipients and can be downloaded by a user with download permission. Deletion is logical, so bytes and audit history remain in the database.

## Demo sequence

1. Sign in as an owner, upload a TXT document, and open its preview.
2. Sign in as a second user in a separate browser profile and open the document URL. The vault returns 404.
3. Grant View. The second user can preview the file. The same user's direct download URL returns 403.
4. Upgrade the grant to View and download. The same URL now serves an attachment.
5. Revoke the grant. Refresh the old preview and download URLs. Both return 404.
6. Open the owner's audit log and review the viewer's allowed and denied events. Copy the verified head and timestamp to an external checkpoint if you are recording evidence.

## Local verification

Ruff and Alembic's schema check passed. Pytest passed all 19 tests and 210 policy subtests against PostgreSQL 17.12. A Chromium run with two separate browser sessions covered upload, view-only preview, download upgrade, revocation and the verification endpoint.

[Watch the local browser demo](docs/demo.gif)

The following hash is the verified head from the disposable demo database on December 9, 2026.

```text
c87bbf903ddd2bdae8a8f0c59d79d1feea9e611edadea1e44a4dd173b3bffe4f
```

GitHub Actions and a public Render deployment have yet to run. The project includes in-process security regression tests. The challenge's remote `attack.py` harness and deployed evidence are absent.

See [THREATS.md](THREATS.md) for the threat-to-test mapping and limits, and [PROMPTS.md](PROMPTS.md) for the AI-assisted development record.
