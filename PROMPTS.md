# AI assistance record

Tool used: ChatGPT Codex. The first two observations below were already recorded in this file. The expanded entries are retrospective, reconstructed on December 10 from the project chat, test output and repository history. Dates are project-local. The first three implementation commits were re-attributed when the private repository was recreated at the developer's request. Git author metadata alone does not describe who wrote the code.

### December 9 — Administrator access to another owner's file

The assignment asked for separate document permissions and administrative controls. The first policy draft allowed an administrator to fall through to a recipient grant for another owner's file. Codex separated management permission from access to file bytes and added a regression test for that overlap. This account of the first draft comes from the original project notes. [Authorization policy](https://github.com/Lalitharachabathuni/trustvault/commit/07f2298)

### December 9 — Testing against PostgreSQL

The developer wanted a runnable project. Initial dependency installation timed out and the original workspace lacked a running PostgreSQL server. Codex retried installation and used a disposable server to exercise database permissions, revocation and the audit chain. The project notes recorded a browser demonstration and the PostgreSQL test run. [Verification and deployment evidence](https://github.com/Lalitharachabathuni/trustvault/commit/ea8d4da)

### December 10 — Local signup and CSRF cookies

The developer asked Codex to wire TrustVault to Neon and prove signup and document access worked. The health check passed but the first HTTP signup returned 403. Even with SECURE_COOKIES=false, the app treated the nonempty configuration string as true and issued a secure cookie on local HTTP. Codex corrected the boolean conversion, restarted the local server and verified signup, login, upload, download and the audit chain against Neon. [Configuration fix](https://github.com/Lalitharachabathuni/trustvault/commit/f61ce0a)

### December 10 — Public homepage and protected vault

The developer asked for a public landing page with separate sign-in and signup. Codex moved the protected dashboard to /vault. Its first test run failed because the route-coverage test still expected authentication on the homepage. Codex added the new homepage to the public route list and checked that anonymous requests to /vault still returned 401. [Homepage and route tests](https://github.com/Lalitharachabathuni/trustvault/commit/3335e10)

### December 10 — Homepage feedback

The developer wanted more useful controls in the available space. Codex added a permission explorer and searchable document libraries, but replaced the animated vault dial the developer liked. After that feedback, Codex restored the original animation and moved the permission explorer, file guide and sharing guidance underneath. [First revision](https://github.com/Lalitharachabathuni/trustvault/commit/39db550) · [Correction](https://github.com/Lalitharachabathuni/trustvault/commit/8a7ff64)

### December 10 — Exactly one audit entry per action

The developer asked for a requirement-by-requirement audit. The existing tamper test counted allowed and denied downloads, leaving a gap in the evidence for the other required actions. On request, Codex added a test that measures the audit sequence around each request and checks identity, document, recipient, timestamp, outcome and status. The full suite passed on a disposable local PostgreSQL database with 20 tests and 210 policy subtests. [G5 test](https://github.com/Lalitharachabathuni/trustvault/commit/b12df73d6e15a9921e0b4f021daba559f37896c1)
