# SafeVault: Defense-in-Depth Web Security & RBAC Lab

[![License: Apache-2.0](https://img.shields.io/badge/License-Apache--2.0-blue.svg)](LICENSE)
[![Release: v1.0.0](https://img.shields.io/badge/Release-v1.0.0-0E8A16.svg)](CHANGELOG.md)
[![CI](https://github.com/jdsaire/fullstack_c8_safevault/actions/workflows/ci.yml/badge.svg)](https://github.com/jdsaire/fullstack_c8_safevault/actions/workflows/ci.yml)
[![Tests: 28 passing](https://img.shields.io/badge/Tests-28%20passing-1D76DB.svg)](.github/workflows/ci.yml)

**Live Demo:** [jdsaire.github.io/fullstack_c8_safevault](https://jdsaire.github.io/fullstack_c8_safevault/) · **Portfolio Hub:** [jdsaire.com](https://jdsaire.com/)  
**Author:** Juan Diego Saire, AI Product & Experience Engineer ([JD·SAIRE AI LAB](https://jdsaire.com), an independent product lab)

> **SIMULATED DATA & HOSTED LAB CAPSTONE NOTICE:** The GitHub Pages deployment serves a static client-side simulation (`[SIM]`) of all 7 interactive security cycles and default demonstration accounts. Running the ASP.NET Core 8.0 and SQLite backend locally executes real server-side validation, BCrypt hashing, HMAC-SHA256 Role-Based Access Control (RBAC), and the 28-test NUnit suite (`[M]`).

| Desktop (`1440px`) | Mobile (`390px`) |
| :---: | :---: |
| ![SafeVault desktop mission hub view at 1440px showing the simulated data badge, 7 security cycle cards, and lab colophon](docs/media/preview-desktop.webp) | ![SafeVault mobile mission hub view at 390px showing stacked navigation, cycle cards, and responsive layout](docs/media/preview-mobile.webp) |

---

## 1. Overview & Domain Problem

Web applications handling user registration, credentials, and role-restricted operational records frequently fail across four boundaries: permissive client-only input checks, string-concatenated SQL queries, timing-leaky password login paths, and unverified session claim parsing. **SafeVault** is an ASP.NET Core 8.0 + SQLite security architecture and interactive 7-cycle verification lab built to enforce and demonstrate defense-in-depth across every layer.

* **Who it serves:** Technical reviewers and engineering hiring managers inspecting testable C# `.NET 8.0` secure coding patterns, SQLite parameterization, BCrypt credential handling, and NUnit regression coverage alongside a zero-setup browser walkthrough.
* **How it works:** When run locally, `Program.cs` serves `site/` and exposes 12 Minimal Application Programming Interface (API) routes backed by SQLite (`UserRepository`), `InputValidator`, `PasswordHasher`, `AuthService`, `AuthorizationService`, and `SecurityAuditService`. On GitHub Pages, `site/js/safevault.js` mirrors those pipelines deterministically in browser `sessionStorage` so every cycle remains inspectable offline.
* **Single biggest technical challenge:** Keeping client-side sanitization, strict server-side input allowlisting, wildcard-safe `LIKE` escaping, and delimiter-checked HMAC-SHA256 token verification aligned without breaking legitimate inputs or leaking account existence via login timing differences. SafeVault resolves this by pairing dual-stage `InputValidator` rules (`250ms` regex timeouts + HTML entity encoding) with a precomputed dummy BCrypt hash check in `AuthService` and parameterized `SqliteParameter` bindings in `UserRepository`.

### Interactive Workspace Inventory (`9` Static Pages in `site/`)

| Surface | Page | Focus Area | Mode |
|---|---|---|---|
| **Mission Hub** | [`site/index.html`](site/index.html) | Cumulative security posture and navigation across Cycles 1 to 7 | `[SIM]` / `[M]` |
| **Cycle 1** | [`site/cycle1-intake.html`](site/cycle1-intake.html) | Allowlist user registration, sanitization pipeline, and SQLite table view | `[SIM]` / `[M]` |
| **Cycle 2** | [`site/cycle2-sqli.html`](site/cycle2-sqli.html) | SQL injection probes and literal `SqliteParameter` binding inspector | `[SIM]` |
| **Cycle 3** | [`site/cycle3-xss.html`](site/cycle3-xss.html) | Cross-Site Scripting (XSS) payload neutralization and `WebUtility.HtmlEncode` | `[SIM]` |
| **Cycle 4** | [`site/cycle4-tests.html`](site/cycle4-tests.html) | Interactive 28-assertion NUnit security suite explorer | `[SIM]` / `[M]` |
| **Cycle 5** | [`site/cycle5-auth.html`](site/cycle5-auth.html) | BCrypt hash structure dissector (`$2a$12$...`) and anti-enumeration login | `[SIM]` / `[M]` |
| **Cycle 6** | [`site/cycle6-rbac.html`](site/cycle6-rbac.html) | Role-Based Access Control simulator (`Admin`, `Auditor`, `User`, `Guest`) | `[SIM]` / `[M]` |
| **Cycle 7** | [`site/cycle7-debug.html`](site/cycle7-debug.html) | Audit ledger (`V1`-`V4 [M]` vs. `S1`-`S2 [SIM]`) and wildcard-safe `LIKE` search | `[SIM]` / `[M]` |
| **Standalone Form** | [`site/webform.html`](site/webform.html) | Direct access to the hardened intake form | `[SIM]` / `[M]` |

---

## 2. System Architecture (5 Functional Layers)

```mermaid
flowchart TB
  subgraph L1["1. Static Demo & UI Layer (site/)"]
    Pages["9 HTML Pages (index, cycle1-7, webform) + WCAG AA CSS"]
    Sim["safevault.js (Client Validation & SessionStorage Simulation)"]
    Chrome["ai-lab-favicon.svg + SIMULATED DATA Badge + lab-colophon (v1.0.0)"]
  end

  subgraph L2["2. Minimal API & HTTP Hardening (src/SafeVault/Program.cs)"]
    Headers["Security Headers Middleware (CSP, X-Frame-Options: DENY, nosniff, Referrer-Policy)"]
    Routes["12 Minimal API Endpoints (/submit, /api/users/*, /api/auth/*, /api/admin/*, /api/audit/*, /api/security/*)"]
  end

  subgraph L3["3. Security & Domain Services (src/SafeVault/Services/)"]
    Val["InputValidator (Allowlist + 250ms Regex Timeout + WebUtility.HtmlEncode)"]
    Auth["PasswordHasher (BCrypt cost 4-31) + AuthService (Dummy Hash Anti-Enumeration)"]
    Authz["AuthorizationService (HMAC-SHA256 Tokens + Pipe Delimiter Guard) + SecurityAuditService"]
  end

  subgraph L4["4. Parameterized Data & Schema Layer (src/SafeVault/Data/ & sql/)"]
    Repo["UserRepository (SqliteParameter Bindings + LIKE ESCAPE '\\' + Static DDL Allowlist)"]
    DDL["sql/database.sql & SQLite Users Table (UNIQUE Username + Role Indexes)"]
  end

  subgraph L5["5. CI, Verification & Static Delivery (.github/workflows/ & tests/)"]
    Tests["28 NUnit Assertions (tests/TestInputValidation, TestAuthAndRbac, TestVulnerabilityRemediation)"]
    CI["ci.yml (dotnet build + dotnet test SafeVault.sln on PR)"]
    PagesWF["deploy-pages.yml (GitHub Actions Pages deploy from site/)"]
  end

  Pages --> Sim --> Chrome
  Pages --> Headers --> Routes
  Routes --> Val
  Routes --> Auth
  Routes --> Authz
  Auth --> Repo
  Authz --> Repo
  Val --> Repo --> DDL
  Tests --> L2
  Tests --> L3
  Tests --> L4
  CI --> Tests
  PagesWF --> L1
```

---

## 3. Architectural Decisions & Trade-Offs

| Decision | Alternative Considered | Rationale | Trade-Off |
|---|---|---|---|
| **Static `site/` Pages bundle paired with ASP.NET Core `Program.cs`** | Requiring a hosted `.NET` server for public visitors | Enables zero-cost static GitHub Pages delivery via `deploy-pages.yml` while `Program.cs` serves the exact same `site/` directory when run locally | Static Pages runs client simulation (`[SIM]`) rather than live SQLite persistence |
| **Direct `Microsoft.Data.Sqlite` with `SqliteParameter` and `LIKE ... ESCAPE '\'`** | Entity Framework Core ORM abstraction | Exposes exact SQL parameter bindings, `UNIQUE` constraint behavior, and wildcard escaping transparently for security inspection | Requires explicit schema helper allowlisting (`AllowedSchemaColumns`) |
| **Precomputed dummy BCrypt hash verification on unknown usernames** | Returning `401` immediately when `GetUserAccountByUsernameAsync` returns `null` | Keeps response timing uniform with invalid-password attempts so login latency does not leak registered usernames | Adds one BCrypt verification cycle on unknown-user login probes |
| **HMAC-SHA256 bearer tokens with explicit delimiter and control-char guards** | Server-side session table lookups on every API request | Keeps route authorization stateless and testable while preventing pipe (`|`) claim-index injection | Tokens cannot be revoked mid-TTL without adding a server-side revocation store |

---

## 4. Quantified Scope, Testing & Repository Structure

All counts below are verified directly against disk and CLI execution (`dotnet test SafeVault.sln -c Release`):

* **Automated NUnit tests (`28 / 28` passing `[M]`):**
  * `8` assertions in [`tests/TestInputValidation.cs`](tests/TestInputValidation.cs): SQLi tautologies, stacked `DROP TABLE`, `UNION SELECT`, `<script>` and event-handler XSS neutralization, and username/email boundary rules.
  * `10` assertions in [`tests/TestAuthAndRbac.cs`](tests/TestAuthAndRbac.cs): unique 128-bit BCrypt salts, login token issuance, wrong-password and unknown-user anti-enumeration, SQLi-in-login neutralization, role-matrix access (`Admin`, `Auditor`, `User`), tampered token rejection (`401`), and weak-password rejection.
  * `10` assertions in [`tests/TestVulnerabilityRemediation.cs`](tests/TestVulnerabilityRemediation.cs): embedded XSS in email local-parts, obfuscated `on*=` and URI protocol stripping, wildcard-escaped `LIKE` search, `UNIQUE` username enforcement (`409 Conflict`), DDL identifier allowlisting, pipe-delimiter token injection, BCrypt work-factor bounds (`4`-`31`), null-byte/oversized payload rejection, `[M]`/`[SIM]` audit separation, and end-to-end regression.
* **Backend source (`src/SafeVault/`):** `8` C# files (`Program.cs`, `Data/UserRepository.cs`, `Models/UserSubmission.cs`, and `5` service classes) exposing `12` Minimal API endpoints (`1` static root + `11` JSON routes) and `3` role tiers (`Admin`, `Auditor`, `User`).
* **Frontend workspace (`site/`):** `9` HTML pages, `1` CSS design system (`site/css/styles.css`), `1` client simulation engine (`site/js/safevault.js`), and `1` SVG favicon (`site/ai-lab-favicon.svg`).

```text
fullstack_c8_safevault/
├── .github/                  # Governance INDEX.md, user-story/PR templates, ci.yml & deploy-pages.yml
├── docs/media/               # Compressed desktop (1440px) and mobile (390px) WebP previews (<250 KB)
├── site/                     # Static GitHub Pages bundle (9 HTML pages, css/, js/, ai-lab-favicon.svg)
├── sql/                      # Relational SQL schema definition (database.sql)
├── src/SafeVault/            # ASP.NET Core 8.0 Minimal API, SQLite repo, auth, RBAC & audit services (v1.0.0)
├── tests/                    # 28 NUnit security and regression assertions (Tests.csproj)
├── CHANGELOG.md              # SemVer release ledger (Pre-v1.0.0 through v1.0.0)
├── LICENSE                   # Apache License 2.0 (Copyright 2026 Juan Diego Saire)
├── README.md                 # Project architecture and verification overview
└── SafeVault.sln             # Solution file linking src/SafeVault and tests/
```

---

## 5. Security Controls & Activity 3 Vulnerability Audit (`V1`-`V4 [M]` / `S1`-`S2 [SIM]`)

| ID | Provenance | Target Surface | Risk Diagnosed | Remediation Implemented & Verified |
|---|---|---|---|---|
| **V1** | `Identified in Codebase [M]` | `InputValidator.cs`, `site/js/safevault.js` | Permissive email regex allowed angle brackets and quotes in local-parts; sanitizer omitted broad `on*=` attributes, obfuscated URI schemes, control characters, and regex timeouts. | Enforced strict email allowlist, dangerous-character and control-character rejection, broad `on*=` and `javascript:`/`vbscript:`/`data:text/html` stripping, HTML encoding, and `250ms` `RegexTimeout`. Verified by 2 dedicated NUnit tests. |
| **V2** | `Identified in Codebase [M]` | `UserRepository.cs`, `Program.cs` | Missing runtime `UNIQUE` constraint on `Username`, unwhitelisted DDL column helper, unverified lookup parameter, and missing wildcard-safe directory search. | Added `UNIQUE` username index with `409 Conflict` duplicate guard, static `AllowedSchemaColumns` DDL allowlist, pre-query username checks, and parameterized `LIKE @SearchPattern ESCAPE '\'` search. Verified by 3 dedicated NUnit tests. |
| **V3** | `Identified in Codebase [M]` | `AuthorizationService.cs`, `Program.cs` | Pipe-delimited session tokens lacked explicit `|` and control-character guards; HTTP responses omitted defensive browser security headers. | Added claim-delimiter and control-character guards on token issuance and verification; added global `CSP`, `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, and `Referrer-Policy` headers. Verified by dedicated token-injection test. |
| **V4** | `Identified in Codebase [M]` | `PasswordHasher.cs` | BCrypt `MaxWorkFactor` was capped at `16` instead of the documented standard upper bound of `31`. | Aligned work-factor bounds to `4`-`31` (default `12`) and verified boundary enforcement via NUnit test. |
| **S1** | `Simulated Baseline [SIM]` | User Lookup & Search | Textbook string-concatenated SQL query vulnerable to tautologies and stacked commands. | Contrasted directly against parameterized `SqliteCommand` bindings in `UserRepository.cs`, `SecurityAuditService.cs`, and Cycle 2 / Cycle 7 workspaces. |
| **S2** | `Simulated Baseline [SIM]` | Form & Profile DOM | Textbook unescaped `innerHTML` reflection allowing arbitrary script execution. | Contrasted directly against server-side `Sanitize()` + `WebUtility.HtmlEncode()` and client-side `textContent` / `escapeHtml()` in Cycle 3 / Cycle 7 workspaces. |

---

## 6. Environment Disclosure & Known Limits

* **Static simulation fallback (`[SIM]`):** The live GitHub Pages site operates strictly in browser memory and `sessionStorage` with pre-seeded demo fixtures (`admin_vault`, `carol_audit`, `alice_vault`, `bob_sec`).
* **Local backend persistence (`[M]`):** NUnit tests execute against isolated in-memory SQLite (`Data Source=:memory:`). Running `src/SafeVault` locally uses a local `safevault.db` SQLite file with demonstration seed accounts (`AdminVault#2026`, `AuditVault#2026`, `AliceVault#2026`).
* **Token secret scope:** `AuthorizationService` generates an ephemeral HMAC-SHA256 key when no custom signing key is injected, suitable for local verification and tests rather than multi-instance production hosting.

---

## 7. Run & Verify Locally

Requires the [.NET 8.0 SDK](https://dotnet.microsoft.com/download/dotnet/8.0). Zero external databases or API secrets are needed:

```bash
# 1. Clone the repository
git clone https://github.com/jdsaire/fullstack_c8_safevault.git && cd fullstack_c8_safevault

# 2. Build the solution in Release configuration
dotnet build SafeVault.sln -c Release

# 3. Run all 28 NUnit security and regression tests
dotnet test SafeVault.sln -c Release --no-build --logger "console;verbosity=detailed"

# 4. Run the local ASP.NET Core 8.0 server (serves site/ and API routes)
dotnet run --project src/SafeVault/SafeVault.csproj
```

Every pull request to `main` is verified by [`.github/workflows/ci.yml`](.github/workflows/ci.yml) (`ci` job), running restore, Release build, and all 28 NUnit assertions.

---

## 8. Roadmap, License & Authorship

* **Horizon Issue [#11](https://github.com/jdsaire/fullstack_c8_safevault/issues/11) (`v1.1.0`, `[icebox, enhancement]`):** Add client-side structured security audit-log JSON export in Cycle 7 (`site/cycle7-debug.html`).
* **Release Ledger:** [`CHANGELOG.md`](CHANGELOG.md)
* **License:** Licensed under the [Apache License, Version 2.0](LICENSE) (`Copyright 2026 Juan Diego Saire`).
* **Author & Portfolio:** **Juan Diego Saire, AI Product & Experience Engineer**, building in [JD·SAIRE AI LAB](https://jdsaire.com) · [`jdsaire/designops`](https://github.com/jdsaire/designops).

---

## 9. Program Scope Notice & Tooling Disclosure

This repository originated from the **Microsoft Full Stack Developer** Professional Certificate (Course 8: Security and Authentication Capstone) covering input validation, SQL injection prevention, XSS defense, salted password hashing, Role-Based Access Control, and security vulnerability debugging. It has since been structured as a standalone `v1.0.0` security reference implementation with automated CI, Apache-2.0 licensing, and interactive static fallback.

* **Tooling Disclosure:** An AI environment was used with human direction and verification to assist in structuring input allowlist rules, parameterized SQLite commands, BCrypt and HMAC-SHA256 authentication services, the 28-test NUnit suite, and documentation hygiene.
