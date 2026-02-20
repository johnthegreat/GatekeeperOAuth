# CLAUDE.md — Gatekeeper OAuth/OIDC Server

OAuth 2.0 / OIDC authorization server. C# 13, .NET 10, ASP.NET Core (Controller-based), EF Core + PostgreSQL 16, Redis 7, Serilog, xUnit + Testcontainers.

**Full architecture:** `IMPLEMENTATION_PLAN.md`
**Phase status:** `docs/phase-progress.md`
**Coding conventions:** `docs/coding-conventions.md`
**RFC reference:** `docs/rfc-reference.md`

Read these docs only when actively working on a task that requires them.

---

## Architecture Rules (Do Not Violate)

1. **Interface-first.** Every service/store/provider/handler has an interface in `Gatekeeper.Core/Interfaces/`. No concrete dependencies. Register via DI in `Program.cs`.
2. **`Gatekeeper.Core` has ZERO infrastructure dependencies.** All abstractions here; implementations in `Gatekeeper.Infrastructure`.
3. **Grant handlers are pluggable.** Each implements `IGrantHandler`, routed by `grant_type`. New grant = new class + DI. Never modify existing handlers.
4. **Fail-secure.** Redis down → fall back to DB for revocation. MFA fails → login fails. Policy error → deny. Never fail-open, never skip revocation, never bypass MFA.
5. **Secrets hashed, never plaintext.** Client secrets: Argon2id. Auth codes/refresh tokens/device codes: SHA-256. Plaintext returned once, never persisted.
6. **Signing keys encrypted at rest.** AES-256-GCM, KEK from `GATEKEEPER__Security__KeyEncryptionKey` env var.
7. **Events everywhere.** Every significant action → `IEventPublisher` + `EventType` enum. Audit logging subscribes to all.
8. **Tenant isolation.** Multi-tenant via PG schemas. `TenantResolutionMiddleware` sets context. All queries tenant-scoped.
9. **`TODO:HOOK` markers.** Add `// TODO:HOOK:{NAME} — Phase N: description` at every future extension point.

---

## Model Selection

Use **Opus** for all code reading and writing tasks. This is a security-critical auth system where consistency, correctness, and first-attempt accuracy matter more than per-token cost. The built-in Explore sub-agent handles file scanning and search automatically.

---

## Test Execution (CRITICAL — READ EVERY TIME)

- **ALWAYS** run tests with a timeout and quiet output:
  ```bash
  timeout 120 dotnet test --filter "FullyQualifiedName~{TestClass}" --verbosity quiet 2>&1 | tail -50
  ```
- **NEVER** run `dotnet test` without `--verbosity quiet` and `| tail -50`. Serilog output will flood the context window.
- **NEVER** run the full test suite. Only run tests for the specific files you changed.
- If a test hangs or produces excessive output, **kill it immediately** and investigate the specific test in isolation.
- If tests fail, re-run **only the single failing test** to get the error details.
- When running tests, **delegate to a sub-agent** so verbose output stays out of the main context. Return only: pass/fail, failure count, and specific failure messages (max 20 lines).

---

## File Reading Rules

- **Do NOT read files to "understand the project."** Use `IMPLEMENTATION_PLAN.md` or `docs/` files.
- **Only read files you are actively modifying.**
- **Never read:** `node_modules/`, `dist/`, `build/`, `obj/`, `bin/`, `coverage/`, `*.log`, `TestResults/`
- To check implementations in other files, **use grep/ripgrep for specific symbols** rather than reading entire files.
- **Do NOT re-read a file you just wrote** — you know what's in it.
- **Batch related edits** — make all related file changes in a single pass before running tests.

---

## Output Rules

- Keep responses concise. No summarizing what you just did unless asked.
- Do not echo back file contents after editing.
- Do not explain code you just wrote unless asked.

---

## Session Rules

- Complete a **MAXIMUM of 5 tasks** per prompt, then stop and report status.
- Update `docs/phase-progress.md` after completing tasks.
- You are **NOT** to directly commit to Git.
- Check on sub-agent status every 30-60 seconds if they are running.

---

## Running Locally

```bash
docker compose up -d postgres redis
dotnet ef database update --project src/Gatekeeper.Infrastructure
dotnet run --project src/Gatekeeper.Server
dotnet test  # (but follow Test Execution rules above for actual usage)
```
