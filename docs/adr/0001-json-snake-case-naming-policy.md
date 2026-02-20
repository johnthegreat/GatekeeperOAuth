# ADR-0001: Global JSON Snake Case Naming Policy

**Status:** Accepted
**Date:** 2026-02-19
**Decision Makers:** John Nahlen (project owner)

## Context

Gatekeeper is an OAuth 2.0 / OIDC authorization server. Its API surface has two categories:

1. **Protocol endpoints** (`/connect/*`, `/scim/*`, `/.well-known/*`) — JSON field names are dictated by RFCs (e.g., `access_token`, `token_type`, `client_id`, `redirect_uris`). These are immutably snake_case.
2. **Admin endpoints** (`/api/v1/admin/*`) — Internal management API for clients, users, scopes, LDAP, SAML, mTLS, etc. Field names are our choice.

The codebase uses standard C# PascalCase for DTO properties (`IsActive`, `BaseDn`, `ValidateChain`), while all API response objects already use snake_case via anonymous objects with literal property names (`is_active`, `base_dn`, `validate_chain`).

ASP.NET's default `System.Text.Json` deserialization uses case-insensitive matching, which resolves `name` to `Name` but **cannot** resolve `is_active` to `IsActive` — the underscore makes them fundamentally different strings. This caused 14 test failures and represented a latent binding bug across ~221 DTO properties in ~30 request DTOs.

## Decision

We adopt a **global `JsonNamingPolicy.SnakeCaseLower`** configured in `Program.cs`:

```csharp
builder.Services.AddControllers()
    .AddJsonOptions(o =>
        o.JsonSerializerOptions.PropertyNamingPolicy =
            JsonNamingPolicy.SnakeCaseLower);
```

## Options Considered

### Option A: `[JsonPropertyName]` on individual properties

Add explicit `[JsonPropertyName("snake_name")]` attributes to all ~221 multi-word PascalCase properties across ~30 request DTOs.

**Advantages:**
- Explicit and self-documenting at the property level
- No global side effects; each property declares its own wire name
- Aligns with the general preference for explicit, readable solutions over clever abstractions

**Disadvantages:**
- ~221 manual additions across ~30 files
- No enforcement mechanism — new DTOs silently fail if a developer forgets the attribute
- Does not help response serialization (anonymous response objects still require manually-chosen snake_case property names)
- High maintenance burden; every new multi-word property requires a corresponding attribute

### Option B: Global `JsonNamingPolicy.SnakeCaseLower` (chosen)

A single configuration line that automatically maps PascalCase C# properties to snake_case JSON in both directions (serialization and deserialization).

**Advantages:**
- Fixes all 221 existing properties and any future properties with one line
- Eliminates an entire class of bugs — impossible for new DTOs to silently fail
- Consistent with the project's already-established snake_case API convention
- Consistent with OAuth/OIDC ecosystem conventions (RFC 6749, 7591, 8705, etc.)
- Reduces DTO boilerplate; request DTOs are clean PascalCase C#

**Disadvantages:**
- Implicit behavior — the naming transformation is not visible at the property level
- Affects all controller serialization globally; any endpoint that relied on PascalCase output would break (audit required)
- `[JsonPropertyName]` attributes take precedence, so any existing explicit attributes may mask policy behavior

### Option C: Both (defense-in-depth)

Apply the global policy AND add `[JsonPropertyName]` to all properties.

**Advantages:**
- If the global policy is accidentally removed, attributes still work
- If a developer forgets an attribute, the policy still works

**Disadvantages:**
- Redundant — `[JsonPropertyName]` takes precedence when present, making the policy a no-op for annotated properties
- Not true defense-in-depth; the test suite already provides the safety net (any policy removal would cause immediate, widespread test failures)
- Doubles the maintenance burden — both the policy and every attribute must stay in sync
- Adds visual noise to every DTO for no functional benefit

## Rationale

Although we generally favor explicit, readable solutions over clever abstractions, the global policy is the correct choice here because:

1. **It is not an abstraction — it is a configuration.** The policy declares a project-wide API convention, not a behavioral abstraction. It is analogous to setting a global date format or logging level.

2. **Explicitness at the wrong level creates noise.** Annotating 221 properties with `[JsonPropertyName]` makes each property individually explicit but obscures the project-level decision that "this API uses snake_case." The policy makes the *convention* explicit in one place.

3. **The failure mode of the explicit approach is silent bugs.** A missing `[JsonPropertyName]` attribute causes a binding failure at runtime with no compiler warning. The global policy eliminates this failure mode entirely.

4. **The project's API convention is already snake_case.** Every response object, every test payload, and every RFC-mandated field already uses snake_case. The policy formalizes what was already true by convention.

## Consequences

- All controller JSON serialization and deserialization uses snake_case naming automatically.
- New DTOs require no special attributes for snake_case binding.
- `[JsonPropertyName]` should only be used for edge cases where `SnakeCaseLower` produces an incorrect result (e.g., unusual abbreviations).
- Manual `JsonSerializer.Serialize()` calls outside of controller context are NOT affected (they use default options unless explicitly configured).
- The `docs/coding-conventions.md` should be updated to reflect this policy.
