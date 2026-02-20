# Coding Conventions — Gatekeeper

## General

- Use Controller-based APIs (not Minimal APIs)
- Use `record` types for request/response DTOs
- Use FluentValidation or manual validation with early returns
- Favor `readonly` and `sealed` where appropriate
- No `var` for non-obvious types
- XML doc comments on all public interfaces and methods
- No magic strings — use constants or enums

## Security Code

- Never interpolate user input into log messages (use Serilog structured logging)
- Never use raw SQL — use EF Core parameterized queries
- Never store secrets in `appsettings.json` — environment variables only
- Always validate redirect URIs with exact string match (no regex)
- Always hash tokens/codes before storage (SHA-256)
- Always check revocation list before accepting a JWT

## Naming

| Pattern | Convention | Example |
|---------|-----------|---------|
| Interfaces | `I{Name}` | `ITokenService`, `IGrantHandler` |
| Grant handlers | `{GrantType}GrantHandler` | `ClientCredentialsGrantHandler` |
| IdP adapters | `{Protocol}ExternalIdpAdapter` | `OidcExternalIdpAdapter` |
| Claim mappers | `{Provider}Mapper` | `PlanningCenterMapper` |
| Middleware | `{Purpose}Middleware` | `RateLimitingMiddleware` |
| Tests | `{ClassUnderTest}Tests` | Method: `{Method}_{Scenario}_{Expected}` |

## Error Handling

- OAuth errors: RFC 6749 format (`error`, `error_description`)
- Admin API errors: RFC 7807 Problem Details (`application/problem+json`)
- Never expose stack traces in production
- Always include `correlation_id` in error responses

## Database

- EF Core migrations committed to source control
- Entity configs in `Gatekeeper.Infrastructure/Persistence/EntityConfigurations/`
- No lazy loading — use explicit `.Include()` or projections
- Index all foreign keys and frequently queried columns
