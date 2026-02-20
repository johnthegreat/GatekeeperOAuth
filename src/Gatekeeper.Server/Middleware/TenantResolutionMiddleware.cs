namespace Gatekeeper.Server.Middleware;

/// <summary>
/// Resolves the current tenant from the request context (hostname, header, or path).
/// Phase 1: single-tenant pass-through. The <see cref="Gatekeeper.Infrastructure.Persistence.DefaultTenantProvider"/>
/// already returns null/public schema.
/// In multi-tenant phases, this middleware will resolve the tenant and configure
/// the scoped ITenantProvider with the correct tenant ID and schema.
/// </summary>
public sealed class TenantResolutionMiddleware
{
    private readonly RequestDelegate _next;

    public TenantResolutionMiddleware(RequestDelegate next)
    {
        _next = next;
    }

    public async Task InvokeAsync(HttpContext context)
    {
        // TODO:HOOK:TENANT_RESOLUTION — Phase 3: Multi-tenant resolution
        // Future: resolve tenant from Host header, X-Tenant-ID header, or path segment.
        // Set resolved tenant in scoped ITenantProvider and configure DB schema context.

        await _next(context);
    }
}
