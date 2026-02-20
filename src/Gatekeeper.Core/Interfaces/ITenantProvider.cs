namespace Gatekeeper.Core.Interfaces;

/// <summary>
/// Resolves the current tenant context for the request.
/// Phase 1 uses a single default tenant; multi-tenant resolution
/// is implemented via TenantResolutionMiddleware in later phases.
/// </summary>
public interface ITenantProvider
{
    /// <summary>
    /// Gets the PostgreSQL schema name for the current tenant.
    /// Returns "public" when no tenant context is set (Phase 1 default).
    /// </summary>
    string GetCurrentSchema();

    /// <summary>
    /// Gets the unique identifier of the current tenant, or <c>null</c> if
    /// no tenant context has been established (e.g. infrastructure endpoints).
    /// </summary>
    Guid? GetCurrentTenantId();
}
