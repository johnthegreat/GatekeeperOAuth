using Gatekeeper.Core.Interfaces;

namespace Gatekeeper.Infrastructure.Persistence;

/// <summary>
/// Phase 1 single-tenant provider. Always returns the "public" schema.
/// Replaced by TenantResolutionMiddleware-backed provider in later phases.
/// </summary>
public sealed class DefaultTenantProvider : ITenantProvider
{
    /// <summary>
    /// The default PostgreSQL schema used in single-tenant mode.
    /// </summary>
    public const string DefaultSchema = "public";

    /// <inheritdoc />
    public string GetCurrentSchema() => DefaultSchema;

    /// <inheritdoc />
    public Guid? GetCurrentTenantId() => null;
}
