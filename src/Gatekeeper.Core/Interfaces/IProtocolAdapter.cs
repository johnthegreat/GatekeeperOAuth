namespace Gatekeeper.Core.Interfaces;

/// <summary>
/// Unified protocol adapter interface for heterogeneous authentication protocols.
/// Each exotic protocol (Kerberos, Smart Card, CAS, WS-Federation, WS-Trust, RADIUS)
/// implements this interface for unified management.
/// </summary>
public interface IProtocolAdapter
{
    /// <summary>
    /// Unique protocol identifier (e.g., "kerberos", "smartcard", "cas", "wsfed", "wstrust", "radius").
    /// </summary>
    string ProtocolName { get; }

    /// <summary>
    /// Human-readable display name for the protocol.
    /// </summary>
    string DisplayName { get; }

    /// <summary>
    /// Whether this protocol is currently enabled for the given tenant.
    /// </summary>
    Task<bool> IsEnabledAsync(Guid tenantId, CancellationToken ct);

    /// <summary>
    /// Returns protocol metadata (endpoints, supported features, configuration schema).
    /// </summary>
    Task<ProtocolMetadata> GetMetadataAsync(Guid tenantId, CancellationToken ct);

    /// <summary>
    /// Performs protocol-specific logout/cleanup for a user.
    /// </summary>
    Task LogoutAsync(Guid tenantId, Guid userId, CancellationToken ct);
}

/// <summary>
/// Metadata describing a protocol adapter's capabilities and endpoints.
/// </summary>
public sealed record ProtocolMetadata(
    string ProtocolName,
    string DisplayName,
    bool Enabled,
    IDictionary<string, string> Endpoints,
    IReadOnlyList<string> SupportedFeatures,
    IDictionary<string, object>? Configuration);

/// <summary>
/// Service for managing protocol adapter registrations and per-tenant configuration.
/// </summary>
public interface IProtocolAdapterRegistry
{
    /// <summary>
    /// Returns all registered protocol adapters.
    /// </summary>
    IReadOnlyList<IProtocolAdapter> GetAll();

    /// <summary>
    /// Returns a specific protocol adapter by name, or null if not registered.
    /// </summary>
    IProtocolAdapter? Get(string protocolName);

    /// <summary>
    /// Returns all enabled protocols for a tenant.
    /// </summary>
    Task<IReadOnlyList<ProtocolMetadata>> GetEnabledProtocolsAsync(Guid tenantId, CancellationToken ct);

    /// <summary>
    /// Enables a protocol for a tenant with the given configuration.
    /// </summary>
    Task EnableProtocolAsync(Guid tenantId, string protocolName, IDictionary<string, object>? configuration, CancellationToken ct);

    /// <summary>
    /// Updates the configuration of an enabled protocol for a tenant.
    /// </summary>
    Task UpdateProtocolConfigAsync(Guid tenantId, string protocolName, IDictionary<string, object> configuration, CancellationToken ct);

    /// <summary>
    /// Disables a protocol for a tenant.
    /// </summary>
    Task DisableProtocolAsync(Guid tenantId, string protocolName, CancellationToken ct);
}
