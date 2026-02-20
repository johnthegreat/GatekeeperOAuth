namespace Gatekeeper.Core.Models;

/// <summary>
/// Pushed Authorization Request (RFC 9126).
/// Stores authorization parameters server-side and returns a request_uri reference.
/// </summary>
public sealed class PushedAuthorizationRequest
{
    /// <summary>Unique identifier.</summary>
    public Guid Id { get; set; }

    /// <summary>Tenant context.</summary>
    public Guid TenantId { get; set; }

    /// <summary>
    /// Request URI returned to client (e.g., "urn:ietf:params:oauth:request_uri:abc123...").
    /// This is a reference token that the client uses in the authorize request.
    /// </summary>
    public string RequestUri { get; set; } = string.Empty;

    /// <summary>FK to the client that pushed this request.</summary>
    public Guid ClientId { get; set; }

    /// <summary>
    /// JSON-serialized authorization parameters (response_type, scope, redirect_uri, etc.).
    /// All parameters from the PAR request are stored here.
    /// </summary>
    public string ParametersJson { get; set; } = string.Empty;

    /// <summary>When this PAR expires (typically 60-90 seconds).</summary>
    public DateTimeOffset ExpiresAt { get; set; }

    /// <summary>When this PAR was consumed (null = not yet used).</summary>
    public DateTimeOffset? ConsumedAt { get; set; }

    /// <summary>Timestamp when the PAR was created.</summary>
    public DateTimeOffset CreatedAt { get; set; }

    /// <summary>Navigation to client.</summary>
    public Client Client { get; set; } = null!;

    /// <summary>Navigation to tenant.</summary>
    public Tenant Tenant { get; set; } = null!;
}
