namespace Gatekeeper.Core.Interfaces;

/// <summary>
/// Implements CAS (Central Authentication Service) protocol v2/v3 including
/// service ticket issuance, validation, proxy tickets, and single logout.
/// </summary>
public interface ICasService
{
    /// <summary>
    /// Issues a one-time CAS service ticket for the authenticated user and target service.
    /// </summary>
    Task<string> IssueServiceTicketAsync(Guid tenantId, Guid userId, string serviceUrl, CancellationToken ct);

    /// <summary>
    /// Validates a CAS service ticket (v2). Returns the principal name or null if invalid.
    /// The ticket is consumed (one-time use).
    /// </summary>
    Task<CasValidationResult> ValidateTicketAsync(Guid tenantId, string ticket, string serviceUrl, CancellationToken ct);

    /// <summary>
    /// Validates a CAS service ticket (v3) and returns attributes.
    /// </summary>
    Task<CasValidationResult> ValidateTicketV3Async(Guid tenantId, string ticket, string serviceUrl, CancellationToken ct);

    /// <summary>
    /// Issues a proxy ticket for a back-end service using a proxy-granting ticket.
    /// </summary>
    Task<string?> IssueProxyTicketAsync(Guid tenantId, string proxyGrantingTicket, string targetService, CancellationToken ct);

    /// <summary>
    /// Performs CAS single logout for the given user session.
    /// </summary>
    Task LogoutAsync(Guid tenantId, Guid userId, CancellationToken ct);
}

/// <summary>CAS ticket validation result for v2/v3.</summary>
public sealed record CasValidationResult(
    bool Success,
    string? Principal,
    string? Error,
    IDictionary<string, string>? Attributes);
