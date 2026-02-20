namespace Gatekeeper.Core.Interfaces;

/// <summary>
/// Implements WS-Federation Passive Requestor Profile for browser-based SSO
/// using SAML 1.1 security tokens.
/// </summary>
public interface IWsFederationService
{
    /// <summary>
    /// Processes a WS-Federation sign-in request (wa=wsignin1.0).
    /// Returns a SAML 1.1 security token response for POST back to the relying party.
    /// </summary>
    Task<WsFederationSignInResult> ProcessSignInAsync(Guid tenantId, Guid userId,
        string wtrealm, string wreply, string? wctx, CancellationToken ct);

    /// <summary>
    /// Processes a WS-Federation sign-out request (wa=wsignout1.0).
    /// </summary>
    Task ProcessSignOutAsync(Guid tenantId, Guid userId, string? wreply, CancellationToken ct);

    /// <summary>
    /// Generates WS-Federation metadata (FederationMetadata.xml) for this STS.
    /// </summary>
    Task<string> GenerateMetadataAsync(string issuer, CancellationToken ct);
}

/// <summary>Result of WS-Federation sign-in processing.</summary>
public sealed record WsFederationSignInResult(
    bool Success,
    string? WResult,
    string? Wreply,
    string? Wctx,
    string? Error);
