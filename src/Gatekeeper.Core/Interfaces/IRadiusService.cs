using System.Net;

namespace Gatekeeper.Core.Interfaces;

/// <summary>
/// Service for RADIUS (RFC 2865) authentication handling.
/// Processes Access-Request messages and returns Access-Accept/Reject/Challenge responses.
/// </summary>
public interface IRadiusService
{
    /// <summary>
    /// Processes a RADIUS Access-Request using PAP authentication.
    /// </summary>
    Task<RadiusAuthResult> AuthenticatePapAsync(
        Guid tenantId, string username, string password, IPAddress nasIpAddress, CancellationToken ct);

    /// <summary>
    /// Processes a RADIUS Access-Request using CHAP authentication.
    /// </summary>
    Task<RadiusAuthResult> AuthenticateChapAsync(
        Guid tenantId, string username, byte[] chapIdent, byte[] chapResponse, byte[] chapChallenge,
        IPAddress nasIpAddress, CancellationToken ct);

    /// <summary>
    /// Processes a RADIUS Access-Request using MS-CHAPv2 authentication.
    /// </summary>
    Task<RadiusAuthResult> AuthenticateMsChapV2Async(
        Guid tenantId, string username, byte[] ntResponse, byte[] peerChallenge, byte[] authChallenge,
        IPAddress nasIpAddress, CancellationToken ct);

    /// <summary>
    /// Maps a RADIUS user to a Gatekeeper user and returns attribute-value pairs for the response.
    /// </summary>
    Task<IDictionary<string, string>> GetRadiusAttributesAsync(
        Guid tenantId, Guid userId, CancellationToken ct);
}

/// <summary>
/// Result of a RADIUS authentication attempt.
/// </summary>
/// <param name="ResponseType">Access-Accept (2), Access-Reject (3), or Access-Challenge (11).</param>
/// <param name="UserId">The authenticated user ID, if accepted.</param>
/// <param name="Attributes">RADIUS attribute-value pairs to include in the response.</param>
/// <param name="ReplyMessage">Optional reply message for the NAS to display.</param>
public sealed record RadiusAuthResult(
    RadiusResponseType ResponseType,
    Guid? UserId,
    IDictionary<string, string>? Attributes,
    string? ReplyMessage);

/// <summary>
/// RADIUS response packet types per RFC 2865.
/// </summary>
public enum RadiusResponseType
{
    /// <summary>Access-Accept (code 2).</summary>
    AccessAccept = 2,
    /// <summary>Access-Reject (code 3).</summary>
    AccessReject = 3,
    /// <summary>Access-Challenge (code 11).</summary>
    AccessChallenge = 11
}
