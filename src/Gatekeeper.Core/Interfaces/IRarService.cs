using Gatekeeper.Core.Models.Dtos;

namespace Gatekeeper.Core.Interfaces;

/// <summary>
/// Service for validating, persisting, and retrieving Rich Authorization Request (RAR)
/// authorization detail objects per RFC 9396.
/// </summary>
public interface IRarService
{
    /// <summary>
    /// Validates a list of authorization detail objects presented in an authorization
    /// or token request. Dispatches each detail to the registered
    /// <see cref="IRarTypeHandler"/> for its <c>type</c> value.
    /// </summary>
    /// <param name="details">The authorization detail objects to validate.</param>
    /// <param name="ct">Cancellation token.</param>
    /// <returns>
    /// A <see cref="RarValidationResult"/> indicating success or failure with
    /// error details, and the normalized set of validated details.
    /// </returns>
    Task<RarValidationResult> ValidateAsync(IReadOnlyList<AuthorizationDetailDto> details, CancellationToken ct);

    /// <summary>
    /// Persists validated authorization details, associating them with either an
    /// authorization code or an issued access token (or both during the code exchange).
    /// </summary>
    /// <param name="details">The validated authorization detail objects to store.</param>
    /// <param name="authorizationCodeId">
    /// The authorization code identifier to associate these details with, or <c>null</c>
    /// when the details are being stored directly against a token (e.g. client credentials).
    /// </param>
    /// <param name="accessTokenJti">
    /// The JWT ID of the access token to associate these details with, or <c>null</c>
    /// when the details are only being associated with an authorization code at this stage.
    /// </param>
    /// <param name="ct">Cancellation token.</param>
    Task StoreAsync(
        IReadOnlyList<AuthorizationDetailDto> details,
        Guid? authorizationCodeId,
        string? accessTokenJti,
        CancellationToken ct);

    /// <summary>
    /// Retrieves all authorization details associated with a given authorization code.
    /// Used during the authorization code exchange to determine which details to include
    /// in the issued access token.
    /// </summary>
    /// <param name="authorizationCodeId">The authorization code identifier.</param>
    /// <param name="ct">Cancellation token.</param>
    /// <returns>A read-only list of <see cref="AuthorizationDetailDto"/> objects.</returns>
    Task<IReadOnlyList<AuthorizationDetailDto>> GetByAuthorizationCodeAsync(Guid authorizationCodeId, CancellationToken ct);

    /// <summary>
    /// Retrieves all authorization details associated with a given access token.
    /// Used during token introspection and userinfo to return the <c>authorization_details</c>
    /// claim in responses.
    /// </summary>
    /// <param name="jti">The JWT ID (<c>jti</c>) claim of the access token.</param>
    /// <param name="ct">Cancellation token.</param>
    /// <returns>A read-only list of <see cref="AuthorizationDetailDto"/> objects.</returns>
    Task<IReadOnlyList<AuthorizationDetailDto>> GetByAccessTokenAsync(string jti, CancellationToken ct);
}
