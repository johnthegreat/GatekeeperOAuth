using Gatekeeper.Core.Constants;
using Gatekeeper.Core.Interfaces;
using Gatekeeper.Core.Models;
using Gatekeeper.Core.Models.Dtos;
using Gatekeeper.Infrastructure.TokenEngine;
using Microsoft.Extensions.Logging;

namespace Gatekeeper.Infrastructure.Services;

/// <summary>
/// Handles the <c>urn:openid:params:grant-type:ciba</c> grant type for
/// Client-Initiated Backchannel Authentication (CIBA) token requests.
/// Validates the <c>auth_req_id</c> status and issues tokens when approved.
/// </summary>
public sealed class CibaGrantHandler : IGrantHandler
{
    private readonly ICibaService _cibaService;
    private readonly ITokenService _tokenService;
    private readonly ILogger<CibaGrantHandler> _logger;

    /// <inheritdoc />
    public string GrantType => "urn:openid:params:grant-type:ciba";

    /// <summary>
    /// Initializes a new instance of the <see cref="CibaGrantHandler"/> class.
    /// </summary>
    /// <param name="cibaService">The CIBA service for request lifecycle management.</param>
    /// <param name="tokenService">The token service for issuing access and refresh tokens.</param>
    /// <param name="logger">The logger instance.</param>
    public CibaGrantHandler(
        ICibaService cibaService,
        ITokenService tokenService,
        ILogger<CibaGrantHandler> logger)
    {
        _cibaService = cibaService;
        _tokenService = tokenService;
        _logger = logger;
    }

    /// <inheritdoc />
    public async Task<GrantResult> HandleAsync(GrantRequest request, CancellationToken ct)
    {
        // Verify the client is authorized for this grant type.
        if (!request.ClientInfo.AllowedGrantTypes.Contains(GrantType))
        {
            _logger.LogInformation(
                "Client {ClientId} not authorized for grant type {GrantType}",
                request.ClientId, GrantType);

            return new GrantResult(
                false,
                Error: "unauthorized_client",
                ErrorDescription: "Client is not authorized for the CIBA grant type.");
        }

        // Extract auth_req_id from request parameters.
        if (!request.Parameters.TryGetValue("auth_req_id", out string? authReqId) ||
            string.IsNullOrWhiteSpace(authReqId))
        {
            return new GrantResult(
                false,
                Error: "invalid_request",
                ErrorDescription: "The 'auth_req_id' parameter is required.");
        }

        // Check the current status of the CIBA request.
        CibaRequestStatus status = await _cibaService.GetStatusAsync(authReqId, ct);

        switch (status)
        {
            case CibaRequestStatus.Pending:
                // Per CIBA spec, the client should continue polling.
                return new GrantResult(
                    false,
                    Error: "authorization_pending",
                    ErrorDescription: "The end-user has not yet completed authentication. Continue polling.");

            case CibaRequestStatus.Expired:
                return new GrantResult(
                    false,
                    Error: "expired_token",
                    ErrorDescription: "The auth_req_id has expired. A new backchannel authentication request is required.");

            case CibaRequestStatus.Denied:
                return new GrantResult(
                    false,
                    Error: "access_denied",
                    ErrorDescription: "The end-user denied the authentication request.");

            case CibaRequestStatus.Consumed:
                // Already consumed; tokens were already issued for this auth_req_id.
                return new GrantResult(
                    false,
                    Error: "invalid_grant",
                    ErrorDescription: "The auth_req_id has already been used.");

            case CibaRequestStatus.Approved:
                // Proceed to consume and issue tokens.
                break;

            default:
                _logger.LogError("Unknown CIBA request status: {Status}", status);
                return new GrantResult(
                    false,
                    Error: "server_error",
                    ErrorDescription: "Internal server error.");
        }

        // Atomically consume the approved request.
        CibaAuthRequest? consumed = await _cibaService.ConsumeAsync(authReqId, ct);

        if (consumed is null)
        {
            // Race condition: another thread consumed it, or status changed.
            _logger.LogWarning(
                "CIBA consume returned null for auth_req_id from client {ClientId}; possible race condition",
                request.ClientId);

            return new GrantResult(
                false,
                Error: "invalid_grant",
                ErrorDescription: "The auth_req_id has already been used or is no longer valid.");
        }

        // Determine the subject for the access token.
        string subject = consumed.UserId.HasValue
            ? consumed.UserId.Value.ToString()
            : request.ClientInfo.OAuthClientId;

        // Parse the granted scopes from the stored request.
        IReadOnlyList<string> grantedScopes = consumed.Scope
            .Split(' ', StringSplitOptions.RemoveEmptyEntries);

        int lifetime = request.ClientInfo.AccessTokenLifetimeSeconds;

        // Build additional claims for DPoP binding (RFC 9449).
        IReadOnlyDictionary<string, object>? additionalClaims = DPoPClaimsHelper.BuildCnfClaims(request.DPoPJkt);

        // Issue access token.
        string accessToken = await _tokenService.CreateAccessTokenAsync(
            subject: subject,
            clientId: request.ClientInfo.OAuthClientId,
            scopes: grantedScopes,
            additionalClaims: additionalClaims,
            lifetimeSeconds: lifetime,
            ct);

        // Issue refresh token for offline_access scope.
        string? refreshToken = null;
        if (grantedScopes.Contains("offline_access"))
        {
            refreshToken = _tokenService.CreateRefreshToken();
        }

        _logger.LogInformation(
            "CIBA grant successful: user {UserId}, client {ClientId}, scopes [{Scopes}]",
            consumed.UserId, request.ClientId, consumed.Scope);

        return new GrantResult(
            Success: true,
            AccessToken: accessToken,
            TokenType: "Bearer",
            ExpiresIn: lifetime,
            RefreshToken: refreshToken,
            Scope: consumed.Scope);
    }
}
