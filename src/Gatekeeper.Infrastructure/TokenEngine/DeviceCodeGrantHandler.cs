using System.Security.Cryptography;
using System.Text;
using Gatekeeper.Core.Constants;
using Gatekeeper.Core.Events;
using Gatekeeper.Core.Interfaces;
using Gatekeeper.Core.Models;
using Gatekeeper.Core.Models.Dtos;
using Gatekeeper.Infrastructure.Crypto;
using Microsoft.Extensions.Logging;

namespace Gatekeeper.Infrastructure.TokenEngine;

/// <summary>
/// Handles the urn:ietf:params:oauth:grant-type:device_code grant type (RFC 8628).
/// Used for device authorization flow (IoT/TV/CLI scenarios).
/// </summary>
public sealed class DeviceCodeGrantHandler : IGrantHandler
{
    private readonly IDeviceCodeStore _deviceCodeStore;
    private readonly IRefreshTokenStore _refreshTokenStore;
    private readonly ITokenService _tokenService;
    private readonly IOpaqueTokenService _opaqueTokenService;
    private readonly IScopeClaimMapper _scopeClaimMapper;
    private readonly IEventPublisher _eventPublisher;
    private readonly ILogger<DeviceCodeGrantHandler> _logger;

    /// <inheritdoc />
    public string GrantType => "urn:ietf:params:oauth:grant-type:device_code";

    public DeviceCodeGrantHandler(
        IDeviceCodeStore deviceCodeStore,
        IRefreshTokenStore refreshTokenStore,
        ITokenService tokenService,
        IOpaqueTokenService opaqueTokenService,
        IScopeClaimMapper scopeClaimMapper,
        IEventPublisher eventPublisher,
        ILogger<DeviceCodeGrantHandler> logger)
    {
        _deviceCodeStore = deviceCodeStore;
        _refreshTokenStore = refreshTokenStore;
        _tokenService = tokenService;
        _opaqueTokenService = opaqueTokenService;
        _scopeClaimMapper = scopeClaimMapper;
        _eventPublisher = eventPublisher;
        _logger = logger;
    }

    /// <inheritdoc />
    public async Task<GrantResult> HandleAsync(GrantRequest request, CancellationToken ct)
    {
        // Verify client is authorized for this grant type
        if (!request.ClientInfo.AllowedGrantTypes.Contains(GrantType))
        {
            return new GrantResult(false,
                Error: "unauthorized_client",
                ErrorDescription: "Client is not authorized for device_code grant type.");
        }

        // Extract device_code parameter
        if (!request.Parameters.TryGetValue("device_code", out string? deviceCode) ||
            string.IsNullOrWhiteSpace(deviceCode))
        {
            return new GrantResult(false,
                Error: "invalid_request",
                ErrorDescription: "device_code is required.");
        }

        // Hash the device code and look up
        string deviceCodeHash = Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(deviceCode)));
        DeviceCode? storedDeviceCode = await _deviceCodeStore.GetByDeviceCodeHashAsync(deviceCodeHash, ct);

        if (storedDeviceCode is null)
        {
            return new GrantResult(false,
                Error: "invalid_grant",
                ErrorDescription: "Device code not found.");
        }

        // Check expiry
        if (storedDeviceCode.ExpiresAt <= DateTimeOffset.UtcNow)
        {
            return new GrantResult(false,
                Error: "expired_token",
                ErrorDescription: "Device code has expired.");
        }

        // Validate client matches
        if (storedDeviceCode.Client.ClientId != request.ClientId)
        {
            _logger.LogWarning("Device code client mismatch: expected {Expected}, got {Actual}",
                storedDeviceCode.Client.ClientId, request.ClientId);
            return new GrantResult(false,
                Error: "invalid_grant",
                ErrorDescription: "Client mismatch.");
        }

        // Check terminal states first — denied or consumed codes should return
        // immediately without slow_down enforcement (RFC 8628 §3.5).
        if (storedDeviceCode.Status == DeviceCodeStatus.Denied)
        {
            return new GrantResult(false,
                Error: "access_denied",
                ErrorDescription: "User denied the authorization request.");
        }

        if (storedDeviceCode.Status == DeviceCodeStatus.Expired)
        {
            // Status is set to Expired when a code is consumed (single-use).
            // Distinguish between "consumed" (ExpiresAt still in the future)
            // and "genuinely expired" (ExpiresAt in the past).
            bool alreadyUsed = storedDeviceCode.ExpiresAt > DateTimeOffset.UtcNow;
            return new GrantResult(false,
                Error: alreadyUsed ? "invalid_grant" : "expired_token",
                ErrorDescription: alreadyUsed
                    ? "Device code has already been used."
                    : "Device code has expired.");
        }

        // Implement slow_down detection (only for Pending/Authorized states)
        if (storedDeviceCode.LastPolledAt.HasValue)
        {
            TimeSpan timeSinceLastPoll = DateTimeOffset.UtcNow - storedDeviceCode.LastPolledAt.Value;
            if (timeSinceLastPoll.TotalSeconds < storedDeviceCode.Interval)
            {
                // Client is polling too fast, return slow_down error
                await _deviceCodeStore.UpdateLastPolledAsync(storedDeviceCode.Id, ct);

                return new GrantResult(false,
                    Error: "slow_down",
                    ErrorDescription: $"Client must wait at least {storedDeviceCode.Interval} seconds between polling requests.");
            }
        }

        // Update last polled timestamp
        await _deviceCodeStore.UpdateLastPolledAsync(storedDeviceCode.Id, ct);

        // Check remaining non-terminal statuses
        switch (storedDeviceCode.Status)
        {
            case DeviceCodeStatus.Pending:
                // User hasn't authorized yet, client should keep polling
                return new GrantResult(false,
                    Error: "authorization_pending",
                    ErrorDescription: "User has not yet authorized the device. Continue polling.");

            case DeviceCodeStatus.Authorized:
                // User has authorized, proceed to issue tokens
                break;

            default:
                _logger.LogError("Unknown device code status: {Status}", storedDeviceCode.Status);
                return new GrantResult(false,
                    Error: "server_error",
                    ErrorDescription: "Internal server error.");
        }

        // Atomically consume the device code (single-use enforcement)
        bool consumed = await _deviceCodeStore.ConsumeAsync(deviceCodeHash, ct);
        if (!consumed)
        {
            _logger.LogWarning("Device code consumption failed for client {ClientId}", request.ClientId);
            return new GrantResult(false,
                Error: "invalid_grant",
                ErrorDescription: "Device code has already been used or is invalid.");
        }

        if (!storedDeviceCode.UserId.HasValue || storedDeviceCode.User is null)
        {
            _logger.LogError("Authorized device code has no user ID");
            return new GrantResult(false,
                Error: "server_error",
                ErrorDescription: "Internal server error.");
        }

        User user = storedDeviceCode.User;

        // Parse scopes
        IReadOnlyList<string> scopes = storedDeviceCode.Scopes
            .Split(' ', StringSplitOptions.RemoveEmptyEntries);

        int lifetime = request.ClientInfo.AccessTokenLifetimeSeconds;

        // Build additional claims for DPoP binding (RFC 9449 §6.1).
        IReadOnlyDictionary<string, object>? dpopClaims = DPoPClaimsHelper.BuildCnfClaims(request.DPoPJkt);

        // Create access token (JWT or opaque based on client configuration)
        string accessToken = request.ClientInfo.AccessTokenFormat == AccessTokenFormat.Opaque
            ? await _opaqueTokenService.CreateTokenAsync(
                clientId: storedDeviceCode.ClientId,
                userId: storedDeviceCode.UserId,
                scopes: scopes,
                lifetimeSeconds: lifetime,
                ct)
            : await _tokenService.CreateAccessTokenAsync(
                subject: storedDeviceCode.UserId.Value.ToString(),
                clientId: request.ClientInfo.OAuthClientId,
                scopes: scopes,
                additionalClaims: dpopClaims,
                lifetimeSeconds: lifetime,
                ct);

        // Create ID token if openid scope present
        string? idToken = null;
        if (scopes.Contains("openid"))
        {
            IDictionary<string, object> claimValues =
                await _scopeClaimMapper.GetClaimValuesAsync(storedDeviceCode.UserId.Value, scopes, ct);

            var additionalClaims = new Dictionary<string, object>(claimValues);

            idToken = await _tokenService.CreateIdTokenAsync(
                subject: storedDeviceCode.UserId.Value.ToString(),
                clientId: request.ClientInfo.OAuthClientId,
                scopes: scopes,
                nonce: null, // Device flow doesn't support nonce
                accessToken: accessToken,
                authTime: DateTimeOffset.UtcNow, // Use current time as auth_time
                additionalClaims: additionalClaims,
                lifetimeSeconds: lifetime,
                ct);
        }

        // Create refresh token if offline_access granted and client allows it
        string? refreshToken = null;
        if (scopes.Contains("offline_access"))
        {
            // Check client.AllowOfflineAccess
            if (storedDeviceCode.Client.AllowOfflineAccess)
            {
                refreshToken = _tokenService.CreateRefreshToken();
                string rtHash = Convert.ToHexString(
                    SHA256.HashData(Encoding.UTF8.GetBytes(refreshToken)));

                int? rtLifetime = storedDeviceCode.Client.RefreshTokenLifetimeSeconds;
                DateTimeOffset rtExpiry = rtLifetime.HasValue
                    ? DateTimeOffset.UtcNow.AddSeconds(rtLifetime.Value)
                    : DateTimeOffset.UtcNow.AddHours(24);

                var rtEntity = new RefreshToken
                {
                    Id = Guid.NewGuid(),
                    TenantId = storedDeviceCode.TenantId,
                    TokenHash = rtHash,
                    ClientId = storedDeviceCode.ClientId,
                    UserId = storedDeviceCode.UserId.Value,
                    Scopes = storedDeviceCode.Scopes,
                    FamilyId = Guid.NewGuid().ToString("N"),
                    ExpiresAt = rtExpiry,
                    CreatedAt = DateTimeOffset.UtcNow
                };

                await _refreshTokenStore.CreateAsync(rtEntity, ct);
            }
        }

        // Publish token issued event
        await _eventPublisher.PublishAsync(new DomainEvent(
            Guid.NewGuid(),
            EventType.TokenIssued,
            storedDeviceCode.TenantId,
            ActorType.User,
            storedDeviceCode.UserId.Value.ToString(),
            "Token",
            null,
            DateTimeOffset.UtcNow,
            null,
            new Dictionary<string, object>
            {
                ["grant_type"] = "device_code",
                ["user_email"] = user.Email,
                ["client_id"] = request.ClientInfo.OAuthClientId
            }
        ), ct);

        _logger.LogInformation(
            "Device code grant successful: user {UserId}, client {ClientId}, scopes {Scopes}",
            storedDeviceCode.UserId.Value, storedDeviceCode.ClientId, storedDeviceCode.Scopes);

        return new GrantResult(
            Success: true,
            AccessToken: accessToken,
            TokenType: "Bearer",
            ExpiresIn: lifetime,
            RefreshToken: refreshToken,
            IdToken: idToken,
            Scope: storedDeviceCode.Scopes);
    }
}
