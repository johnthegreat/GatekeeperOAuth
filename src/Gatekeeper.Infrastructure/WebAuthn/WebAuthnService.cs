using System.Collections.Concurrent;
using System.Text.Json;
using Fido2NetLib;
using Fido2NetLib.Objects;
using Gatekeeper.Core.Interfaces;
using Gatekeeper.Core.Models;
using Gatekeeper.Core.Models.Dtos;
using Gatekeeper.Infrastructure.Persistence;
using Gatekeeper.Infrastructure.Configuration;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

namespace Gatekeeper.Infrastructure.WebAuthn;

/// <summary>
/// FIDO2/WebAuthn service implementation using Fido2NetLib.
/// Handles credential registration (attestation) and authentication (assertion) ceremonies,
/// including support for discoverable credentials (passkeys).
/// </summary>
public sealed class WebAuthnService : IWebAuthnService
{
    private readonly GatekeeperDbContext _db;
    private readonly IFido2 _fido2;
    private readonly WebAuthnOptions _options;
    private readonly ILogger<WebAuthnService> _logger;

    /// <summary>
    /// Pending attestation ceremonies keyed by session ID.
    /// Value contains the creation options and the user ID that initiated the ceremony.
    /// Entries expire after <see cref="WebAuthnOptions.CeremonyTimeoutSeconds"/>.
    /// </summary>
    private static readonly ConcurrentDictionary<string, (CredentialCreateOptions Options, Guid UserId, DateTimeOffset ExpiresAt)>
        PendingRegistrations = new();

    /// <summary>
    /// Pending assertion ceremonies keyed by session ID.
    /// Value contains the assertion options and the optional user ID (null for discoverable flow).
    /// Entries expire after <see cref="WebAuthnOptions.CeremonyTimeoutSeconds"/>.
    /// </summary>
    private static readonly ConcurrentDictionary<string, (AssertionOptions Options, Guid? UserId, DateTimeOffset ExpiresAt)>
        PendingAuthentications = new();

    /// <summary>
    /// Initializes a new instance of the <see cref="WebAuthnService"/> class.
    /// </summary>
    /// <param name="db">Database context for credential storage.</param>
    /// <param name="options">WebAuthn configuration options.</param>
    /// <param name="logger">Logger instance.</param>
    public WebAuthnService(
        GatekeeperDbContext db,
        IOptions<WebAuthnOptions> options,
        ILogger<WebAuthnService> logger)
    {
        _db = db;
        _options = options.Value;
        _logger = logger;

        Fido2Configuration fido2Config = new()
        {
            ServerDomain = _options.RelyingPartyId,
            ServerName = _options.RelyingPartyName,
            Origins = new HashSet<string> { _options.Origin }
        };

        _fido2 = new Fido2(fido2Config);
    }

    /// <inheritdoc />
    public async Task<WebAuthnRegistrationOptions> BeginRegistrationAsync(
        Guid userId,
        string username,
        string displayName,
        CancellationToken ct = default)
    {
        // TODO:HOOK:PRE_WEBAUTHN_REGISTRATION — Phase 5: Pre-registration validation hook
        CleanupExpiredCeremonies();

        // Load existing credentials to exclude (prevent re-registration of same authenticator)
        List<WebAuthnCredential> existingCredentials = await _db.WebAuthnCredentials
            .Where(c => c.UserId == userId)
            .ToListAsync(ct);

        List<PublicKeyCredentialDescriptor> excludeCredentials = existingCredentials
            .Select(c => new PublicKeyCredentialDescriptor(c.CredentialId))
            .ToList();

        Fido2User fido2User = new()
        {
            Id = userId.ToByteArray(),
            Name = username,
            DisplayName = displayName
        };

        AuthenticatorSelection authenticatorSelection = new()
        {
            ResidentKey = ResidentKeyRequirement.Required,
            UserVerification = UserVerificationRequirement.Required
        };

        CredentialCreateOptions credentialCreateOptions = _fido2.RequestNewCredential(
            new RequestNewCredentialParams
            {
                User = fido2User,
                ExcludeCredentials = excludeCredentials,
                AuthenticatorSelection = authenticatorSelection,
                AttestationPreference = AttestationConveyancePreference.None
            });

        string sessionId = Guid.NewGuid().ToString("N");
        DateTimeOffset expiresAt = DateTimeOffset.UtcNow.AddSeconds(_options.CeremonyTimeoutSeconds);

        PendingRegistrations[sessionId] = (credentialCreateOptions, userId, expiresAt);

        string optionsJson = credentialCreateOptions.ToJson();

        _logger.LogInformation(
            "WebAuthn registration ceremony started for user {UserId} with session {SessionId}",
            userId, sessionId);

        return new WebAuthnRegistrationOptions(sessionId, optionsJson);
    }

    /// <inheritdoc />
    public async Task<WebAuthnCredential> CompleteRegistrationAsync(
        Guid userId,
        string sessionId,
        string attestationResponseJson,
        string? friendlyName = null,
        CancellationToken ct = default)
    {
        if (!PendingRegistrations.TryRemove(sessionId, out (CredentialCreateOptions Options, Guid UserId, DateTimeOffset ExpiresAt) pending))
        {
            throw new InvalidOperationException("Registration session not found or expired.");
        }

        if (pending.ExpiresAt <= DateTimeOffset.UtcNow)
        {
            throw new InvalidOperationException("Registration ceremony has timed out.");
        }

        if (pending.UserId != userId)
        {
            throw new InvalidOperationException("Registration session does not belong to the requesting user.");
        }

        AuthenticatorAttestationRawResponse attestationResponse =
            JsonSerializer.Deserialize<AuthenticatorAttestationRawResponse>(attestationResponseJson)
            ?? throw new InvalidOperationException("Failed to deserialize attestation response.");

        // Callback to check if credential ID is already registered
        IsCredentialIdUniqueToUserAsyncDelegate credentialIdUniqueCallback = async (args, cancellationToken) =>
        {
            bool exists = await _db.WebAuthnCredentials
                .AnyAsync(c => c.CredentialId == args.CredentialId, cancellationToken);
            return !exists;
        };

        Fido2NetLib.Objects.RegisteredPublicKeyCredential credentialResult = await _fido2.MakeNewCredentialAsync(
            new MakeNewCredentialParams
            {
                AttestationResponse = attestationResponse,
                OriginalOptions = pending.Options,
                IsCredentialIdUniqueToUserCallback = credentialIdUniqueCallback
            },
            ct);

        DateTimeOffset now = DateTimeOffset.UtcNow;

        WebAuthnCredential credential = new()
        {
            Id = Guid.NewGuid(),
            UserId = userId,
            CredentialId = credentialResult.Id,
            PublicKey = credentialResult.PublicKey,
            UserHandle = credentialResult.User.Id,
            SignCount = credentialResult.SignCount,
            AttestationType = credentialResult.AttestationFormat,
            AaGuid = credentialResult.AaGuid,
            IsDiscoverable = false, // Fido2 v4 does not expose IsDiscoverableCredential; set based on authenticator selection
            IsBackupEligible = credentialResult.IsBackupEligible,
            IsBackedUp = credentialResult.IsBackedUp,
            Transports = credentialResult.Transports != null
                ? JsonSerializer.Serialize(credentialResult.Transports)
                : null,
            FriendlyName = friendlyName,
            CreatedAt = now,
            LastUsedAt = null
        };

        _db.WebAuthnCredentials.Add(credential);
        await _db.SaveChangesAsync(ct);

        // TODO:HOOK:POST_WEBAUTHN_REGISTRATION — Phase 5: Post-registration action hook

        _logger.LogInformation(
            "WebAuthn credential registered for user {UserId}, credential {CredentialId}",
            userId, credential.Id);

        return credential;
    }

    /// <inheritdoc />
    public async Task<WebAuthnAuthenticationOptions> BeginAuthenticationAsync(
        Guid? userId,
        CancellationToken ct = default)
    {
        // TODO:HOOK:PRE_WEBAUTHN_AUTHENTICATION — Phase 5: Pre-authentication hook
        CleanupExpiredCeremonies();

        List<PublicKeyCredentialDescriptor> allowedCredentials = [];

        if (userId.HasValue)
        {
            List<WebAuthnCredential> credentials = await _db.WebAuthnCredentials
                .Where(c => c.UserId == userId.Value)
                .ToListAsync(ct);

            allowedCredentials = credentials
                .Select(c => new PublicKeyCredentialDescriptor(c.CredentialId))
                .ToList();
        }

        AssertionOptions assertionOptions = _fido2.GetAssertionOptions(
            new GetAssertionOptionsParams
            {
                AllowedCredentials = allowedCredentials,
                UserVerification = UserVerificationRequirement.Required
            });

        string sessionId = Guid.NewGuid().ToString("N");
        DateTimeOffset expiresAt = DateTimeOffset.UtcNow.AddSeconds(_options.CeremonyTimeoutSeconds);

        PendingAuthentications[sessionId] = (assertionOptions, userId, expiresAt);

        string optionsJson = assertionOptions.ToJson();

        _logger.LogInformation(
            "WebAuthn authentication ceremony started with session {SessionId}, user hint {UserId}",
            sessionId, userId?.ToString() ?? "discoverable");

        return new WebAuthnAuthenticationOptions(sessionId, optionsJson);
    }

    /// <inheritdoc />
    public async Task<(Guid UserId, WebAuthnCredential Credential)> CompleteAuthenticationAsync(
        string sessionId,
        string assertionResponseJson,
        CancellationToken ct = default)
    {
        if (!PendingAuthentications.TryRemove(sessionId, out (AssertionOptions Options, Guid? UserId, DateTimeOffset ExpiresAt) pending))
        {
            throw new InvalidOperationException("Authentication session not found or expired.");
        }

        if (pending.ExpiresAt <= DateTimeOffset.UtcNow)
        {
            throw new InvalidOperationException("Authentication ceremony has timed out.");
        }

        AuthenticatorAssertionRawResponse assertionResponse =
            JsonSerializer.Deserialize<AuthenticatorAssertionRawResponse>(assertionResponseJson)
            ?? throw new InvalidOperationException("Failed to deserialize assertion response.");

        // Look up the stored credential by credential ID from the assertion response
        // In Fido2 v4, Id is base64url-encoded string; decode to byte[] for DB lookup
        byte[] credentialIdBytes = !string.IsNullOrEmpty(assertionResponse.Id)
            ? Microsoft.IdentityModel.Tokens.Base64UrlEncoder.DecodeBytes(assertionResponse.Id)
            : [];

        WebAuthnCredential? storedCredential = await _db.WebAuthnCredentials
            .FirstOrDefaultAsync(c => c.CredentialId == credentialIdBytes, ct);

        if (storedCredential is null)
        {
            throw new InvalidOperationException("Credential not found.");
        }

        // If a user ID was specified at begin, verify it matches the credential owner
        if (pending.UserId.HasValue && storedCredential.UserId != pending.UserId.Value)
        {
            throw new InvalidOperationException("Credential does not belong to the specified user.");
        }

        // Callback to verify stored sign count (clone detection)
        IsUserHandleOwnerOfCredentialIdAsync userHandleOwnerCallback = async (args, cancellationToken) =>
        {
            bool isOwner = await _db.WebAuthnCredentials
                .AnyAsync(c => c.CredentialId == args.CredentialId
                    && c.UserHandle == args.UserHandle, cancellationToken);
            return isOwner;
        };

        VerifyAssertionResult assertionResult = await _fido2.MakeAssertionAsync(
            new MakeAssertionParams
            {
                AssertionResponse = assertionResponse,
                OriginalOptions = pending.Options,
                StoredPublicKey = storedCredential.PublicKey,
                StoredSignatureCounter = storedCredential.SignCount,
                IsUserHandleOwnerOfCredentialIdCallback = userHandleOwnerCallback
            },
            ct);

        // Update sign count and last used timestamp
        storedCredential.SignCount = assertionResult.SignCount;
        storedCredential.LastUsedAt = DateTimeOffset.UtcNow;

        await _db.SaveChangesAsync(ct);

        // TODO:HOOK:POST_WEBAUTHN_AUTHENTICATION — Phase 5: Post-authentication action hook

        _logger.LogInformation(
            "WebAuthn authentication succeeded for user {UserId}, credential {CredentialId}",
            storedCredential.UserId, storedCredential.Id);

        return (storedCredential.UserId, storedCredential);
    }

    /// <inheritdoc />
    public async Task<IReadOnlyList<WebAuthnCredential>> GetCredentialsAsync(
        Guid userId,
        CancellationToken ct = default)
    {
        List<WebAuthnCredential> credentials = await _db.WebAuthnCredentials
            .Where(c => c.UserId == userId)
            .OrderByDescending(c => c.CreatedAt)
            .ToListAsync(ct);

        return credentials;
    }

    /// <inheritdoc />
    public async Task<WebAuthnCredential?> GetCredentialByIdAsync(
        byte[] credentialId,
        CancellationToken ct = default)
    {
        WebAuthnCredential? credential = await _db.WebAuthnCredentials
            .FirstOrDefaultAsync(c => c.CredentialId == credentialId, ct);

        return credential;
    }

    /// <inheritdoc />
    public async Task DeleteCredentialAsync(
        Guid credentialId,
        Guid userId,
        CancellationToken ct = default)
    {
        WebAuthnCredential? credential = await _db.WebAuthnCredentials
            .FirstOrDefaultAsync(c => c.Id == credentialId && c.UserId == userId, ct);

        if (credential is null)
        {
            throw new InvalidOperationException("Credential not found or does not belong to the user.");
        }

        _db.WebAuthnCredentials.Remove(credential);
        await _db.SaveChangesAsync(ct);

        _logger.LogInformation(
            "WebAuthn credential {CredentialId} deleted for user {UserId}",
            credentialId, userId);
    }

    /// <inheritdoc />
    public async Task UpdateCredentialNameAsync(
        Guid credentialId,
        Guid userId,
        string friendlyName,
        CancellationToken ct = default)
    {
        WebAuthnCredential? credential = await _db.WebAuthnCredentials
            .FirstOrDefaultAsync(c => c.Id == credentialId && c.UserId == userId, ct);

        if (credential is null)
        {
            throw new InvalidOperationException("Credential not found or does not belong to the user.");
        }

        credential.FriendlyName = friendlyName;
        await _db.SaveChangesAsync(ct);

        _logger.LogInformation(
            "WebAuthn credential {CredentialId} renamed to {FriendlyName} for user {UserId}",
            credentialId, friendlyName, userId);
    }

    /// <summary>
    /// Removes expired ceremony entries from the in-memory dictionaries.
    /// Called lazily before new ceremonies are initiated.
    /// </summary>
    private static void CleanupExpiredCeremonies()
    {
        DateTimeOffset now = DateTimeOffset.UtcNow;

        foreach (string key in PendingRegistrations.Keys)
        {
            if (PendingRegistrations.TryGetValue(key, out (CredentialCreateOptions Options, Guid UserId, DateTimeOffset ExpiresAt) value)
                && value.ExpiresAt <= now)
            {
                PendingRegistrations.TryRemove(key, out _);
            }
        }

        foreach (string key in PendingAuthentications.Keys)
        {
            if (PendingAuthentications.TryGetValue(key, out (AssertionOptions Options, Guid? UserId, DateTimeOffset ExpiresAt) value)
                && value.ExpiresAt <= now)
            {
                PendingAuthentications.TryRemove(key, out _);
            }
        }
    }
}
