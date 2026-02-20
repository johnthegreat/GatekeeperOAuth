using Gatekeeper.Core.Constants;
using Gatekeeper.Core.Interfaces;
using Gatekeeper.Core.Models;

namespace Gatekeeper.Infrastructure.Services;

/// <summary>
/// Admin-facing signing key management service. Delegates to IKeyManager.
/// </summary>
public sealed class SigningKeyService : ISigningKeyService
{
    private readonly IKeyManager _keyManager;

    public SigningKeyService(IKeyManager keyManager)
    {
        _keyManager = keyManager;
    }

    /// <inheritdoc />
    public Task<IReadOnlyList<SigningKey>> ListAsync(CancellationToken ct)
    {
        return _keyManager.GetAllActiveKeysAsync(ct);
    }

    /// <inheritdoc />
    public Task<SigningKey> RotateAsync(SigningAlgorithm algorithm, CancellationToken ct)
    {
        return _keyManager.RotateKeyAsync(algorithm, ct);
    }

    /// <inheritdoc />
    public Task RevokeAsync(Guid keyId, CancellationToken ct)
    {
        return _keyManager.RevokeKeyAsync(keyId, ct);
    }
}
