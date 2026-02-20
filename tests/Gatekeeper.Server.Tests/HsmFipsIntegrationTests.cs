using System.Text;
using FluentAssertions;
using Gatekeeper.Core.Constants;
using Gatekeeper.Core.Interfaces;
using Gatekeeper.Infrastructure.Crypto;
using Gatekeeper.Infrastructure.Security;
using Microsoft.Extensions.Logging.Abstractions;

namespace Gatekeeper.Server.Tests;

/// <summary>
/// Integration tests for HSM (Software provider) and FIPS 140-2 validation.
/// </summary>
public sealed class HsmFipsIntegrationTests
{
    private readonly SoftwareHsmProvider _hsm = new(NullLogger<SoftwareHsmProvider>.Instance);

    // ── Software HSM: Key Generation ─────────────────────────────────

    [Fact]
    public async Task GenerateKeyPair_ES256_ReturnsValidReference()
    {
        HsmKeyReference keyRef = await _hsm.GenerateKeyPairAsync(SigningAlgorithm.ES256, CancellationToken.None);

        keyRef.KeyId.Should().NotBeNullOrEmpty();
        keyRef.Provider.Should().Be(HsmProviderType.Software);
        keyRef.Algorithm.Should().Be(SigningAlgorithm.ES256);
        keyRef.CreatedAt.Should().BeCloseTo(DateTimeOffset.UtcNow, TimeSpan.FromSeconds(5));
    }

    [Fact]
    public async Task GenerateKeyPair_RS256_ReturnsValidReference()
    {
        HsmKeyReference keyRef = await _hsm.GenerateKeyPairAsync(SigningAlgorithm.RS256, CancellationToken.None);

        keyRef.KeyId.Should().NotBeNullOrEmpty();
        keyRef.Provider.Should().Be(HsmProviderType.Software);
        keyRef.Algorithm.Should().Be(SigningAlgorithm.RS256);
    }

    // ── Software HSM: Sign / Verify ──────────────────────────────────

    [Fact]
    public async Task SignAndVerify_ES256_RoundTrips()
    {
        HsmKeyReference keyRef = await _hsm.GenerateKeyPairAsync(SigningAlgorithm.ES256, CancellationToken.None);
        byte[] data = "hello world"u8.ToArray();

        byte[] signature = await _hsm.SignAsync(keyRef.KeyId, data, SigningAlgorithm.ES256, CancellationToken.None);
        bool valid = await _hsm.VerifyAsync(keyRef.KeyId, data, signature, SigningAlgorithm.ES256, CancellationToken.None);

        signature.Should().NotBeEmpty();
        valid.Should().BeTrue();
    }

    [Fact]
    public async Task SignAndVerify_RS256_RoundTrips()
    {
        HsmKeyReference keyRef = await _hsm.GenerateKeyPairAsync(SigningAlgorithm.RS256, CancellationToken.None);
        byte[] data = "test payload"u8.ToArray();

        byte[] signature = await _hsm.SignAsync(keyRef.KeyId, data, SigningAlgorithm.RS256, CancellationToken.None);
        bool valid = await _hsm.VerifyAsync(keyRef.KeyId, data, signature, SigningAlgorithm.RS256, CancellationToken.None);

        signature.Should().NotBeEmpty();
        valid.Should().BeTrue();
    }

    [Fact]
    public async Task Verify_TamperedData_ReturnsFalse()
    {
        HsmKeyReference keyRef = await _hsm.GenerateKeyPairAsync(SigningAlgorithm.ES256, CancellationToken.None);
        byte[] data = "original"u8.ToArray();
        byte[] tampered = "modified"u8.ToArray();

        byte[] signature = await _hsm.SignAsync(keyRef.KeyId, data, SigningAlgorithm.ES256, CancellationToken.None);
        bool valid = await _hsm.VerifyAsync(keyRef.KeyId, tampered, signature, SigningAlgorithm.ES256, CancellationToken.None);

        valid.Should().BeFalse();
    }

    // ── Software HSM: Encrypt / Decrypt ──────────────────────────────

    [Fact]
    public async Task EncryptDecrypt_RSA_RoundTrips()
    {
        HsmKeyReference keyRef = await _hsm.GenerateKeyPairAsync(SigningAlgorithm.RS256, CancellationToken.None);
        byte[] plaintext = "sensitive data"u8.ToArray();

        byte[] ciphertext = await _hsm.EncryptAsync(keyRef.KeyId, plaintext, CancellationToken.None);
        byte[] decrypted = await _hsm.DecryptAsync(keyRef.KeyId, ciphertext, CancellationToken.None);

        ciphertext.Should().NotBeEquivalentTo(plaintext);
        decrypted.Should().BeEquivalentTo(plaintext);
    }

    [Fact]
    public async Task Encrypt_WithEcKey_Throws()
    {
        HsmKeyReference keyRef = await _hsm.GenerateKeyPairAsync(SigningAlgorithm.ES256, CancellationToken.None);

        Func<Task> act = () => _hsm.EncryptAsync(keyRef.KeyId, "data"u8.ToArray(), CancellationToken.None);

        await act.Should().ThrowAsync<InvalidOperationException>();
    }

    // ── Software HSM: Public Key JWK ─────────────────────────────────

    [Fact]
    public async Task GetPublicKey_ES256_ContainsJwkFields()
    {
        HsmKeyReference keyRef = await _hsm.GenerateKeyPairAsync(SigningAlgorithm.ES256, CancellationToken.None);

        string jwk = await _hsm.GetPublicKeyAsync(keyRef.KeyId, CancellationToken.None);

        jwk.Should().Contain("\"kty\":\"EC\"");
        jwk.Should().Contain("\"crv\":\"P-256\"");
        jwk.Should().Contain("\"x\":");
        jwk.Should().Contain("\"y\":");
    }

    [Fact]
    public async Task GetPublicKey_RS256_ContainsJwkFields()
    {
        HsmKeyReference keyRef = await _hsm.GenerateKeyPairAsync(SigningAlgorithm.RS256, CancellationToken.None);

        string jwk = await _hsm.GetPublicKeyAsync(keyRef.KeyId, CancellationToken.None);

        jwk.Should().Contain("\"kty\":\"RSA\"");
        jwk.Should().Contain("\"n\":");
        jwk.Should().Contain("\"e\":");
    }

    // ── Software HSM: Destroy + List ─────────────────────────────────

    [Fact]
    public async Task DestroyKey_RemovesFromList()
    {
        HsmKeyReference keyRef = await _hsm.GenerateKeyPairAsync(SigningAlgorithm.ES256, CancellationToken.None);

        await _hsm.DestroyKeyAsync(keyRef.KeyId, CancellationToken.None);

        IReadOnlyList<HsmKeyReference> keys = await _hsm.ListKeysAsync(CancellationToken.None);
        keys.Should().NotContain(k => k.KeyId == keyRef.KeyId);
    }

    [Fact]
    public async Task Sign_AfterDestroy_ThrowsKeyNotFound()
    {
        HsmKeyReference keyRef = await _hsm.GenerateKeyPairAsync(SigningAlgorithm.ES256, CancellationToken.None);
        await _hsm.DestroyKeyAsync(keyRef.KeyId, CancellationToken.None);

        Func<Task> act = () => _hsm.SignAsync(keyRef.KeyId, "data"u8.ToArray(), SigningAlgorithm.ES256, CancellationToken.None);

        await act.Should().ThrowAsync<KeyNotFoundException>();
    }

    [Fact]
    public async Task ListKeys_ReturnsAllGeneratedKeys()
    {
        var hsm = new SoftwareHsmProvider(NullLogger<SoftwareHsmProvider>.Instance);
        await hsm.GenerateKeyPairAsync(SigningAlgorithm.ES256, CancellationToken.None);
        await hsm.GenerateKeyPairAsync(SigningAlgorithm.RS256, CancellationToken.None);

        IReadOnlyList<HsmKeyReference> keys = await hsm.ListKeysAsync(CancellationToken.None);

        keys.Should().HaveCount(2);
    }

    // ── Software HSM: Health ─────────────────────────────────────────

    [Fact]
    public async Task IsHealthy_ReturnsTrue()
    {
        bool healthy = await _hsm.IsHealthyAsync(CancellationToken.None);
        healthy.Should().BeTrue();
    }

    [Fact]
    public void ProviderType_IsSoftware()
    {
        _hsm.ProviderType.Should().Be(HsmProviderType.Software);
    }

    // ── FIPS 140-2: Enabled Mode ─────────────────────────────────────

    [Fact]
    public void FipsEnabled_ES256_IsCompliant()
    {
        var fips = new FipsValidator(true, NullLogger<FipsValidator>.Instance);
        fips.ValidateSigningAlgorithm(SigningAlgorithm.ES256).IsCompliant.Should().BeTrue();
    }

    [Fact]
    public void FipsEnabled_RS256_IsCompliant()
    {
        var fips = new FipsValidator(true, NullLogger<FipsValidator>.Instance);
        fips.ValidateSigningAlgorithm(SigningAlgorithm.RS256).IsCompliant.Should().BeTrue();
    }

    [Fact]
    public void FipsEnabled_RsaKeySize2048_IsCompliant()
    {
        var fips = new FipsValidator(true, NullLogger<FipsValidator>.Instance);
        fips.ValidateRsaKeySize(2048).IsCompliant.Should().BeTrue();
    }

    [Fact]
    public void FipsEnabled_RsaKeySize1024_IsNonCompliant()
    {
        var fips = new FipsValidator(true, NullLogger<FipsValidator>.Instance);
        FipsValidationResult result = fips.ValidateRsaKeySize(1024);
        result.IsCompliant.Should().BeFalse();
        result.Reason.Should().Contain("2048");
    }

    [Theory]
    [InlineData("SHA256")]
    [InlineData("SHA-256")]
    [InlineData("SHA384")]
    [InlineData("SHA-512")]
    public void FipsEnabled_ApprovedHash_IsCompliant(string hash)
    {
        var fips = new FipsValidator(true, NullLogger<FipsValidator>.Instance);
        fips.ValidateHashAlgorithm(hash).IsCompliant.Should().BeTrue();
    }

    [Theory]
    [InlineData("MD5")]
    [InlineData("SHA1")]
    public void FipsEnabled_NonApprovedHash_IsNonCompliant(string hash)
    {
        var fips = new FipsValidator(true, NullLogger<FipsValidator>.Instance);
        fips.ValidateHashAlgorithm(hash).IsCompliant.Should().BeFalse();
    }

    [Theory]
    [InlineData("AES-256-GCM")]
    [InlineData("AES-128")]
    [InlineData("AES")]
    public void FipsEnabled_ApprovedEncryption_IsCompliant(string alg)
    {
        var fips = new FipsValidator(true, NullLogger<FipsValidator>.Instance);
        fips.ValidateEncryptionAlgorithm(alg).IsCompliant.Should().BeTrue();
    }

    [Theory]
    [InlineData("3DES")]
    [InlineData("Blowfish")]
    [InlineData("RC4")]
    public void FipsEnabled_NonApprovedEncryption_IsNonCompliant(string alg)
    {
        var fips = new FipsValidator(true, NullLogger<FipsValidator>.Instance);
        fips.ValidateEncryptionAlgorithm(alg).IsCompliant.Should().BeFalse();
    }

    // ── FIPS 140-2: Disabled Mode ────────────────────────────────────

    [Fact]
    public void FipsDisabled_AllAlgorithmsCompliant()
    {
        var fips = new FipsValidator(false, NullLogger<FipsValidator>.Instance);

        fips.ValidateRsaKeySize(512).IsCompliant.Should().BeTrue();
        fips.ValidateHashAlgorithm("MD5").IsCompliant.Should().BeTrue();
        fips.ValidateEncryptionAlgorithm("3DES").IsCompliant.Should().BeTrue();
    }

    [Fact]
    public void FipsDisabled_IsFipsModeEnabled_IsFalse()
    {
        var fips = new FipsValidator(false, NullLogger<FipsValidator>.Instance);
        fips.IsFipsModeEnabled.Should().BeFalse();
    }

    [Fact]
    public void FipsEnabled_IsFipsModeEnabled_IsTrue()
    {
        var fips = new FipsValidator(true, NullLogger<FipsValidator>.Instance);
        fips.IsFipsModeEnabled.Should().BeTrue();
    }
}
