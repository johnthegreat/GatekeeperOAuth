namespace Gatekeeper.Core.Interfaces;

/// <summary>Manages SMS OTP generation, storage, and verification.</summary>
public interface ISmsOtpService
{
    /// <summary>
    /// Generates a 6-digit OTP, sends it via SMS, and stores the SHA-256 hash.
    /// Returns true if the OTP was successfully sent.
    /// </summary>
    /// <param name="userId">The ID of the user receiving the OTP.</param>
    /// <param name="phoneNumber">The destination phone number in E.164 format.</param>
    /// <param name="ct">Cancellation token.</param>
    Task<bool> SendOtpAsync(Guid userId, string phoneNumber, CancellationToken ct = default);

    /// <summary>
    /// Verifies a submitted OTP code for the given phone number.
    /// Returns the userId on success, null on failure.
    /// Enforces a maximum of 3 attempts and a 10-minute TTL.
    /// </summary>
    /// <param name="phoneNumber">The phone number the OTP was sent to.</param>
    /// <param name="code">The 6-digit plaintext code submitted by the user.</param>
    /// <param name="ct">Cancellation token.</param>
    Task<Guid?> VerifyOtpAsync(string phoneNumber, string code, CancellationToken ct = default);
}
