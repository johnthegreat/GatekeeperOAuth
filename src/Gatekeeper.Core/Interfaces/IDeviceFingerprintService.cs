namespace Gatekeeper.Core.Interfaces;

/// <summary>
/// Provides device fingerprinting services for session binding and anomaly detection.
/// Fingerprints are derived from request metadata (User-Agent, Accept-Language, client hints)
/// and stored as SHA-256 hashes — never the raw header values.
/// </summary>
public interface IDeviceFingerprintService
{
    /// <summary>
    /// Generates a SHA-256 fingerprint hash from normalised request metadata.
    /// The three inputs are concatenated with a pipe delimiter after lower-casing,
    /// then hashed to produce a stable hex string.
    /// </summary>
    /// <param name="userAgent">Value of the User-Agent header, or <c>null</c>.</param>
    /// <param name="acceptLanguage">Value of the Accept-Language header, or <c>null</c>.</param>
    /// <param name="clientHints">Value of the X-Device-Info header (e.g. screen resolution), or <c>null</c>.</param>
    /// <returns>A lowercase hex SHA-256 hash string (64 characters).</returns>
    string GenerateFingerprint(string? userAgent, string? acceptLanguage, string? clientHints);

    /// <summary>
    /// Validates that a request's current fingerprint matches the fingerprint bound to the session.
    /// Uses constant-time comparison to prevent timing attacks.
    /// Returns <c>true</c> when the fingerprints match, or when the session has no bound fingerprint.
    /// </summary>
    /// <param name="sessionFingerprint">The fingerprint hash persisted on the session.</param>
    /// <param name="currentFingerprint">The fingerprint hash computed from the current request.</param>
    /// <returns><c>true</c> if the fingerprints match or the session fingerprint is empty.</returns>
    bool ValidateFingerprint(string sessionFingerprint, string currentFingerprint);

    /// <summary>
    /// Binds a device fingerprint to a session on session creation.
    /// Persists a <see cref="Gatekeeper.Core.Models.DeviceFingerprint"/> record and updates
    /// the session's <c>DeviceFingerprint</c> property to the provided hash.
    /// </summary>
    /// <param name="sessionId">The unique identifier of the session to bind.</param>
    /// <param name="fingerprint">The SHA-256 fingerprint hash to bind.</param>
    /// <param name="ct">Cancellation token.</param>
    Task BindFingerprintToSessionAsync(Guid sessionId, string fingerprint, CancellationToken ct = default);

    /// <summary>
    /// Detects whether the current request's fingerprint differs from the one bound to the session,
    /// indicating a potential session-hijacking or device-switch anomaly.
    /// Returns <c>false</c> (no anomaly) when the session has no bound fingerprint.
    /// </summary>
    /// <param name="sessionId">The unique identifier of the session to check.</param>
    /// <param name="currentFingerprint">The SHA-256 fingerprint hash computed from the current request.</param>
    /// <param name="ct">Cancellation token.</param>
    /// <returns><c>true</c> if the fingerprints differ (anomaly detected); otherwise <c>false</c>.</returns>
    Task<bool> DetectAnomalyAsync(Guid sessionId, string currentFingerprint, CancellationToken ct = default);
}
