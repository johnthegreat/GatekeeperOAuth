namespace Gatekeeper.Core.Interfaces;

/// <summary>
/// Provides token binding support per RFC 8471. Validates token binding
/// proofs and generates token binding hashes for inclusion in tokens.
/// This is a stub implementation — full TLS Token Binding requires
/// TLS extension support at the transport layer.
/// </summary>
public interface ITokenBindingService
{
    /// <summary>
    /// Extracts the token binding hash from the request's
    /// <c>Sec-Token-Binding</c> header, if present.
    /// </summary>
    /// <param name="secTokenBindingHeader">
    /// The value of the <c>Sec-Token-Binding</c> HTTP header, or <c>null</c> if absent.
    /// </param>
    /// <returns>
    /// A base64url-encoded SHA-256 hash of the token binding ID,
    /// or <c>null</c> if token binding is not present or not supported.
    /// </returns>
    string? ExtractBindingHash(string? secTokenBindingHeader);

    /// <summary>
    /// Validates that the token binding hash in a presented token matches the
    /// binding hash from the current request.
    /// </summary>
    /// <param name="tokenBindingHash">The <c>tbh</c> claim from the token.</param>
    /// <param name="requestBindingHash">The binding hash extracted from the current request.</param>
    /// <returns><c>true</c> if the hashes match, or if both are <c>null</c> (no binding).</returns>
    bool ValidateBinding(string? tokenBindingHash, string? requestBindingHash);
}
