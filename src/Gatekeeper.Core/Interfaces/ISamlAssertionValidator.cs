using Gatekeeper.Core.Models.Dtos;

namespace Gatekeeper.Core.Interfaces;

/// <summary>
/// Validates SAML 2.0 response XML documents received from external Identity Providers.
/// Implementations must perform full cryptographic signature verification, lifetime validation,
/// audience restriction checking, and protection against replay attacks.
/// </summary>
public interface ISamlAssertionValidator
{
    /// <summary>
    /// Parses and validates a SAML 2.0 response XML string, verifying the digital signature
    /// against the trusted certificates, checking assertion lifetime conditions, validating the
    /// audience restriction, and confirming the destination matches the expected ACS URL.
    /// </summary>
    /// <param name="samlResponseXml">
    /// The raw (decoded) SAML 2.0 response XML document string to validate.
    /// </param>
    /// <param name="parameters">
    /// Validation parameters including the expected audience, trusted signing certificates,
    /// allowed clock skew, and whether lifetime validation should be enforced.
    /// </param>
    /// <param name="ct">Cancellation token.</param>
    /// <returns>
    /// The validated <see cref="SamlAssertionDto"/> if the response is authentic and all
    /// conditions are satisfied; <c>null</c> if the response status indicates authentication
    /// failure (e.g., urn:oasis:names:tc:SAML:2.0:status:AuthnFailed).
    /// </returns>
    /// <exception cref="InvalidOperationException">
    /// Thrown when signature validation fails, the assertion is expired, the audience does not
    /// match, the destination is incorrect, or the response XML is malformed.
    /// </exception>
    Task<SamlAssertionDto?> ValidateAsync(
        string samlResponseXml,
        SamlValidationParameters parameters,
        CancellationToken ct);
}
