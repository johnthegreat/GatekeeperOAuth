using Gatekeeper.Core.Models.Dtos;

namespace Gatekeeper.Core.Interfaces;

/// <summary>
/// Builds and signs SAML 2.0 XML assertions on behalf of Gatekeeper acting as an Identity Provider.
/// Implementations must produce assertions conforming to the SAML 2.0 Assertions and Protocols
/// specification (OASIS SAML 2.0) and sign them using the active Gatekeeper signing key.
/// </summary>
public interface ISamlAssertionBuilder
{
    /// <summary>
    /// Builds a signed SAML 2.0 assertion XML document from the given request parameters.
    /// The assertion will include Subject, Conditions, AuthnStatement, and AttributeStatement
    /// elements populated from the <paramref name="request"/>. The XML is signed using
    /// Gatekeeper's active signing key with XML Digital Signature (XMLDSig).
    /// </summary>
    /// <param name="request">
    /// The build request specifying the user identity, audience, attribute mappings, and lifetime.
    /// </param>
    /// <param name="ct">Cancellation token.</param>
    /// <returns>
    /// A base64-encoded string containing the complete signed SAML 2.0 assertion XML document.
    /// </returns>
    Task<string> BuildAssertionAsync(SamlAssertionBuildRequest request, CancellationToken ct);
}
