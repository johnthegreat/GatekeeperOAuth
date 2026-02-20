using Gatekeeper.Core.Models.Dtos;

namespace Gatekeeper.Core.Interfaces;

/// <summary>
/// Generates and parses SAML 2.0 metadata XML documents for federation configuration.
/// SP metadata is published so external IdPs can discover Gatekeeper's ACS endpoints and
/// signing certificates. IdP metadata is published so SPs can configure Gatekeeper as their IdP.
/// </summary>
public interface ISamlMetadataService
{
    /// <summary>
    /// Generates a SAML 2.0 SP (Service Provider) metadata XML document for the specified tenant.
    /// The document includes Gatekeeper's ACS URL, entity ID, signing certificate, and supported
    /// NameID formats, enabling external IdPs to configure Gatekeeper as a trusted SP.
    /// </summary>
    /// <param name="tenantId">The unique identifier of the tenant for which to generate SP metadata.</param>
    /// <param name="ct">Cancellation token.</param>
    /// <returns>A well-formed SAML 2.0 SP metadata XML document string.</returns>
    Task<string> GenerateSpMetadataAsync(Guid tenantId, CancellationToken ct);

    /// <summary>
    /// Generates a SAML 2.0 IdP (Identity Provider) metadata XML document for the specified tenant.
    /// The document includes Gatekeeper's SSO service URL, entity ID, signing certificate, and
    /// supported NameID formats, enabling external SPs to configure Gatekeeper as a trusted IdP.
    /// </summary>
    /// <param name="tenantId">The unique identifier of the tenant for which to generate IdP metadata.</param>
    /// <param name="ct">Cancellation token.</param>
    /// <returns>A well-formed SAML 2.0 IdP metadata XML document string.</returns>
    Task<string> GenerateIdpMetadataAsync(Guid tenantId, CancellationToken ct);

    /// <summary>
    /// Parses an external SAML 2.0 metadata XML document (e.g., retrieved from an IdP's metadata URL)
    /// and extracts the structured federation configuration fields into a <see cref="SamlMetadataDto"/>.
    /// </summary>
    /// <param name="metadataXml">The raw SAML 2.0 metadata XML document string to parse.</param>
    /// <param name="ct">Cancellation token.</param>
    /// <returns>
    /// A <see cref="SamlMetadataDto"/> containing the entity ID, service endpoints, signing
    /// certificates, and supported NameID formats extracted from the metadata document.
    /// </returns>
    /// <exception cref="InvalidOperationException">
    /// Thrown when the metadata XML is malformed or does not conform to the SAML 2.0 metadata schema.
    /// </exception>
    Task<SamlMetadataDto> ParseMetadataAsync(string metadataXml, CancellationToken ct);
}
