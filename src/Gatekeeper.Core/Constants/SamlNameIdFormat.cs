namespace Gatekeeper.Core.Constants;

/// <summary>
/// SAML 2.0 NameID format URN values used to indicate how the NameID should be interpreted.
/// </summary>
public enum SamlNameIdFormat
{
    /// <summary>No specific format is required (urn:oasis:names:tc:SAML:1.1:nameid-format:unspecified).</summary>
    Unspecified,

    /// <summary>NameID is an email address (urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress).</summary>
    EmailAddress,

    /// <summary>NameID is a persistent opaque identifier that remains constant across sessions (urn:oasis:names:tc:SAML:2.0:nameid-format:persistent).</summary>
    Persistent,

    /// <summary>NameID is a transient identifier that is valid only for the duration of a single session (urn:oasis:names:tc:SAML:2.0:nameid-format:transient).</summary>
    Transient,

    /// <summary>NameID is an X.509 subject name (urn:oasis:names:tc:SAML:1.1:nameid-format:X509SubjectName).</summary>
    X509SubjectName,

    /// <summary>NameID is a Windows domain-qualified name (urn:oasis:names:tc:SAML:1.1:nameid-format:WindowsDomainQualifiedName).</summary>
    WindowsDomainQualifiedName,

    /// <summary>NameID is a Kerberos principal name (urn:oasis:names:tc:SAML:2.0:nameid-format:kerberos).</summary>
    KerberosPrincipal,

    /// <summary>NameID is an entity identifier (urn:oasis:names:tc:SAML:2.0:nameid-format:entity).</summary>
    Entity
}
