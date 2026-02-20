using System.Text.Json.Serialization;

namespace Gatekeeper.Core.Models.Dtos;

/// <summary>
/// Client registration request per RFC 7591 §2.
/// Contains all metadata fields a client may provide during dynamic registration.
/// </summary>
public sealed record DcrRegistrationRequest
{
    /// <summary>Array of redirection URI strings (RFC 7591 §2).</summary>
    public IReadOnlyList<string>? RedirectUris { get; init; }

    /// <summary>Authentication method for the token endpoint. Default: "client_secret_basic".</summary>
    public string? TokenEndpointAuthMethod { get; init; }

    /// <summary>Array of OAuth 2.0 grant type strings the client will use.</summary>
    public IReadOnlyList<string>? GrantTypes { get; init; }

    /// <summary>Array of OAuth 2.0 response type strings the client will use.</summary>
    public IReadOnlyList<string>? ResponseTypes { get; init; }

    /// <summary>Human-readable name of the client.</summary>
    public string? ClientName { get; init; }

    /// <summary>URL of the home page of the client.</summary>
    public string? ClientUri { get; init; }

    /// <summary>URL of the client's logo image.</summary>
    public string? LogoUri { get; init; }

    /// <summary>Space-delimited list of scope values the client can request.</summary>
    public string? Scope { get; init; }

    /// <summary>Array of email addresses of people responsible for this client.</summary>
    public IReadOnlyList<string>? Contacts { get; init; }

    /// <summary>URL of the client's terms of service.</summary>
    public string? TosUri { get; init; }

    /// <summary>URL of the client's privacy policy.</summary>
    public string? PolicyUri { get; init; }

    /// <summary>URL for the client's JSON Web Key Set (RFC 7517). Mutually exclusive with jwks.</summary>
    public string? JwksUri { get; init; }

    /// <summary>Client's JSON Web Key Set document value (RFC 7517). Mutually exclusive with jwks_uri.</summary>
    public object? Jwks { get; init; }

    /// <summary>Unique identifier for the client software (UUID recommended).</summary>
    public string? SoftwareId { get; init; }

    /// <summary>Version of the client software.</summary>
    public string? SoftwareVersion { get; init; }

    /// <summary>Digitally signed software statement JWT (RFC 7591 §2.3).</summary>
    public string? SoftwareStatement { get; init; }

    /// <summary>Requested application type. Values: "web" (default) or "native".</summary>
    public string? ApplicationType { get; init; }

    /// <summary>ID token encrypted response algorithm (JWE alg, OIDC Core §2).</summary>
    public string? IdTokenEncryptedResponseAlg { get; init; }

    /// <summary>ID token encrypted response encoding (JWE enc, OIDC Core §2).</summary>
    public string? IdTokenEncryptedResponseEnc { get; init; }

    /// <summary>ID token signed response algorithm (OIDC Core §2).</summary>
    public string? IdTokenSignedResponseAlg { get; init; }

    /// <summary>Back-channel logout URI (RFC 8959).</summary>
    public string? BackChannelLogoutUri { get; init; }

    /// <summary>Whether the client requires session ID in back-channel logout tokens.</summary>
    public bool? BackChannelLogoutSessionRequired { get; init; }

    /// <summary>Front-channel logout URI.</summary>
    public string? FrontChannelLogoutUri { get; init; }

    /// <summary>Whether the client requires session ID in front-channel logout.</summary>
    public bool? FrontChannelLogoutSessionRequired { get; init; }

    /// <summary>Subject type requested (public or pairwise).</summary>
    public string? SubjectType { get; init; }

    /// <summary>Sector identifier URI for pairwise subject calculation.</summary>
    public string? SectorIdentifierUri { get; init; }
}
