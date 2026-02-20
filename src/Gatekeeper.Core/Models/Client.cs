using Gatekeeper.Core.Constants;

namespace Gatekeeper.Core.Models;

/// <summary>
/// Represents an OAuth 2.0 client application.
/// </summary>
public sealed class Client
{
    /// <summary>Unique identifier.</summary>
    public Guid Id { get; set; }

    /// <summary>Tenant this client belongs to.</summary>
    public Guid TenantId { get; set; }

    /// <summary>The OAuth client_id string.</summary>
    public string ClientId { get; set; } = string.Empty;

    /// <summary>Human-readable client name.</summary>
    public string ClientName { get; set; } = string.Empty;

    /// <summary>Confidential, Public, or Service (machine-to-machine).</summary>
    public ClientType ClientType { get; set; }

    /// <summary>Whether the client is currently active.</summary>
    public bool IsActive { get; set; }

    /// <summary>Whether the client must authenticate with a secret.</summary>
    public bool RequireClientSecret { get; set; }

    /// <summary>Whether PKCE is required for authorization code flows.</summary>
    public bool RequirePkce { get; set; }

    /// <summary>Comma-separated list of allowed grant types.</summary>
    public string AllowedGrantTypes { get; set; } = string.Empty;

    /// <summary>Access token lifetime in seconds.</summary>
    public int AccessTokenLifetimeSeconds { get; set; }

    /// <summary>Refresh token lifetime in seconds (null = non-expiring).</summary>
    public int? RefreshTokenLifetimeSeconds { get; set; }

    /// <summary>Whether the client can request offline_access (refresh tokens).</summary>
    public bool AllowOfflineAccess { get; set; }

    /// <summary>Optional description of the client.</summary>
    public string? Description { get; set; }

    /// <summary>URI of the client's home page.</summary>
    public string? ClientUri { get; set; }

    /// <summary>URI to the client's logo.</summary>
    public string? LogoUri { get; set; }

    /// <summary>Token endpoint authentication method (e.g. "client_secret_basic", "client_secret_post", "private_key_jwt", "none").</summary>
    public string? TokenEndpointAuthMethod { get; set; }

    /// <summary>Comma-separated contact email addresses for people responsible for this client.</summary>
    public string? Contacts { get; set; }

    /// <summary>URL of the client's terms of service document.</summary>
    public string? TosUri { get; set; }

    /// <summary>URL of the client's privacy policy document.</summary>
    public string? PolicyUri { get; set; }

    /// <summary>URL for the client's JSON Web Key Set (fetched dynamically). Mutually exclusive with Jwks.</summary>
    public string? JwksUri { get; set; }

    /// <summary>Unique identifier for the client software (UUID recommended, per RFC 7591).</summary>
    public string? SoftwareId { get; set; }

    /// <summary>Version identifier for the client software.</summary>
    public string? SoftwareVersion { get; set; }

    /// <summary>Application type: "web" (default) or "native" (RFC 7591 §2).</summary>
    public string? ApplicationType { get; set; }

    /// <summary>SHA-256 hash of the registration access token for RFC 7592 management. Null if not dynamically registered.</summary>
    public string? RegistrationAccessTokenHash { get; set; }

    /// <summary>Format of access tokens issued to this client (JWT or Opaque).</summary>
    public AccessTokenFormat AccessTokenFormat { get; set; }

    /// <summary>Comma-separated list of allowed client assertion types (e.g. "urn:ietf:params:oauth:client-assertion-type:jwt-bearer").</summary>
    public string? AllowedClientAssertionTypes { get; set; }

    /// <summary>JSON Web Key Set for private_key_jwt client authentication (RFC 7523).</summary>
    public string? Jwks { get; set; }

    /// <summary>Back-channel logout URI for receiving logout tokens (RFC 8959).</summary>
    public string? BackChannelLogoutUri { get; set; }

    /// <summary>Whether back-channel logout requires session ID (sid) claim in logout token.</summary>
    public bool BackChannelLogoutSessionRequired { get; set; }

    /// <summary>URI the user-agent is redirected to after logout (OIDC RP-Initiated Logout).</summary>
    public string? PostLogoutRedirectUri { get; set; }

    /// <summary>Front-channel logout URI to be embedded in logout iframe.</summary>
    public string? FrontChannelLogoutUri { get; set; }

    /// <summary>Whether front-channel logout requires session ID (iss + sid) parameters.</summary>
    public bool FrontChannelLogoutSessionRequired { get; set; }

    /// <summary>OIDC subject identifier type (public or pairwise). Pairwise subjects prevent client correlation.</summary>
    public SubjectType SubjectType { get; set; } = SubjectType.Public;

    /// <summary>Sector identifier URI for pairwise subjects. Groups clients that should share the same pairwise sub.</summary>
    public string? SectorIdentifierUri { get; set; }

    /// <summary>Timestamp when the client was created.</summary>
    public DateTimeOffset CreatedAt { get; set; }

    /// <summary>Timestamp when the client was last updated.</summary>
    public DateTimeOffset UpdatedAt { get; set; }

    /// <summary>Navigation to tenant.</summary>
    public Tenant Tenant { get; set; } = null!;

    /// <summary>Client secrets.</summary>
    public List<ClientSecret> Secrets { get; set; } = [];

    /// <summary>Allowed redirect URIs.</summary>
    public List<ClientRedirectUri> RedirectUris { get; set; } = [];

    /// <summary>Allowed scopes.</summary>
    public List<ClientScope> Scopes { get; set; } = [];

    /// <summary>FAPI security profile level assigned to this client (None = standard OAuth).</summary>
    public FapiProfile FapiProfile { get; set; } = FapiProfile.None;

    /// <summary>Optional branding configuration for hosted UI customization.</summary>
    public ClientBranding? Branding { get; set; }
}
