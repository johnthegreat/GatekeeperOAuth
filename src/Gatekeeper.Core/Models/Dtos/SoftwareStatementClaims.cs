namespace Gatekeeper.Core.Models.Dtos;

/// <summary>
/// Validated claims extracted from a software_statement JWT (RFC 7591 §2.3).
/// The software statement is a digitally signed assertion from a software publisher
/// that contains metadata about the client software.
/// </summary>
public sealed record SoftwareStatementClaims
{
    /// <summary>Issuer of the software statement (JWT "iss" claim).</summary>
    public required string Issuer { get; init; }

    /// <summary>Software identifier from the statement.</summary>
    public string? SoftwareId { get; init; }

    /// <summary>Software version from the statement.</summary>
    public string? SoftwareVersion { get; init; }

    /// <summary>Human-readable client name from the statement.</summary>
    public string? ClientName { get; init; }

    /// <summary>Client URI from the statement.</summary>
    public string? ClientUri { get; init; }

    /// <summary>Logo URI from the statement.</summary>
    public string? LogoUri { get; init; }

    /// <summary>Terms of service URI from the statement.</summary>
    public string? TosUri { get; init; }

    /// <summary>Privacy policy URI from the statement.</summary>
    public string? PolicyUri { get; init; }

    /// <summary>Contact email addresses from the statement.</summary>
    public IReadOnlyList<string>? Contacts { get; init; }

    /// <summary>Redirect URIs from the statement.</summary>
    public IReadOnlyList<string>? RedirectUris { get; init; }

    /// <summary>Grant types from the statement.</summary>
    public IReadOnlyList<string>? GrantTypes { get; init; }

    /// <summary>Response types from the statement.</summary>
    public IReadOnlyList<string>? ResponseTypes { get; init; }

    /// <summary>Token endpoint authentication method from the statement.</summary>
    public string? TokenEndpointAuthMethod { get; init; }

    /// <summary>Scope string from the statement.</summary>
    public string? Scope { get; init; }
}
