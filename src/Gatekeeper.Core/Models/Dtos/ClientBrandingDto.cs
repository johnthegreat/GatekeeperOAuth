namespace Gatekeeper.Core.Models.Dtos;

/// <summary>
/// Data transfer object representing the branding configuration for an OAuth client.
/// Returned by the public branding endpoint and the admin branding management endpoint.
/// </summary>
public sealed record ClientBrandingDto
{
    /// <summary>Unique identifier of the branding record.</summary>
    public Guid Id { get; init; }

    /// <summary>Internal ID of the associated OAuth client.</summary>
    public Guid ClientId { get; init; }

    /// <summary>URL pointing to the client's logo image.</summary>
    public string? LogoUrl { get; init; }

    /// <summary>Primary brand color as a CSS hex code (e.g., "#007bff").</summary>
    public string? PrimaryColor { get; init; }

    /// <summary>URL of the client's public homepage.</summary>
    public string? ClientUri { get; init; }

    /// <summary>URL of the client's privacy policy document.</summary>
    public string? PolicyUri { get; init; }

    /// <summary>URL of the client's terms of service document.</summary>
    public string? TosUri { get; init; }

    /// <summary>Contact email address for the client's support team.</summary>
    public string? ContactEmail { get; init; }

    /// <summary>Timestamp when the branding record was created.</summary>
    public DateTime CreatedAt { get; init; }

    /// <summary>Timestamp when the branding record was last updated.</summary>
    public DateTime? UpdatedAt { get; init; }
}
