namespace Gatekeeper.Core.Models;

/// <summary>
/// Represents a version of the terms of service for a tenant.
/// </summary>
public sealed class TermsOfService
{
    /// <summary>Unique identifier.</summary>
    public Guid Id { get; set; }

    /// <summary>Tenant this terms of service belongs to.</summary>
    public Guid TenantId { get; set; }

    /// <summary>Version identifier (e.g. "1.0", "2.0").</summary>
    public string Version { get; set; } = string.Empty;

    /// <summary>Full content of the terms of service.</summary>
    public string Content { get; set; } = string.Empty;

    /// <summary>Date when these terms become effective.</summary>
    public DateTimeOffset EffectiveDate { get; set; }

    /// <summary>Whether this is the currently active version.</summary>
    public bool IsActive { get; set; }

    /// <summary>Timestamp when the terms were created.</summary>
    public DateTimeOffset CreatedAt { get; set; }

    /// <summary>Navigation to tenant.</summary>
    public Tenant Tenant { get; set; } = null!;
}
