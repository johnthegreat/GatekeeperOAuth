using Gatekeeper.Core.Constants;

namespace Gatekeeper.Core.Models;

/// <summary>
/// A configurable form definition (login, registration, consent, profile-update, or custom).
/// Fields and validation rules are stored as JSON inside <see cref="FieldsJson"/>
/// and <see cref="ValidationRulesJson"/>.
/// </summary>
public sealed class CustomForm
{
    /// <summary>Unique identifier.</summary>
    public Guid Id { get; set; }

    /// <summary>Owning tenant.</summary>
    public Guid TenantId { get; set; }

    /// <summary>Human-readable name (unique per tenant).</summary>
    public string Name { get; set; } = string.Empty;

    /// <summary>Optional description.</summary>
    public string? Description { get; set; }

    /// <summary>The purpose / type of this form.</summary>
    public FormType FormType { get; set; }

    /// <summary>
    /// JSON array of <see cref="Dtos.FormFieldDefinition"/> records describing the
    /// fields rendered to the user.
    /// </summary>
    public string FieldsJson { get; set; } = "[]";

    /// <summary>
    /// JSON array of <see cref="Dtos.FormValidationRule"/> records specifying the
    /// server-side validation rules applied on submission.
    /// </summary>
    public string ValidationRulesJson { get; set; } = "[]";

    /// <summary>Whether this form is currently active.</summary>
    public bool IsActive { get; set; } = true;

    /// <summary>Timestamp of creation.</summary>
    public DateTimeOffset CreatedAt { get; set; } = DateTimeOffset.UtcNow;

    /// <summary>Timestamp of last modification.</summary>
    public DateTimeOffset UpdatedAt { get; set; } = DateTimeOffset.UtcNow;
}
