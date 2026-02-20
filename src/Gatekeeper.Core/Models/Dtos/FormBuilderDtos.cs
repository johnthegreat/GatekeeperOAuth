using System.Text.Json.Serialization;
using Gatekeeper.Core.Constants;

namespace Gatekeeper.Core.Models.Dtos;

// ── Field / validation records (serialised to CustomForm JSON columns) ──

/// <summary>
/// Describes a single field within a custom form.
/// Stored as a JSON array element inside <c>CustomForm.FieldsJson</c>.
/// </summary>
public sealed record FormFieldDefinition(
    string FieldId,
    FormFieldType FieldType,
    string Label,
    string? Placeholder,
    string? DefaultValue,
    bool IsRequired,
    int Order,
    string? VisibilityCondition,
    List<string>? Options,
    string? ValidationPattern
);

/// <summary>
/// A server-side validation rule attached to a field.
/// Stored as a JSON array element inside <c>CustomForm.ValidationRulesJson</c>.
/// </summary>
public sealed record FormValidationRule(
    string FieldId,
    FormValidationRuleType RuleType,
    string? Value,
    string ErrorMessage
);

// ── API request / response DTOs ─────────────────────────────────────────

/// <summary>
/// Summary of a custom form, returned from list endpoints.
/// </summary>
public sealed record CustomFormDto(
    Guid Id,
    string Name,
    string? Description,
    string FormType,
    bool IsActive,
    int FieldCount,
    DateTimeOffset CreatedAt,
    DateTimeOffset UpdatedAt
);

/// <summary>
/// Full form detail including fields and validation rules.
/// </summary>
public sealed record CustomFormDetailDto(
    Guid Id,
    string Name,
    string? Description,
    string FormType,
    bool IsActive,
    List<FormFieldDefinition> Fields,
    List<FormValidationRule> ValidationRules,
    DateTimeOffset CreatedAt,
    DateTimeOffset UpdatedAt
);

/// <summary>
/// Request body for creating or updating a custom form.
/// </summary>
public sealed record SaveCustomFormRequest(
    string Name,
    string? Description,
    string FormType,
    bool IsActive,
    List<FormFieldDefinition> Fields,
    List<FormValidationRule> ValidationRules
);

/// <summary>
/// Result of validating a form submission.
/// </summary>
public sealed record FormSubmissionValidationResult(
    bool IsValid,
    List<FormFieldError> Errors
);

/// <summary>
/// A single field-level validation error.
/// </summary>
public sealed record FormFieldError(
    string FieldId,
    string ErrorMessage
);

/// <summary>
/// The renderable form definition returned to clients.
/// </summary>
public sealed record FormRenderDto(
    Guid FormId,
    string Name,
    string FormType,
    List<FormFieldDefinition> Fields
);
