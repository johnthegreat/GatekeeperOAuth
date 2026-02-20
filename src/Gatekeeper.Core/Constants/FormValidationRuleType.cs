namespace Gatekeeper.Core.Constants;

/// <summary>
/// Identifies the type of validation rule applied to a form field.
/// </summary>
public enum FormValidationRuleType
{
    /// <summary>Field must have a non-empty value.</summary>
    Required = 0,

    /// <summary>Value must meet a minimum character length.</summary>
    MinLength = 1,

    /// <summary>Value must not exceed a maximum character length.</summary>
    MaxLength = 2,

    /// <summary>Value must match a regular expression pattern.</summary>
    Pattern = 3,

    /// <summary>Custom validation evaluated via an expression.</summary>
    Custom = 4
}
