using System.Text.Json.Serialization;

namespace Gatekeeper.Core.Models.Dtos;

/// <summary>
/// Data Transfer Object representing a single element of the
/// <c>authorization_details</c> parameter (RFC 9396).
/// Used for both inbound request parsing and outbound token claim serialization.
/// </summary>
public sealed record AuthorizationDetailDto
{
    /// <summary>
    /// Identifies the API or authorization type. This is the discriminator used
    /// to route the detail to the correct <c>IRarTypeHandler</c> for validation.
    /// </summary>
    public required string Type { get; init; }

    /// <summary>
    /// Locations (resource server URIs) to which this authorization detail applies.
    /// </summary>
    public List<string>? Locations { get; init; }

    /// <summary>
    /// Authorized actions (operations) such as "read", "write", "execute".
    /// </summary>
    public List<string>? Actions { get; init; }

    /// <summary>
    /// Categories of data types or resources being authorized
    /// (e.g. "account_information", "transactions").
    /// </summary>
    public List<string>? DataTypes { get; init; }

    /// <summary>
    /// Type-specific identifier for a particular resource instance
    /// (e.g. a specific account number within a payment initiation type).
    /// </summary>
    public string? Identifier { get; init; }

    /// <summary>
    /// Additional type-specific fields not covered by the standard RAR common
    /// fields. Deserialized as a generic dictionary to preserve unknown properties.
    /// </summary>
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public Dictionary<string, object>? AdditionalFields { get; init; }
}

/// <summary>
/// Result of validating a list of <see cref="AuthorizationDetailDto"/> objects
/// against their registered type handlers and server policy.
/// </summary>
public sealed record RarValidationResult
{
    /// <summary>Whether all authorization details passed validation.</summary>
    public required bool IsValid { get; init; }

    /// <summary>
    /// List of validation error messages. Empty when <see cref="IsValid"/> is <c>true</c>.
    /// </summary>
    public List<string> Errors { get; init; } = [];

    /// <summary>
    /// The validated and normalized authorization details that should be stored
    /// and included in issued tokens.
    /// </summary>
    public List<AuthorizationDetailDto> ValidatedDetails { get; init; } = [];
}
