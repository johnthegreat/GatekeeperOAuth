namespace Gatekeeper.Core.Models;

/// <summary>
/// Persisted representation of a Rich Authorization Request (RAR) detail object,
/// as defined in RFC 9396 (OAuth 2.0 Rich Authorization Requests).
/// One entity instance corresponds to one element of the <c>authorization_details</c>
/// JSON array in an authorization or token request.
/// </summary>
public sealed class AuthorizationDetail
{
    /// <summary>Unique database identifier for this authorization detail record.</summary>
    public Guid Id { get; set; }

    /// <summary>Tenant context for this authorization detail.</summary>
    public Guid TenantId { get; set; }

    /// <summary>
    /// Foreign key to the authorization code that carried this detail, when the
    /// detail was presented at the authorization endpoint. Null when only an
    /// access token is associated.
    /// </summary>
    public Guid? AuthorizationCodeId { get; set; }

    /// <summary>
    /// JWT ID (<c>jti</c>) of the access token that carries this authorization detail.
    /// Null when the detail is still bound only to an authorization code.
    /// </summary>
    public string? AccessTokenJti { get; set; }

    /// <summary>
    /// The <c>type</c> field identifying the API or authorization type
    /// (e.g. "payment_initiation", "account_information"). Implementations of
    /// <see cref="Gatekeeper.Core.Interfaces.IRarTypeHandler"/> are keyed by this value.
    /// </summary>
    public string Type { get; set; } = string.Empty;

    /// <summary>
    /// JSON array of strings identifying the locations (resource servers / APIs)
    /// where the authorization detail applies.
    /// </summary>
    public string? Locations { get; set; }

    /// <summary>
    /// JSON array of strings listing the actions (operations) authorized by this detail
    /// (e.g. ["read", "write"]).
    /// </summary>
    public string? Actions { get; set; }

    /// <summary>
    /// JSON array of strings specifying the data types or categories of data
    /// to which access is being requested.
    /// </summary>
    public string? DataTypes { get; set; }

    /// <summary>
    /// Optional string that identifies a specific resource within the type-defined
    /// authorization scope (e.g. a specific account number or resource ID).
    /// </summary>
    public string? Identifier { get; set; }

    /// <summary>
    /// JSON object containing any additional type-specific fields that do not
    /// map to the standard RAR common fields above.
    /// </summary>
    public string? CustomFieldsJson { get; set; }

    /// <summary>When this authorization detail record was created.</summary>
    public DateTimeOffset CreatedAt { get; set; }
}
