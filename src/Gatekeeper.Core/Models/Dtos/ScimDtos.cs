using System.Text.Json.Serialization;

namespace Gatekeeper.Core.Models.Dtos;

/// <summary>SCIM 2.0 User resource (RFC 7643 section 4.1).</summary>
public sealed record ScimUser
{
    /// <summary>SCIM schema URNs for this resource.</summary>
    [JsonPropertyName("schemas")]
    public IReadOnlyList<string> Schemas { get; init; } = ["urn:ietf:params:scim:schemas:core:2.0:User"];

    /// <summary>Unique identifier assigned by the service provider.</summary>
    [JsonPropertyName("id")]
    public string? Id { get; init; }

    /// <summary>Identifier set by the provisioning client.</summary>
    [JsonPropertyName("externalId")]
    public string? ExternalId { get; init; }

    /// <summary>Unique identifier used to authenticate the user.</summary>
    [JsonPropertyName("userName")]
    public string? UserName { get; init; }

    /// <summary>Components of the user's name.</summary>
    [JsonPropertyName("name")]
    public ScimName? Name { get; init; }

    /// <summary>User's display name.</summary>
    [JsonPropertyName("displayName")]
    public string? DisplayName { get; init; }

    /// <summary>Email addresses for the user.</summary>
    [JsonPropertyName("emails")]
    public IReadOnlyList<ScimEmail>? Emails { get; init; }

    /// <summary>Whether the user account is active.</summary>
    [JsonPropertyName("active")]
    public bool? Active { get; init; }

    /// <summary>Resource metadata.</summary>
    [JsonPropertyName("meta")]
    public ScimMeta? Meta { get; init; }
}

/// <summary>Components of a user's name (RFC 7643 section 4.1.1).</summary>
public sealed record ScimName
{
    /// <summary>Given (first) name.</summary>
    [JsonPropertyName("givenName")]
    public string? GivenName { get; init; }

    /// <summary>Family (last) name.</summary>
    [JsonPropertyName("familyName")]
    public string? FamilyName { get; init; }

    /// <summary>Full name formatted for display.</summary>
    [JsonPropertyName("formatted")]
    public string? Formatted { get; init; }
}

/// <summary>Email sub-attribute (RFC 7643 section 4.1.2).</summary>
public sealed record ScimEmail
{
    /// <summary>Email address value.</summary>
    [JsonPropertyName("value")]
    public string? Value { get; init; }

    /// <summary>Label for the email (e.g. "work", "home").</summary>
    [JsonPropertyName("type")]
    public string? Type { get; init; }

    /// <summary>Whether this is the primary email.</summary>
    [JsonPropertyName("primary")]
    public bool? Primary { get; init; }
}

/// <summary>Resource metadata (RFC 7643 section 3.1).</summary>
public sealed record ScimMeta
{
    /// <summary>Name of the resource type (e.g. "User", "Group").</summary>
    [JsonPropertyName("resourceType")]
    public string? ResourceType { get; init; }

    /// <summary>When the resource was created.</summary>
    [JsonPropertyName("created")]
    public DateTimeOffset? Created { get; init; }

    /// <summary>When the resource was last modified.</summary>
    [JsonPropertyName("lastModified")]
    public DateTimeOffset? LastModified { get; init; }

    /// <summary>URI of the resource.</summary>
    [JsonPropertyName("location")]
    public string? Location { get; init; }

    /// <summary>ETag version of the resource.</summary>
    [JsonPropertyName("version")]
    public string? Version { get; init; }
}

/// <summary>SCIM 2.0 Group resource (RFC 7643 section 4.2).</summary>
public sealed record ScimGroup
{
    /// <summary>SCIM schema URNs for this resource.</summary>
    [JsonPropertyName("schemas")]
    public IReadOnlyList<string> Schemas { get; init; } = ["urn:ietf:params:scim:schemas:core:2.0:Group"];

    /// <summary>Unique identifier assigned by the service provider.</summary>
    [JsonPropertyName("id")]
    public string? Id { get; init; }

    /// <summary>Identifier set by the provisioning client.</summary>
    [JsonPropertyName("externalId")]
    public string? ExternalId { get; init; }

    /// <summary>Human-readable name of the group.</summary>
    [JsonPropertyName("displayName")]
    public string? DisplayName { get; init; }

    /// <summary>Members of this group.</summary>
    [JsonPropertyName("members")]
    public IReadOnlyList<ScimMember>? Members { get; init; }

    /// <summary>Resource metadata.</summary>
    [JsonPropertyName("meta")]
    public ScimMeta? Meta { get; init; }
}

/// <summary>Group member sub-attribute (RFC 7643 section 4.2).</summary>
public sealed record ScimMember
{
    /// <summary>Member identifier (user ID).</summary>
    [JsonPropertyName("value")]
    public string? Value { get; init; }

    /// <summary>Display name of the member.</summary>
    [JsonPropertyName("display")]
    public string? Display { get; init; }

    /// <summary>Type of the member (e.g. "User").</summary>
    [JsonPropertyName("type")]
    public string? Type { get; init; }

    /// <summary>URI reference to the member resource.</summary>
    [JsonPropertyName("$ref")]
    public string? Ref { get; init; }
}

/// <summary>SCIM 2.0 list response (RFC 7644 section 3.4.2).</summary>
public sealed record ScimListResponse<T>
{
    /// <summary>SCIM schema URNs for this response.</summary>
    [JsonPropertyName("schemas")]
    public IReadOnlyList<string> Schemas { get; init; } = ["urn:ietf:params:scim:api:messages:2.0:ListResponse"];

    /// <summary>Total number of results matching the query.</summary>
    [JsonPropertyName("totalResults")]
    public int TotalResults { get; init; }

    /// <summary>1-based index of the first result in the current page.</summary>
    [JsonPropertyName("startIndex")]
    public int StartIndex { get; init; }

    /// <summary>Number of results per page.</summary>
    [JsonPropertyName("itemsPerPage")]
    public int ItemsPerPage { get; init; }

    /// <summary>The list of resources in this page.</summary>
    [JsonPropertyName("Resources")]
    public IReadOnlyList<T> Resources { get; init; } = [];
}

/// <summary>SCIM 2.0 error response (RFC 7644 section 3.12).</summary>
public sealed record ScimError
{
    /// <summary>SCIM schema URNs for this error.</summary>
    [JsonPropertyName("schemas")]
    public IReadOnlyList<string> Schemas { get; init; } = ["urn:ietf:params:scim:api:messages:2.0:Error"];

    /// <summary>Human-readable detail message.</summary>
    [JsonPropertyName("detail")]
    public string? Detail { get; init; }

    /// <summary>HTTP status code.</summary>
    [JsonPropertyName("status")]
    public int Status { get; init; }

    /// <summary>SCIM-specific error type (e.g. "mutability", "uniqueness").</summary>
    [JsonPropertyName("scimType")]
    public string? ScimType { get; init; }
}

/// <summary>SCIM 2.0 Patch request (RFC 7644 section 3.5.2).</summary>
public sealed record ScimPatchRequest
{
    /// <summary>SCIM schema URNs for this request.</summary>
    [JsonPropertyName("schemas")]
    public IReadOnlyList<string> Schemas { get; init; } = ["urn:ietf:params:scim:api:messages:2.0:PatchOp"];

    /// <summary>Ordered list of patch operations.</summary>
    [JsonPropertyName("Operations")]
    public IReadOnlyList<ScimPatchOperation> Operations { get; init; } = [];
}

/// <summary>A single SCIM patch operation (RFC 7644 section 3.5.2).</summary>
public sealed record ScimPatchOperation
{
    /// <summary>Operation type: "add", "replace", or "remove".</summary>
    [JsonPropertyName("op")]
    public string Op { get; init; } = string.Empty;

    /// <summary>Target attribute path (e.g. "displayName", "emails[type eq \"work\"].value").</summary>
    [JsonPropertyName("path")]
    public string? Path { get; init; }

    /// <summary>Value to apply (type depends on the attribute).</summary>
    [JsonPropertyName("value")]
    public object? Value { get; init; }
}
