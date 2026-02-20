using Gatekeeper.Core.Constants;
using Gatekeeper.Core.Models.Dtos;
using Gatekeeper.Server.Attributes;
using Microsoft.AspNetCore.Mvc;

namespace Gatekeeper.Server.Controllers;

/// <summary>
/// SCIM 2.0 Discovery endpoints (RFC 7644 section 4).
/// Returns service provider configuration, schemas, and resource types.
/// These endpoints are publicly accessible per the SCIM spec.
/// </summary>
[FeatureGate(FeatureGateKeys.Scim)]
[ApiController]
[Route("scim/v2")]
[Produces("application/scim+json")]
public sealed class ScimConfigController : ControllerBase
{
    /// <summary>
    /// Returns the SCIM Service Provider Configuration (RFC 7643 section 5).
    /// Describes which optional SCIM features are supported.
    /// </summary>
    [HttpGet("ServiceProviderConfig")]
    public IActionResult GetServiceProviderConfig()
    {
        var config = new
        {
            schemas = new[] { "urn:ietf:params:scim:schemas:core:2.0:ServiceProviderConfig" },
            documentationUri = "https://tools.ietf.org/html/rfc7644",
            patch = new { supported = true },
            bulk = new
            {
                supported = false,
                maxOperations = 0,
                maxPayloadSize = 0
            },
            filter = new
            {
                supported = true,
                maxResults = 200
            },
            changePassword = new { supported = false },
            sort = new { supported = false },
            etag = new { supported = true },
            authenticationSchemes = new object[]
            {
                new
                {
                    type = "httpbasic",
                    name = "HTTP Basic",
                    description = "Authentication scheme using the HTTP Basic standard.",
                    specUri = "https://tools.ietf.org/html/rfc7617"
                },
                new
                {
                    type = "oauthbearertoken",
                    name = "OAuth Bearer Token",
                    description = "Authentication scheme using the OAuth Bearer Token standard.",
                    specUri = "https://tools.ietf.org/html/rfc6750"
                }
            },
            meta = new
            {
                resourceType = "ServiceProviderConfig",
                location = "/scim/v2/ServiceProviderConfig"
            }
        };

        return Ok(config);
    }

    /// <summary>
    /// Returns the SCIM Schemas (RFC 7643 section 7).
    /// Describes the User and Group resource schemas.
    /// </summary>
    [HttpGet("Schemas")]
    public IActionResult GetSchemas()
    {
        object userSchema = BuildUserSchema();
        object groupSchema = BuildGroupSchema();

        var response = new ScimListResponse<object>
        {
            TotalResults = 2,
            StartIndex = 1,
            ItemsPerPage = 2,
            Resources = [userSchema, groupSchema]
        };

        return Ok(response);
    }

    /// <summary>
    /// Returns the SCIM Resource Types (RFC 7643 section 6).
    /// Describes the User and Group resource type endpoints.
    /// </summary>
    [HttpGet("ResourceTypes")]
    public IActionResult GetResourceTypes()
    {
        var userType = new
        {
            schemas = new[] { "urn:ietf:params:scim:schemas:core:2.0:ResourceType" },
            id = "User",
            name = "User",
            description = "User account.",
            endpoint = "/scim/v2/Users",
            schema = "urn:ietf:params:scim:schemas:core:2.0:User",
            meta = new
            {
                resourceType = "ResourceType",
                location = "/scim/v2/ResourceTypes/User"
            }
        };

        var groupType = new
        {
            schemas = new[] { "urn:ietf:params:scim:schemas:core:2.0:ResourceType" },
            id = "Group",
            name = "Group",
            description = "Group membership.",
            endpoint = "/scim/v2/Groups",
            schema = "urn:ietf:params:scim:schemas:core:2.0:Group",
            meta = new
            {
                resourceType = "ResourceType",
                location = "/scim/v2/ResourceTypes/Group"
            }
        };

        var response = new ScimListResponse<object>
        {
            TotalResults = 2,
            StartIndex = 1,
            ItemsPerPage = 2,
            Resources = [userType, groupType]
        };

        return Ok(response);
    }

    // ── Private helpers ──────────────────────────────────────────

    /// <summary>
    /// Builds the User schema definition (RFC 7643 section 4.1).
    /// </summary>
    private static object BuildUserSchema()
    {
        return new
        {
            schemas = new[] { "urn:ietf:params:scim:schemas:core:2.0:Schema" },
            id = "urn:ietf:params:scim:schemas:core:2.0:User",
            name = "User",
            description = "User Account",
            attributes = new object[]
            {
                new
                {
                    name = "userName",
                    type = "string",
                    multiValued = false,
                    description = "Unique identifier for the User.",
                    required = true,
                    caseExact = false,
                    mutability = "readWrite",
                    returned = "default",
                    uniqueness = "server"
                },
                new
                {
                    name = "name",
                    type = "complex",
                    multiValued = false,
                    description = "Components of the user's real name.",
                    required = false,
                    subAttributes = new object[]
                    {
                        new
                        {
                            name = "formatted",
                            type = "string",
                            multiValued = false,
                            description = "Full name formatted for display.",
                            required = false,
                            mutability = "readWrite",
                            returned = "default"
                        },
                        new
                        {
                            name = "givenName",
                            type = "string",
                            multiValued = false,
                            description = "Given name.",
                            required = false,
                            mutability = "readWrite",
                            returned = "default"
                        },
                        new
                        {
                            name = "familyName",
                            type = "string",
                            multiValued = false,
                            description = "Family name.",
                            required = false,
                            mutability = "readWrite",
                            returned = "default"
                        }
                    },
                    mutability = "readWrite",
                    returned = "default"
                },
                new
                {
                    name = "displayName",
                    type = "string",
                    multiValued = false,
                    description = "The name of the user suitable for display.",
                    required = false,
                    mutability = "readWrite",
                    returned = "default"
                },
                new
                {
                    name = "emails",
                    type = "complex",
                    multiValued = true,
                    description = "Email addresses for the user.",
                    required = false,
                    subAttributes = new object[]
                    {
                        new
                        {
                            name = "value",
                            type = "string",
                            multiValued = false,
                            description = "Email address value.",
                            required = false,
                            mutability = "readWrite",
                            returned = "default"
                        },
                        new
                        {
                            name = "type",
                            type = "string",
                            multiValued = false,
                            description = "Label for the email.",
                            required = false,
                            mutability = "readWrite",
                            returned = "default"
                        },
                        new
                        {
                            name = "primary",
                            type = "boolean",
                            multiValued = false,
                            description = "Whether this is the primary email.",
                            required = false,
                            mutability = "readWrite",
                            returned = "default"
                        }
                    },
                    mutability = "readWrite",
                    returned = "default"
                },
                new
                {
                    name = "active",
                    type = "boolean",
                    multiValued = false,
                    description = "Whether the user account is active.",
                    required = false,
                    mutability = "readWrite",
                    returned = "default"
                }
            },
            meta = new
            {
                resourceType = "Schema",
                location = "/scim/v2/Schemas/urn:ietf:params:scim:schemas:core:2.0:User"
            }
        };
    }

    /// <summary>
    /// Builds the Group schema definition (RFC 7643 section 4.2).
    /// </summary>
    private static object BuildGroupSchema()
    {
        return new
        {
            schemas = new[] { "urn:ietf:params:scim:schemas:core:2.0:Schema" },
            id = "urn:ietf:params:scim:schemas:core:2.0:Group",
            name = "Group",
            description = "Group",
            attributes = new object[]
            {
                new
                {
                    name = "displayName",
                    type = "string",
                    multiValued = false,
                    description = "A human-readable name for the Group.",
                    required = true,
                    mutability = "readWrite",
                    returned = "default",
                    uniqueness = "none"
                },
                new
                {
                    name = "members",
                    type = "complex",
                    multiValued = true,
                    description = "A list of members of the Group.",
                    required = false,
                    subAttributes = new object[]
                    {
                        new
                        {
                            name = "value",
                            type = "string",
                            multiValued = false,
                            description = "Identifier of the member of this Group.",
                            required = false,
                            mutability = "immutable",
                            returned = "default"
                        },
                        new
                        {
                            name = "display",
                            type = "string",
                            multiValued = false,
                            description = "A human-readable name for the member.",
                            required = false,
                            mutability = "readOnly",
                            returned = "default"
                        },
                        new
                        {
                            name = "$ref",
                            type = "reference",
                            multiValued = false,
                            description = "The URI of the corresponding resource of the member.",
                            required = false,
                            mutability = "readOnly",
                            returned = "default"
                        }
                    },
                    mutability = "readWrite",
                    returned = "default"
                }
            },
            meta = new
            {
                resourceType = "Schema",
                location = "/scim/v2/Schemas/urn:ietf:params:scim:schemas:core:2.0:Group"
            }
        };
    }
}
