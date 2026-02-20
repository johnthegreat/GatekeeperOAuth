using Gatekeeper.Core.Constants;
using Gatekeeper.Core.Interfaces;
using Gatekeeper.Core.Models.Dtos;
using Gatekeeper.Server.Attributes;
using Microsoft.AspNetCore.Mvc;
using KeyNotFoundException = System.Collections.Generic.KeyNotFoundException;

namespace Gatekeeper.Server.Controllers;

/// <summary>
/// SCIM 2.0 Users endpoint (RFC 7644 section 3).
/// Provides user provisioning and deprovisioning for identity providers.
/// Protected by admin API key (X-Api-Key) via the AdminApiKeyMiddleware path exemption
/// extended to /scim/ routes, or Bearer token.
/// </summary>
[FeatureGate(FeatureGateKeys.Scim)]
[ApiController]
[Route("scim/v2/Users")]
[Produces("application/scim+json")]
public sealed class ScimUsersController : ControllerBase
{
    private readonly IScimUserService _scimUserService;

    /// <summary>
    /// Initializes a new instance of <see cref="ScimUsersController"/>.
    /// </summary>
    public ScimUsersController(IScimUserService scimUserService)
    {
        _scimUserService = scimUserService;
    }

    /// <summary>Lists users with optional SCIM filter and pagination.</summary>
    [HttpGet]
    public async Task<IActionResult> List(
        [FromQuery] string? filter = null,
        [FromQuery] int startIndex = 1,
        [FromQuery] int count = 25,
        CancellationToken ct = default)
    {
        if (startIndex < 1) startIndex = 1;
        if (count < 1) count = 1;
        if (count > 200) count = 200;

        ScimListResponse<ScimUser> response = await _scimUserService.ListAsync(filter, startIndex, count, ct);
        return Ok(response);
    }

    /// <summary>Gets a user by ID.</summary>
    [HttpGet("{id:guid}")]
    public async Task<IActionResult> GetById(Guid id, CancellationToken ct)
    {
        ScimUser? user = await _scimUserService.GetByIdAsync(id, ct);
        if (user is null)
        {
            return NotFound(new ScimError
            {
                Detail = $"User {id} not found.",
                Status = 404
            });
        }

        return Ok(user);
    }

    /// <summary>Creates a new user (SCIM POST).</summary>
    [HttpPost]
    public async Task<IActionResult> Create([FromBody] ScimUser scimUser, CancellationToken ct)
    {
        if (string.IsNullOrWhiteSpace(scimUser.UserName))
        {
            return BadRequest(new ScimError
            {
                Detail = "userName is required.",
                Status = 400,
                ScimType = "invalidValue"
            });
        }

        try
        {
            ScimUser created = await _scimUserService.CreateAsync(scimUser, ct);
            return StatusCode(StatusCodes.Status201Created, created);
        }
        catch (InvalidOperationException ex)
        {
            return Conflict(new ScimError
            {
                Detail = ex.Message,
                Status = 409,
                ScimType = "uniqueness"
            });
        }
    }

    /// <summary>Replaces a user entirely (SCIM PUT).</summary>
    [HttpPut("{id:guid}")]
    public async Task<IActionResult> Replace(
        Guid id, [FromBody] ScimUser scimUser, CancellationToken ct)
    {
        try
        {
            ScimUser replaced = await _scimUserService.ReplaceAsync(id, scimUser, ct);
            return Ok(replaced);
        }
        catch (KeyNotFoundException)
        {
            return NotFound(new ScimError
            {
                Detail = $"User {id} not found.",
                Status = 404
            });
        }
    }

    /// <summary>Applies partial modifications to a user (SCIM PATCH).</summary>
    [HttpPatch("{id:guid}")]
    public async Task<IActionResult> Patch(
        Guid id, [FromBody] ScimPatchRequest patchRequest, CancellationToken ct)
    {
        try
        {
            ScimUser patched = await _scimUserService.PatchAsync(id, patchRequest, ct);
            return Ok(patched);
        }
        catch (KeyNotFoundException)
        {
            return NotFound(new ScimError
            {
                Detail = $"User {id} not found.",
                Status = 404
            });
        }
    }

    /// <summary>Deletes a user (SCIM DELETE).</summary>
    [HttpDelete("{id:guid}")]
    public async Task<IActionResult> Delete(Guid id, CancellationToken ct)
    {
        try
        {
            await _scimUserService.DeleteAsync(id, ct);
            return NoContent();
        }
        catch (KeyNotFoundException)
        {
            return NotFound(new ScimError
            {
                Detail = $"User {id} not found.",
                Status = 404
            });
        }
    }
}
