using Gatekeeper.Core.Constants;
using Gatekeeper.Core.Interfaces;
using Gatekeeper.Core.Models.Dtos;
using Gatekeeper.Server.Attributes;
using Microsoft.AspNetCore.Mvc;
using KeyNotFoundException = System.Collections.Generic.KeyNotFoundException;

namespace Gatekeeper.Server.Controllers;

/// <summary>
/// SCIM 2.0 Groups endpoint (RFC 7644 section 3).
/// Provides group provisioning and deprovisioning for identity providers.
/// Protected by admin API key (X-Api-Key) or Bearer token.
/// </summary>
[FeatureGate(FeatureGateKeys.Scim)]
[ApiController]
[Route("scim/v2/Groups")]
[Produces("application/scim+json")]
public sealed class ScimGroupsController : ControllerBase
{
    private readonly IScimGroupService _scimGroupService;

    /// <summary>
    /// Initializes a new instance of <see cref="ScimGroupsController"/>.
    /// </summary>
    public ScimGroupsController(IScimGroupService scimGroupService)
    {
        _scimGroupService = scimGroupService;
    }

    /// <summary>Lists groups with optional SCIM filter and pagination.</summary>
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

        ScimListResponse<ScimGroup> response = await _scimGroupService.ListAsync(filter, startIndex, count, ct);
        return Ok(response);
    }

    /// <summary>Gets a group by ID.</summary>
    [HttpGet("{id:guid}")]
    public async Task<IActionResult> GetById(Guid id, CancellationToken ct)
    {
        ScimGroup? group = await _scimGroupService.GetByIdAsync(id, ct);
        if (group is null)
        {
            return NotFound(new ScimError
            {
                Detail = $"Group {id} not found.",
                Status = 404
            });
        }

        return Ok(group);
    }

    /// <summary>Creates a new group (SCIM POST).</summary>
    [HttpPost]
    public async Task<IActionResult> Create([FromBody] ScimGroup scimGroup, CancellationToken ct)
    {
        if (string.IsNullOrWhiteSpace(scimGroup.DisplayName))
        {
            return BadRequest(new ScimError
            {
                Detail = "displayName is required.",
                Status = 400,
                ScimType = "invalidValue"
            });
        }

        try
        {
            ScimGroup created = await _scimGroupService.CreateAsync(scimGroup, ct);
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

    /// <summary>Replaces a group entirely (SCIM PUT).</summary>
    [HttpPut("{id:guid}")]
    public async Task<IActionResult> Replace(
        Guid id, [FromBody] ScimGroup scimGroup, CancellationToken ct)
    {
        try
        {
            ScimGroup replaced = await _scimGroupService.ReplaceAsync(id, scimGroup, ct);
            return Ok(replaced);
        }
        catch (KeyNotFoundException)
        {
            return NotFound(new ScimError
            {
                Detail = $"Group {id} not found.",
                Status = 404
            });
        }
    }

    /// <summary>Applies partial modifications to a group (SCIM PATCH).</summary>
    [HttpPatch("{id:guid}")]
    public async Task<IActionResult> Patch(
        Guid id, [FromBody] ScimPatchRequest patchRequest, CancellationToken ct)
    {
        try
        {
            ScimGroup patched = await _scimGroupService.PatchAsync(id, patchRequest, ct);
            return Ok(patched);
        }
        catch (KeyNotFoundException)
        {
            return NotFound(new ScimError
            {
                Detail = $"Group {id} not found.",
                Status = 404
            });
        }
    }

    /// <summary>Deletes a group (SCIM DELETE).</summary>
    [HttpDelete("{id:guid}")]
    public async Task<IActionResult> Delete(Guid id, CancellationToken ct)
    {
        try
        {
            await _scimGroupService.DeleteAsync(id, ct);
            return NoContent();
        }
        catch (KeyNotFoundException)
        {
            return NotFound(new ScimError
            {
                Detail = $"Group {id} not found.",
                Status = 404
            });
        }
    }
}
