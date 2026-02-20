using Gatekeeper.Core.Constants;
using Gatekeeper.Core.Interfaces;
using Gatekeeper.Core.Models;
using Gatekeeper.Core.Models.Dtos;
using Microsoft.AspNetCore.Mvc;

namespace Gatekeeper.Server.Controllers;

/// <summary>
/// Admin endpoints for managing FAPI (Financial-grade API) profile settings on clients.
/// </summary>
[ApiController]
[Route("api/v1/admin/clients/{clientId:guid}/fapi")]
public sealed class AdminFapiController : ControllerBase
{
    private readonly IClientService _clientService;
    private readonly ILogger<AdminFapiController> _logger;

    public AdminFapiController(
        IClientService clientService,
        ILogger<AdminFapiController> logger)
    {
        _clientService = clientService;
        _logger = logger;
    }

    /// <summary>
    /// GET /api/v1/admin/clients/{clientId}/fapi — Get the FAPI profile for a client.
    /// </summary>
    [HttpGet]
    [Produces("application/json")]
    public async Task<IActionResult> GetFapiConfig(Guid clientId, CancellationToken ct)
    {
        Client? client = await _clientService.FindByIdAsync(clientId, ct);
        if (client is null)
        {
            return NotFound(new
            {
                type = "https://httpstatuses.com/404",
                title = "Not Found",
                status = 404,
                detail = $"Client {clientId} not found."
            });
        }

        return Ok(new
        {
            client_id = client.ClientId,
            fapi_profile = client.FapiProfile.ToString()
        });
    }

    /// <summary>
    /// PUT /api/v1/admin/clients/{clientId}/fapi — Set the FAPI profile for a client.
    /// </summary>
    [HttpPut]
    [Produces("application/json")]
    public async Task<IActionResult> SetFapiConfig(Guid clientId, [FromBody] FapiClientConfigDto request, CancellationToken ct)
    {
        Client? client = await _clientService.FindByIdAsync(clientId, ct);
        if (client is null)
        {
            return NotFound(new
            {
                type = "https://httpstatuses.com/404",
                title = "Not Found",
                status = 404,
                detail = $"Client {clientId} not found."
            });
        }

        // Validate profile prerequisites
        FapiProfile profile = request.FapiProfile;

        if (profile >= FapiProfile.Advanced)
        {
            // Advanced/FAPI2 requires confidential client with JWKS
            if (client.ClientType == ClientType.Public)
            {
                return BadRequest(new
                {
                    type = "https://httpstatuses.com/400",
                    title = "Bad Request",
                    status = 400,
                    detail = "FAPI Advanced/2.0 profiles require a confidential client."
                });
            }
        }

        client.FapiProfile = profile;

        // Enforce PKCE for any FAPI profile
        if (profile != FapiProfile.None)
        {
            client.RequirePkce = true;
        }

        await _clientService.UpdateAsync(client, ct);

        _logger.LogInformation("FAPI profile for client {ClientId} set to {FapiProfile}",
            client.ClientId, profile);

        return Ok(new
        {
            client_id = client.ClientId,
            fapi_profile = client.FapiProfile.ToString()
        });
    }
}
