using Gatekeeper.Core.Interfaces;
using Gatekeeper.Core.Models;
using Microsoft.AspNetCore.Mvc;
using System.Security.Claims;

namespace Gatekeeper.Server.Controllers;

/// <summary>
/// Self-service API for users to manage their own linked external accounts.
/// </summary>
[ApiController]
[Route("api/v1/me/linked-accounts")]
public sealed class MeLinkedAccountsController : ControllerBase
{
    private readonly IAccountLinkingService _accountLinkingService;
    private readonly IUserService _userService;
    private readonly ILogger<MeLinkedAccountsController> _logger;

    public MeLinkedAccountsController(
        IAccountLinkingService accountLinkingService,
        IUserService userService,
        ILogger<MeLinkedAccountsController> logger)
    {
        _accountLinkingService = accountLinkingService;
        _userService = userService;
        _logger = logger;
    }

    /// <summary>
    /// Gets the current user's linked external accounts.
    /// </summary>
    /// <param name="ct">Cancellation token.</param>
    /// <returns>List of linked accounts.</returns>
    [HttpGet]
    [ProducesResponseType(typeof(IEnumerable<LinkedAccountResponse>), StatusCodes.Status200OK)]
    [ProducesResponseType(typeof(ProblemDetails), StatusCodes.Status401Unauthorized)]
    public async Task<IActionResult> GetMyLinkedAccounts(CancellationToken ct)
    {
        Guid? userId = GetCurrentUserId();
        if (userId is null)
        {
            return Unauthorized(new ProblemDetails
            {
                Title = "Unauthorized",
                Detail = "User is not authenticated",
                Status = StatusCodes.Status401Unauthorized
            });
        }

        List<UserExternalId> links = await _accountLinkingService.GetLinkedAccountsAsync(userId.Value, ct);

        var response = links.Select(link => new LinkedAccountResponse(
            link.Id,
            link.IdentityProvider.Name,
            link.IdentityProvider.DisplayName ?? link.IdentityProvider.Name,
            link.ExternalSubject,
            link.ExternalEmail,
            link.ExternalDisplayName,
            link.LinkedAt,
            link.LastUsedAt
        ));

        return Ok(response);
    }

    /// <summary>
    /// Links an external account to the current user.
    /// This is used after the user has authenticated with an external provider.
    /// </summary>
    /// <param name="request">The link request.</param>
    /// <param name="ct">Cancellation token.</param>
    /// <returns>The created linkage.</returns>
    [HttpPost]
    [ProducesResponseType(typeof(LinkedAccountResponse), StatusCodes.Status201Created)]
    [ProducesResponseType(typeof(ProblemDetails), StatusCodes.Status400BadRequest)]
    [ProducesResponseType(typeof(ProblemDetails), StatusCodes.Status401Unauthorized)]
    [ProducesResponseType(typeof(ProblemDetails), StatusCodes.Status409Conflict)]
    public async Task<IActionResult> LinkMyAccount(
        [FromBody] LinkAccountRequest request,
        CancellationToken ct)
    {
        Guid? userId = GetCurrentUserId();
        if (userId is null)
        {
            return Unauthorized(new ProblemDetails
            {
                Title = "Unauthorized",
                Detail = "User is not authenticated",
                Status = StatusCodes.Status401Unauthorized
            });
        }

        try
        {
            UserExternalId link = await _accountLinkingService.LinkAccountAsync(
                userId.Value,
                request.IdentityProviderId,
                request.ExternalSubject,
                request.ExternalEmail,
                request.ExternalDisplayName,
                ct);

            var response = new LinkedAccountResponse(
                link.Id,
                link.IdentityProvider.Name,
                link.IdentityProvider.DisplayName ?? link.IdentityProvider.Name,
                link.ExternalSubject,
                link.ExternalEmail,
                link.ExternalDisplayName,
                link.LinkedAt,
                link.LastUsedAt
            );

            _logger.LogInformation("User {UserId} linked external account from provider {Provider}",
                userId.Value, link.IdentityProvider.Name);

            return CreatedAtAction(
                nameof(GetMyLinkedAccounts),
                response);
        }
        catch (InvalidOperationException ex)
        {
            _logger.LogWarning(ex, "User {UserId} failed to link external account", userId.Value);
            return Conflict(new ProblemDetails
            {
                Title = "Account Linking Failed",
                Detail = ex.Message,
                Status = StatusCodes.Status409Conflict
            });
        }
    }

    /// <summary>
    /// Unlinks an external account from the current user.
    /// </summary>
    /// <param name="linkId">The linkage ID to remove.</param>
    /// <param name="ct">Cancellation token.</param>
    /// <returns>No content on success.</returns>
    [HttpDelete("{linkId}")]
    [ProducesResponseType(StatusCodes.Status204NoContent)]
    [ProducesResponseType(typeof(ProblemDetails), StatusCodes.Status400BadRequest)]
    [ProducesResponseType(typeof(ProblemDetails), StatusCodes.Status401Unauthorized)]
    [ProducesResponseType(typeof(ProblemDetails), StatusCodes.Status404NotFound)]
    public async Task<IActionResult> UnlinkMyAccount(Guid linkId, CancellationToken ct)
    {
        Guid? userId = GetCurrentUserId();
        if (userId is null)
        {
            return Unauthorized(new ProblemDetails
            {
                Title = "Unauthorized",
                Detail = "User is not authenticated",
                Status = StatusCodes.Status401Unauthorized
            });
        }

        try
        {
            await _accountLinkingService.UnlinkAccountAsync(userId.Value, linkId, ct);

            _logger.LogInformation("User {UserId} unlinked external account {LinkId}",
                userId.Value, linkId);

            return NoContent();
        }
        catch (InvalidOperationException ex)
        {
            _logger.LogWarning(ex, "User {UserId} failed to unlink account {LinkId}",
                userId.Value, linkId);

            // Distinguish between not found and prevented unlinking
            if (ex.Message.Contains("not found"))
            {
                return NotFound(new ProblemDetails
                {
                    Title = "Linkage Not Found",
                    Detail = ex.Message,
                    Status = StatusCodes.Status404NotFound
                });
            }

            return BadRequest(new ProblemDetails
            {
                Title = "Unlinking Prevented",
                Detail = ex.Message,
                Status = StatusCodes.Status400BadRequest
            });
        }
    }

    /// <summary>
    /// Gets the current user's ID from the authentication claims.
    /// </summary>
    /// <returns>The user ID if authenticated, null otherwise.</returns>
    private Guid? GetCurrentUserId()
    {
        string? subClaim = User.FindFirst(ClaimTypes.NameIdentifier)?.Value
            ?? User.FindFirst("sub")?.Value;

        if (subClaim is not null && Guid.TryParse(subClaim, out Guid userId))
        {
            return userId;
        }

        return null;
    }
}
