using Gatekeeper.Core.Interfaces;
using Gatekeeper.Core.Models;
using Microsoft.AspNetCore.Mvc;

namespace Gatekeeper.Server.Controllers;

/// <summary>
/// Admin API for managing external account linkages.
/// </summary>
[ApiController]
[Route("api/v1/users/{userId}/linked-accounts")]
public sealed class AdminAccountLinkingController : ControllerBase
{
    private readonly IAccountLinkingService _accountLinkingService;
    private readonly ILogger<AdminAccountLinkingController> _logger;

    public AdminAccountLinkingController(
        IAccountLinkingService accountLinkingService,
        ILogger<AdminAccountLinkingController> logger)
    {
        _accountLinkingService = accountLinkingService;
        _logger = logger;
    }

    /// <summary>
    /// Lists all external account linkages for a user.
    /// </summary>
    /// <param name="userId">The user ID.</param>
    /// <param name="ct">Cancellation token.</param>
    /// <returns>List of linked external accounts.</returns>
    [HttpGet]
    [ProducesResponseType(typeof(IEnumerable<LinkedAccountResponse>), StatusCodes.Status200OK)]
    public async Task<IActionResult> GetLinkedAccounts(Guid userId, CancellationToken ct)
    {
        List<UserExternalId> links = await _accountLinkingService.GetLinkedAccountsAsync(userId, ct);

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
    /// Manually links an external identity provider account to a user.
    /// </summary>
    /// <param name="userId">The user ID to link to.</param>
    /// <param name="request">The link request.</param>
    /// <param name="ct">Cancellation token.</param>
    /// <returns>The created linkage.</returns>
    [HttpPost]
    [ProducesResponseType(typeof(LinkedAccountResponse), StatusCodes.Status201Created)]
    [ProducesResponseType(typeof(ProblemDetails), StatusCodes.Status400BadRequest)]
    [ProducesResponseType(typeof(ProblemDetails), StatusCodes.Status409Conflict)]
    public async Task<IActionResult> LinkAccount(
        Guid userId,
        [FromBody] LinkAccountRequest request,
        CancellationToken ct)
    {
        try
        {
            UserExternalId link = await _accountLinkingService.LinkAccountAsync(
                userId,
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

            return CreatedAtAction(
                nameof(GetLinkedAccounts),
                new { userId },
                response);
        }
        catch (InvalidOperationException ex)
        {
            _logger.LogWarning(ex, "Failed to link account for user {UserId}", userId);
            return Conflict(new ProblemDetails
            {
                Title = "Account Linking Failed",
                Detail = ex.Message,
                Status = StatusCodes.Status409Conflict
            });
        }
    }

    /// <summary>
    /// Unlinks an external identity provider account from a user.
    /// </summary>
    /// <param name="userId">The user ID.</param>
    /// <param name="linkId">The linkage ID to remove.</param>
    /// <param name="ct">Cancellation token.</param>
    /// <returns>No content on success.</returns>
    [HttpDelete("{linkId}")]
    [ProducesResponseType(StatusCodes.Status204NoContent)]
    [ProducesResponseType(typeof(ProblemDetails), StatusCodes.Status400BadRequest)]
    [ProducesResponseType(typeof(ProblemDetails), StatusCodes.Status404NotFound)]
    public async Task<IActionResult> UnlinkAccount(
        Guid userId,
        Guid linkId,
        CancellationToken ct)
    {
        try
        {
            await _accountLinkingService.UnlinkAccountAsync(userId, linkId, ct);
            return NoContent();
        }
        catch (InvalidOperationException ex)
        {
            _logger.LogWarning(ex, "Failed to unlink account {LinkId} for user {UserId}", linkId, userId);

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
}

/// <summary>
/// Request to link an external account.
/// </summary>
/// <param name="IdentityProviderId">The identity provider ID.</param>
/// <param name="ExternalSubject">The subject identifier from the external provider.</param>
/// <param name="ExternalEmail">Optional email from the external provider.</param>
/// <param name="ExternalDisplayName">Optional display name from the external provider.</param>
public sealed record LinkAccountRequest(
    Guid IdentityProviderId,
    string ExternalSubject,
    string? ExternalEmail = null,
    string? ExternalDisplayName = null
);

/// <summary>
/// Response containing linked account information.
/// </summary>
/// <param name="Id">The linkage ID.</param>
/// <param name="ProviderName">The identity provider name.</param>
/// <param name="ProviderDisplayName">The identity provider display name.</param>
/// <param name="ExternalSubject">The subject identifier from the external provider.</param>
/// <param name="ExternalEmail">Optional email from the external provider.</param>
/// <param name="ExternalDisplayName">Optional display name from the external provider.</param>
/// <param name="LinkedAt">Timestamp when the account was linked.</param>
/// <param name="LastUsedAt">Timestamp when this linkage was last used for authentication.</param>
public sealed record LinkedAccountResponse(
    Guid Id,
    string ProviderName,
    string ProviderDisplayName,
    string ExternalSubject,
    string? ExternalEmail,
    string? ExternalDisplayName,
    DateTimeOffset LinkedAt,
    DateTimeOffset? LastUsedAt
);
