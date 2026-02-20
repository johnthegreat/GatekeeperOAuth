using Gatekeeper.Core.Interfaces;
using Gatekeeper.Core.Models.Dtos;
using Microsoft.AspNetCore.Mvc;

namespace Gatekeeper.Server.Controllers;

/// <summary>
/// Admin API for managing login page templates.
/// All endpoints require X-Api-Key authentication (AdminApiKeyMiddleware).
/// Errors use RFC 7807 Problem Details format.
/// </summary>
[ApiController]
[Route("api/v1/admin/login-page-templates")]
public sealed class AdminLoginPageTemplatesController : ControllerBase
{
    private readonly ILoginPageService _loginPageService;

    public AdminLoginPageTemplatesController(ILoginPageService loginPageService)
    {
        _loginPageService = loginPageService;
    }

    /// <summary>Lists all login page templates for the current tenant.</summary>
    [HttpGet]
    public async Task<IActionResult> ListTemplates(CancellationToken ct)
    {
        IReadOnlyList<LoginPageTemplateDto> templates = await _loginPageService.ListTemplatesAsync(ct);
        return Ok(templates);
    }

    /// <summary>Creates a new login page template.</summary>
    [HttpPost]
    public async Task<IActionResult> CreateTemplate([FromBody] SaveLoginPageTemplateRequest request, CancellationToken ct)
    {
        LoginPageTemplateDetailDto template = await _loginPageService.CreateTemplateAsync(request, ct);
        return Created($"/api/v1/admin/login-page-templates/{template.Id}", template);
    }

    /// <summary>Gets a login page template by ID.</summary>
    [HttpGet("{id:guid}")]
    public async Task<IActionResult> GetTemplate(Guid id, CancellationToken ct)
    {
        LoginPageTemplateDetailDto? template = await _loginPageService.GetTemplateAsync(id, ct);
        if (template is null)
            return NotFound(ProblemDetailsFor(404, "Login page template not found."));

        return Ok(template);
    }

    /// <summary>Updates an existing login page template.</summary>
    [HttpPut("{id:guid}")]
    public async Task<IActionResult> UpdateTemplate(Guid id, [FromBody] SaveLoginPageTemplateRequest request, CancellationToken ct)
    {
        LoginPageTemplateDetailDto? template = await _loginPageService.UpdateTemplateAsync(id, request, ct);
        if (template is null)
            return NotFound(ProblemDetailsFor(404, "Login page template not found."));

        return Ok(template);
    }

    /// <summary>Deletes a login page template.</summary>
    [HttpDelete("{id:guid}")]
    public async Task<IActionResult> DeleteTemplate(Guid id, CancellationToken ct)
    {
        bool deleted = await _loginPageService.DeleteTemplateAsync(id, ct);
        if (!deleted)
            return NotFound(ProblemDetailsFor(404, "Login page template not found."));

        return NoContent();
    }

    private static object ProblemDetailsFor(int status, string detail) => new
    {
        type = $"https://httpstatuses.com/{status}",
        title = status == 404 ? "Not Found" : "Error",
        status,
        detail
    };
}
