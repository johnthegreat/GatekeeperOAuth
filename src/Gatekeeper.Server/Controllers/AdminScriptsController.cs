using Gatekeeper.Core.Constants;
using Gatekeeper.Core.Interfaces;
using Gatekeeper.Core.Models.Dtos;
using Gatekeeper.Server.Attributes;
using Microsoft.AspNetCore.Mvc;

namespace Gatekeeper.Server.Controllers;

/// <summary>
/// Admin endpoints for managing the script library, executing scripts,
/// and configuring script security policies.
/// </summary>
[FeatureGate(FeatureGateKeys.Scripting)]
[ApiController]
[Route("api/v1/admin/scripts")]
public sealed class AdminScriptsController : ControllerBase
{
    private readonly IScriptLibraryService _scriptLibrary;

    /// <summary>Initializes a new instance of <see cref="AdminScriptsController"/>.</summary>
    public AdminScriptsController(IScriptLibraryService scriptLibrary)
    {
        _scriptLibrary = scriptLibrary;
    }

    /// <summary>Lists all scripts for the current tenant.</summary>
    [HttpGet]
    public async Task<IActionResult> ListScripts(CancellationToken ct)
    {
        var scripts = await _scriptLibrary.ListScriptsAsync(ct);
        return Ok(scripts);
    }

    /// <summary>Gets a script by ID.</summary>
    [HttpGet("{id:guid}")]
    public async Task<IActionResult> GetScript(Guid id, CancellationToken ct)
    {
        var script = await _scriptLibrary.GetScriptAsync(id, ct);
        return script == null ? NotFound() : Ok(script);
    }

    /// <summary>Creates a new script definition.</summary>
    [HttpPost]
    public async Task<IActionResult> CreateScript([FromBody] SaveScriptRequest request, CancellationToken ct)
    {
        var script = await _scriptLibrary.CreateScriptAsync(request, ct);
        return CreatedAtAction(nameof(GetScript), new { id = script.Id }, script);
    }

    /// <summary>Updates an existing script definition.</summary>
    [HttpPut("{id:guid}")]
    public async Task<IActionResult> UpdateScript(Guid id, [FromBody] SaveScriptRequest request, CancellationToken ct)
    {
        var script = await _scriptLibrary.UpdateScriptAsync(id, request, ct);
        return script == null ? NotFound() : Ok(script);
    }

    /// <summary>Deletes a script definition.</summary>
    [HttpDelete("{id:guid}")]
    public async Task<IActionResult> DeleteScript(Guid id, CancellationToken ct)
    {
        bool deleted = await _scriptLibrary.DeleteScriptAsync(id, ct);
        return deleted ? NoContent() : NotFound();
    }

    /// <summary>Tests a script with sample context (dry-run without saving).</summary>
    [HttpPost("test")]
    public async Task<IActionResult> TestScript([FromBody] TestScriptRequest request, CancellationToken ct)
    {
        if (!Enum.TryParse<ExpressionLanguage>(request.Language, ignoreCase: true, out var language))
            return BadRequest(new ProblemDetails { Detail = $"Unsupported language: {request.Language}" });

        var context = request.Context ?? new ScriptContext(null, null, null, null, null);
        var result = await _scriptLibrary.TestScriptAsync(language, request.SourceCode, context, ct);
        return Ok(result);
    }

    /// <summary>Executes a saved script by ID with the given context.</summary>
    [HttpPost("{id:guid}/execute")]
    public async Task<IActionResult> ExecuteScript(Guid id, [FromBody] ScriptContext? context, CancellationToken ct)
    {
        context ??= new ScriptContext(null, null, null, null, null);
        var result = await _scriptLibrary.ExecuteScriptAsync(id, context, ct);
        return Ok(result);
    }

    /// <summary>Gets execution logs for a script.</summary>
    [HttpGet("{id:guid}/logs")]
    public async Task<IActionResult> GetExecutionLogs(Guid id, CancellationToken ct)
    {
        var logs = await _scriptLibrary.GetExecutionLogsAsync(id, ct);
        return Ok(logs);
    }

    /// <summary>Approves a pending script.</summary>
    [HttpPost("{id:guid}/approve")]
    public async Task<IActionResult> ApproveScript(Guid id, CancellationToken ct)
    {
        bool approved = await _scriptLibrary.ApproveScriptAsync(id, ct);
        return approved ? Ok() : NotFound();
    }

    /// <summary>Rejects a pending script.</summary>
    [HttpPost("{id:guid}/reject")]
    public async Task<IActionResult> RejectScript(Guid id, CancellationToken ct)
    {
        bool rejected = await _scriptLibrary.RejectScriptAsync(id, ct);
        return rejected ? Ok() : NotFound();
    }

    /// <summary>Gets the script security policy for the current tenant.</summary>
    [HttpGet("security-policy")]
    public async Task<IActionResult> GetSecurityPolicy(CancellationToken ct)
    {
        var policy = await _scriptLibrary.GetSecurityPolicyAsync(ct);
        return policy == null ? NotFound() : Ok(policy);
    }

    /// <summary>Creates or updates the script security policy.</summary>
    [HttpPut("security-policy")]
    public async Task<IActionResult> SaveSecurityPolicy([FromBody] SaveScriptSecurityPolicyRequest request, CancellationToken ct)
    {
        var policy = await _scriptLibrary.SaveSecurityPolicyAsync(request, ct);
        return Ok(policy);
    }
}
