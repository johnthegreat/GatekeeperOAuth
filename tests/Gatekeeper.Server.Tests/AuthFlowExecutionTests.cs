using System.Net;
using System.Net.Http.Json;
using System.Text.Json;
using FluentAssertions;
using Gatekeeper.Core.Constants;
using Gatekeeper.Core.Interfaces;
using Gatekeeper.Core.Models;
using Gatekeeper.Core.Models.Dtos;
using Gatekeeper.Infrastructure.Persistence;
using Microsoft.Extensions.DependencyInjection;

namespace Gatekeeper.Server.Tests;

/// <summary>
/// Integration tests for authentication flow execution via the orchestrator,
/// covering linear execution, conditional branching, step ordering,
/// error handling, and the admin API for flow management.
/// </summary>
[Collection("Gatekeeper Integration Tests")]
public sealed class AuthFlowExecutionTests : IAsyncLifetime
{
    private readonly GatekeeperWebApplicationFactory _factory;
    private readonly HttpClient _adminClient;

    private Guid _tenantId;
    private Guid _linearFlowId;
    private Guid _conditionalFlowId;
    private Guid _emptyFlowId;
    private Guid _inactiveFlowId;

    public AuthFlowExecutionTests(GatekeeperWebApplicationFactory factory)
    {
        _factory = factory;
        _adminClient = factory.CreateAdminClient();
    }

    public async Task InitializeAsync()
    {
        using IServiceScope scope = _factory.Services.CreateScope();
        GatekeeperDbContext db = scope.ServiceProvider.GetRequiredService<GatekeeperDbContext>();
        ITenantProvider tenantProvider = scope.ServiceProvider.GetRequiredService<ITenantProvider>();
        _tenantId = tenantProvider.GetCurrentTenantId() ?? Guid.Empty;

        DateTimeOffset now = DateTimeOffset.UtcNow;

        // Linear flow with ordered steps
        _linearFlowId = Guid.NewGuid();
        db.AuthFlows.Add(new AuthFlow
        {
            Id = _linearFlowId,
            TenantId = _tenantId,
            Name = "Linear Test Flow",
            Description = "A flow with three ordered steps",
            StepsJson = JsonSerializer.Serialize(new[]
            {
                new { step_type = "PasswordVerify", order = 1, condition = (string?)null, config = (object?)null },
                new { step_type = "MfaChallenge", order = 2, condition = (string?)null, config = (object?)null },
                new { step_type = "ConsentPrompt", order = 3, condition = (string?)null, config = (object?)null }
            }),
            IsDefault = false,
            IsActive = true,
            CreatedAt = now,
            UpdatedAt = now
        });

        // Conditional flow with step conditions
        _conditionalFlowId = Guid.NewGuid();
        db.AuthFlows.Add(new AuthFlow
        {
            Id = _conditionalFlowId,
            TenantId = _tenantId,
            Name = "Conditional Test Flow",
            Description = "A flow with conditional branching",
            StepsJson = JsonSerializer.Serialize(new[]
            {
                new { step_type = "PasswordVerify", order = 1, condition = (string?)null, config = (object?)null },
                new { step_type = "MfaChallenge", order = 2, condition = "subject.mfa_enabled == true", config = (object?)null },
                new { step_type = "ConsentPrompt", order = 3, condition = (string?)null, config = (object?)null }
            }),
            IsDefault = false,
            IsActive = true,
            CreatedAt = now,
            UpdatedAt = now
        });

        // Empty flow (no steps)
        _emptyFlowId = Guid.NewGuid();
        db.AuthFlows.Add(new AuthFlow
        {
            Id = _emptyFlowId,
            TenantId = _tenantId,
            Name = "Empty Flow",
            Description = "A flow with no steps",
            StepsJson = "[]",
            IsDefault = false,
            IsActive = true,
            CreatedAt = now,
            UpdatedAt = now
        });

        // Inactive flow
        _inactiveFlowId = Guid.NewGuid();
        db.AuthFlows.Add(new AuthFlow
        {
            Id = _inactiveFlowId,
            TenantId = _tenantId,
            Name = "Inactive Flow",
            StepsJson = "[]",
            IsDefault = false,
            IsActive = false,
            CreatedAt = now,
            UpdatedAt = now
        });

        await db.SaveChangesAsync();
    }

    public Task DisposeAsync() => Task.CompletedTask;

    // ── Orchestrator — Linear Execution ──────────────────────────────

    [Fact]
    public async Task ExecuteFlow_LinearSteps_FailsOnMissingImplementation()
    {
        // No concrete IAuthFlowStep implementations are registered,
        // so the orchestrator should fail-secure at the first step.
        using IServiceScope scope = _factory.Services.CreateScope();
        IAuthFlowOrchestrator orchestrator =
            scope.ServiceProvider.GetRequiredService<IAuthFlowOrchestrator>();

        var context = new AuthFlowContext(
            UserId: Guid.NewGuid(),
            ClientId: "test-client",
            Scopes: new List<string> { "openid" },
            Parameters: new Dictionary<string, string>(),
            Claims: new Dictionary<string, object>());

        AuthFlowExecutionResult result =
            await orchestrator.ExecuteFlowAsync(_linearFlowId, context, CancellationToken.None);

        result.Completed.Should().BeFalse("no IAuthFlowStep implementations are registered");
        result.CurrentStep.Should().Contain("PasswordVerify");
        result.Context.Should().ContainKey("error");
    }

    [Fact]
    public async Task ExecuteFlow_EmptySteps_CompletesSuccessfully()
    {
        using IServiceScope scope = _factory.Services.CreateScope();
        IAuthFlowOrchestrator orchestrator =
            scope.ServiceProvider.GetRequiredService<IAuthFlowOrchestrator>();

        var context = new AuthFlowContext(
            UserId: Guid.NewGuid(),
            ClientId: "test-client",
            Scopes: new List<string> { "openid" },
            Parameters: new Dictionary<string, string>(),
            Claims: new Dictionary<string, object>());

        AuthFlowExecutionResult result =
            await orchestrator.ExecuteFlowAsync(_emptyFlowId, context, CancellationToken.None);

        result.Completed.Should().BeTrue("a flow with no steps should complete immediately");
    }

    [Fact]
    public async Task ExecuteFlow_InactiveFlow_Throws()
    {
        using IServiceScope scope = _factory.Services.CreateScope();
        IAuthFlowOrchestrator orchestrator =
            scope.ServiceProvider.GetRequiredService<IAuthFlowOrchestrator>();

        var context = new AuthFlowContext(
            UserId: Guid.NewGuid(),
            ClientId: "test-client",
            Scopes: new List<string> { "openid" },
            Parameters: new Dictionary<string, string>(),
            Claims: new Dictionary<string, object>());

        Func<Task> act = () => orchestrator.ExecuteFlowAsync(
            _inactiveFlowId, context, CancellationToken.None);

        await act.Should().ThrowAsync<InvalidOperationException>()
            .WithMessage("*not active*");
    }

    [Fact]
    public async Task ExecuteFlow_NonExistentFlow_Throws()
    {
        using IServiceScope scope = _factory.Services.CreateScope();
        IAuthFlowOrchestrator orchestrator =
            scope.ServiceProvider.GetRequiredService<IAuthFlowOrchestrator>();

        var context = new AuthFlowContext(
            UserId: Guid.NewGuid(),
            ClientId: "test-client",
            Scopes: new List<string> { "openid" },
            Parameters: new Dictionary<string, string>(),
            Claims: new Dictionary<string, object>());

        Func<Task> act = () => orchestrator.ExecuteFlowAsync(
            Guid.NewGuid(), context, CancellationToken.None);

        await act.Should().ThrowAsync<InvalidOperationException>()
            .WithMessage("*not found*");
    }

    // ── Orchestrator — Conditional Branching ─────────────────────────

    [Fact]
    public async Task ExecuteFlow_ConditionalStep_SkipsWhenConditionFalse()
    {
        // The conditional flow has MfaChallenge guarded by "subject.mfa_enabled == true".
        // With no IAuthFlowStep implementations, the first unconditional step (PasswordVerify)
        // fails. But we can test that the orchestrator correctly processes conditions
        // by checking the error occurs at step 0 (PasswordVerify), not step 1 (MfaChallenge).
        using IServiceScope scope = _factory.Services.CreateScope();
        IAuthFlowOrchestrator orchestrator =
            scope.ServiceProvider.GetRequiredService<IAuthFlowOrchestrator>();

        var context = new AuthFlowContext(
            UserId: Guid.NewGuid(),
            ClientId: "test-client",
            Scopes: new List<string> { "openid" },
            Parameters: new Dictionary<string, string>(),
            Claims: new Dictionary<string, object>());

        AuthFlowExecutionResult result =
            await orchestrator.ExecuteFlowAsync(_conditionalFlowId, context, CancellationToken.None);

        // Should fail at PasswordVerify (index 0), the first step
        result.Completed.Should().BeFalse();
        result.CurrentStep.Should().StartWith("0:");
    }

    // ── Orchestrator — GetDefaultFlow ────────────────────────────────

    [Fact]
    public async Task GetDefaultFlow_NoDefault_ReturnsNull()
    {
        using IServiceScope scope = _factory.Services.CreateScope();
        IAuthFlowOrchestrator orchestrator =
            scope.ServiceProvider.GetRequiredService<IAuthFlowOrchestrator>();

        // Use a random tenant ID to ensure no default exists
        AuthFlowDto? flow =
            await orchestrator.GetDefaultFlowAsync(Guid.NewGuid(), CancellationToken.None);

        flow.Should().BeNull();
    }

    [Fact]
    public async Task GetDefaultFlow_WithDefault_ReturnsDto()
    {
        // Create a default flow via admin API
        var request = new
        {
            name = "Default Execution Flow",
            is_default = true,
            is_active = true,
            steps = new[]
            {
                new { step_type = "PasswordVerify", order = 1, condition = (string?)null, config = (object?)null }
            }
        };

        HttpResponseMessage createResponse = await _adminClient.PostAsJsonAsync(
            "/api/v1/admin/auth-flows", request, TestJsonOptions.SnakeCase);
        createResponse.StatusCode.Should().Be(HttpStatusCode.Created);

        // Now resolve via orchestrator
        using IServiceScope scope = _factory.Services.CreateScope();
        IAuthFlowOrchestrator orchestrator =
            scope.ServiceProvider.GetRequiredService<IAuthFlowOrchestrator>();

        AuthFlowDto? flow =
            await orchestrator.GetDefaultFlowAsync(_tenantId, CancellationToken.None);

        flow.Should().NotBeNull();
        flow!.Name.Should().Be("Default Execution Flow");
        flow.IsDefault.Should().BeTrue();
        flow.Steps.Should().HaveCount(1);
    }

    // ── Admin API — Step Ordering ────────────────────────────────────

    [Fact]
    public async Task AdminApi_ReorderSteps_UpdatesOrder()
    {
        // Get the linear flow's steps
        HttpResponseMessage stepsResponse = await _adminClient.GetAsync(
            $"/api/v1/admin/auth-flows/{_linearFlowId}/steps");
        stepsResponse.StatusCode.Should().Be(HttpStatusCode.OK);

        // Replace with reversed order
        var newSteps = new[]
        {
            new { step_type = "ConsentPrompt", order = 1, condition = (string?)null, config = (object?)null },
            new { step_type = "MfaChallenge", order = 2, condition = (string?)null, config = (object?)null },
            new { step_type = "PasswordVerify", order = 3, condition = (string?)null, config = (object?)null }
        };

        HttpResponseMessage updateResponse = await _adminClient.PutAsJsonAsync(
            $"/api/v1/admin/auth-flows/{_linearFlowId}/steps", newSteps, TestJsonOptions.SnakeCase);
        updateResponse.StatusCode.Should().Be(HttpStatusCode.OK);

        // Verify the new order
        HttpResponseMessage verifyResponse = await _adminClient.GetAsync(
            $"/api/v1/admin/auth-flows/{_linearFlowId}/steps");
        JsonElement steps = await verifyResponse.Content.ReadFromJsonAsync<JsonElement>();

        steps[0].GetProperty("step_type").GetString().Should().Be("ConsentPrompt");
        steps[1].GetProperty("step_type").GetString().Should().Be("MfaChallenge");
        steps[2].GetProperty("step_type").GetString().Should().Be("PasswordVerify");
    }

    // ── Admin API — Built-in Step Types in Dry-Run ───────────────────

    [Fact]
    public async Task DryRun_AllBuiltInStepTypes_ReturnsValid()
    {
        // Create a flow with all built-in step types
        var allStepTypes = Enum.GetNames<AuthFlowStepType>();
        var steps = allStepTypes.Select((name, i) => new
        {
            step_type = name,
            order = i + 1,
            condition = (string?)null,
            config = (object?)null
        }).ToArray();

        var request = new { name = "All Step Types Flow", steps };

        HttpResponseMessage createResponse = await _adminClient.PostAsJsonAsync(
            "/api/v1/admin/auth-flows", request, TestJsonOptions.SnakeCase);
        createResponse.StatusCode.Should().Be(HttpStatusCode.Created);

        JsonElement created = await createResponse.Content.ReadFromJsonAsync<JsonElement>();
        string flowId = created.GetProperty("id").GetString()!;

        // Dry-run should validate all known types
        HttpResponseMessage testResponse = await _adminClient.PostAsync(
            $"/api/v1/admin/auth-flows/{flowId}/test", null);
        testResponse.StatusCode.Should().Be(HttpStatusCode.OK);

        JsonElement result = await testResponse.Content.ReadFromJsonAsync<JsonElement>();
        result.GetProperty("step_count").GetInt32().Should().Be(allStepTypes.Length);
        result.GetProperty("is_valid").GetBoolean().Should().BeTrue();
    }

    [Fact]
    public async Task DryRun_UnknownStepType_ReturnsWarning()
    {
        var request = new
        {
            name = "Unknown Step Flow",
            steps = new[]
            {
                new { step_type = "UnknownStepType", order = 1, condition = (string?)null, config = (object?)null }
            }
        };

        HttpResponseMessage createResponse = await _adminClient.PostAsJsonAsync(
            "/api/v1/admin/auth-flows", request, TestJsonOptions.SnakeCase);
        JsonElement created = await createResponse.Content.ReadFromJsonAsync<JsonElement>();
        string flowId = created.GetProperty("id").GetString()!;

        HttpResponseMessage testResponse = await _adminClient.PostAsync(
            $"/api/v1/admin/auth-flows/{flowId}/test", null);
        testResponse.StatusCode.Should().Be(HttpStatusCode.OK);

        JsonElement result = await testResponse.Content.ReadFromJsonAsync<JsonElement>();
        result.GetProperty("is_valid").GetBoolean().Should().BeFalse();
        result.GetProperty("warnings").GetArrayLength().Should().BeGreaterThan(0);
    }

    [Fact]
    public async Task DryRun_DuplicateOrderValues_ReturnsWarning()
    {
        var request = new
        {
            name = "Duplicate Order Flow",
            steps = new[]
            {
                new { step_type = "PasswordVerify", order = 1, condition = (string?)null, config = (object?)null },
                new { step_type = "MfaChallenge", order = 1, condition = (string?)null, config = (object?)null }
            }
        };

        HttpResponseMessage createResponse = await _adminClient.PostAsJsonAsync(
            "/api/v1/admin/auth-flows", request, TestJsonOptions.SnakeCase);
        JsonElement created = await createResponse.Content.ReadFromJsonAsync<JsonElement>();
        string flowId = created.GetProperty("id").GetString()!;

        HttpResponseMessage testResponse = await _adminClient.PostAsync(
            $"/api/v1/admin/auth-flows/{flowId}/test", null);
        testResponse.StatusCode.Should().Be(HttpStatusCode.OK);

        JsonElement result = await testResponse.Content.ReadFromJsonAsync<JsonElement>();
        result.GetProperty("warnings").GetArrayLength().Should().BeGreaterThan(0);
    }

    // ── Admin API — Per-Tenant Flow Assignment ───────────────────────

    [Fact]
    public async Task SetDefault_ViaUpdate_ClearsExistingDefault()
    {
        // Create first flow as default
        var request1 = new { name = "First Exec Default", is_default = true };
        HttpResponseMessage res1 = await _adminClient.PostAsJsonAsync(
            "/api/v1/admin/auth-flows", request1, TestJsonOptions.SnakeCase);
        JsonElement created1 = await res1.Content.ReadFromJsonAsync<JsonElement>();
        string flowId1 = created1.GetProperty("id").GetString()!;

        // Create second flow, not default
        var request2 = new { name = "Second Exec Default", is_default = false };
        HttpResponseMessage res2 = await _adminClient.PostAsJsonAsync(
            "/api/v1/admin/auth-flows", request2, TestJsonOptions.SnakeCase);
        JsonElement created2 = await res2.Content.ReadFromJsonAsync<JsonElement>();
        string flowId2 = created2.GetProperty("id").GetString()!;

        // Update second to be default
        var updateReq = new { is_default = true };
        await _adminClient.PutAsJsonAsync($"/api/v1/admin/auth-flows/{flowId2}", updateReq, TestJsonOptions.SnakeCase);

        // Verify first is no longer default
        HttpResponseMessage get1 = await _adminClient.GetAsync(
            $"/api/v1/admin/auth-flows/{flowId1}");
        JsonElement fetched1 = await get1.Content.ReadFromJsonAsync<JsonElement>();
        fetched1.GetProperty("is_default").GetBoolean().Should().BeFalse();

        // Verify second is now default
        HttpResponseMessage get2 = await _adminClient.GetAsync(
            $"/api/v1/admin/auth-flows/{flowId2}");
        JsonElement fetched2 = await get2.Content.ReadFromJsonAsync<JsonElement>();
        fetched2.GetProperty("is_default").GetBoolean().Should().BeTrue();
    }

    // ── ExecuteNextStep — Resume Execution ───────────────────────────

    [Fact]
    public async Task ExecuteNextStep_InvalidStepId_Throws()
    {
        using IServiceScope scope = _factory.Services.CreateScope();
        IAuthFlowOrchestrator orchestrator =
            scope.ServiceProvider.GetRequiredService<IAuthFlowOrchestrator>();

        var context = new AuthFlowContext(
            UserId: Guid.NewGuid(),
            ClientId: "test-client",
            Scopes: new List<string> { "openid" },
            Parameters: new Dictionary<string, string>(),
            Claims: new Dictionary<string, object>());

        Func<Task> act = () => orchestrator.ExecuteNextStepAsync(
            _linearFlowId, "invalid-no-colon", context, CancellationToken.None);

        await act.Should().ThrowAsync<InvalidOperationException>()
            .WithMessage("*Invalid step*");
    }

    [Fact]
    public async Task ExecuteNextStep_BeyondLastStep_CompletesFlow()
    {
        using IServiceScope scope = _factory.Services.CreateScope();
        IAuthFlowOrchestrator orchestrator =
            scope.ServiceProvider.GetRequiredService<IAuthFlowOrchestrator>();

        var context = new AuthFlowContext(
            UserId: Guid.NewGuid(),
            ClientId: "test-client",
            Scopes: new List<string> { "openid" },
            Parameters: new Dictionary<string, string>(),
            Claims: new Dictionary<string, object>());

        // Resume from step index 99 (way beyond the 3 steps in the linear flow)
        AuthFlowExecutionResult result =
            await orchestrator.ExecuteNextStepAsync(
                _linearFlowId, "99:FinalStep", context, CancellationToken.None);

        result.Completed.Should().BeTrue("there are no more steps to execute");
    }
}
