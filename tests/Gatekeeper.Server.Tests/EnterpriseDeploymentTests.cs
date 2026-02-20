using System.Net;
using System.Net.Http.Json;
using System.Text;
using System.Text.Json;
using Gatekeeper.Core.Interfaces;
using Microsoft.Extensions.DependencyInjection;

namespace Gatekeeper.Server.Tests;

/// <summary>
/// Integration tests for Stream 11 (Enterprise Deployment) — Phase 7 task 7.60.
/// Covers: cluster coordinator, serverless triggers, device posture,
/// token binding, status endpoint, compliance endpoints, and Helm chart validation.
/// </summary>
[Collection("Gatekeeper Integration Tests")]
public class EnterpriseDeploymentTests
{
    private readonly GatekeeperWebApplicationFactory _factory;
    private readonly HttpClient _adminClient;
    private readonly HttpClient _publicClient;

    public EnterpriseDeploymentTests(GatekeeperWebApplicationFactory factory)
    {
        _factory = factory;
        _adminClient = factory.CreateAdminClient();
        _publicClient = factory.CreatePublicClient();
    }

    // ───────────────────────────────────────────────────────────────────
    // Cluster Coordinator (7.56)
    // ───────────────────────────────────────────────────────────────────

    [Fact]
    public async Task ClusterCoordinator_AcquireLock_ReturnsHandle()
    {
        using var scope = _factory.Services.CreateScope();
        var coordinator = scope.ServiceProvider.GetRequiredService<IClusterCoordinator>();

        var handle = await coordinator.AcquireLockAsync(
            "test-lock-1",
            TimeSpan.FromSeconds(30),
            TimeSpan.FromSeconds(5),
            CancellationToken.None);

        Assert.NotNull(handle);
        await handle.DisposeAsync();
    }

    [Fact]
    public async Task ClusterCoordinator_LockContention_SecondAcquireFails()
    {
        using var scope = _factory.Services.CreateScope();
        var coordinator = scope.ServiceProvider.GetRequiredService<IClusterCoordinator>();

        // Acquire the lock
        var handle1 = await coordinator.AcquireLockAsync(
            "contention-lock",
            TimeSpan.FromSeconds(30),
            TimeSpan.FromSeconds(1),
            CancellationToken.None);

        Assert.NotNull(handle1);

        // Second acquire with short timeout should fail
        var handle2 = await coordinator.AcquireLockAsync(
            "contention-lock",
            TimeSpan.FromSeconds(30),
            TimeSpan.FromMilliseconds(200),
            CancellationToken.None);

        Assert.Null(handle2);

        // Release and re-acquire should succeed
        await handle1!.DisposeAsync();

        var handle3 = await coordinator.AcquireLockAsync(
            "contention-lock",
            TimeSpan.FromSeconds(30),
            TimeSpan.FromSeconds(1),
            CancellationToken.None);

        Assert.NotNull(handle3);
        await handle3!.DisposeAsync();
    }

    [Fact]
    public async Task ClusterCoordinator_LeaderElection_FirstNodeWins()
    {
        using var scope = _factory.Services.CreateScope();
        var coordinator = scope.ServiceProvider.GetRequiredService<IClusterCoordinator>();

        bool isLeader = await coordinator.TryBecomeLeaderAsync(
            "test-background-job", CancellationToken.None);

        Assert.True(isLeader);

        bool stillLeader = await coordinator.IsLeaderAsync(
            "test-background-job", CancellationToken.None);

        Assert.True(stillLeader);
    }

    [Fact]
    public async Task ClusterCoordinator_Heartbeat_RegistersNode()
    {
        using var scope = _factory.Services.CreateScope();
        var coordinator = scope.ServiceProvider.GetRequiredService<IClusterCoordinator>();

        await coordinator.HeartbeatAsync(CancellationToken.None);

        var members = await coordinator.GetClusterMembersAsync(CancellationToken.None);

        Assert.NotEmpty(members);
        Assert.Contains(members, m => m.IsHealthy);
    }

    // ───────────────────────────────────────────────────────────────────
    // Serverless Triggers (7.57)
    // ───────────────────────────────────────────────────────────────────

    [Fact]
    public async Task AdminTriggers_ListTypes_ReturnsAllRegisteredTypes()
    {
        var response = await _adminClient.GetAsync("/api/v1/admin/triggers");

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);

        var json = await response.Content.ReadFromJsonAsync<JsonElement>();
        Assert.True(json.TryGetProperty("available_trigger_types", out var types));

        var typeNames = types.EnumerateArray()
            .Select(t => t.GetString())
            .ToList();

        Assert.Contains("AzureFunction", typeNames);
        Assert.Contains("Lambda", typeNames);
        Assert.Contains("Webhook", typeNames);
    }

    [Fact]
    public async Task AdminTriggers_CreateConfig_ReturnsCreated()
    {
        var request = new
        {
            TriggerType = "Webhook",
            EndpointUrl = "https://example.com/hook",
            EventTypes = new[] { "user.created", "user.deleted" }
        };

        var response = await _adminClient.PostAsJsonAsync(
            "/api/v1/admin/triggers", request, TestJsonOptions.SnakeCase);

        Assert.Equal(HttpStatusCode.Created, response.StatusCode);

        var json = await response.Content.ReadFromJsonAsync<JsonElement>();
        Assert.True(json.TryGetProperty("id", out _));
        Assert.Equal("Webhook", json.GetProperty("trigger_type").GetString());
    }

    [Fact]
    public async Task AdminTriggers_RequiresAuth_Returns401ForPublicClient()
    {
        var response = await _publicClient.GetAsync("/api/v1/admin/triggers");

        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
    }

    [Fact]
    public async Task AdminTriggers_TestInvocation_ReturnsResult()
    {
        // Create a trigger config first
        var createRequest = new
        {
            TriggerType = "Lambda",
            EndpointUrl = "http://localhost:0/test",
            EventTypes = new[] { "user.login" }
        };

        var createResponse = await _adminClient.PostAsJsonAsync(
            "/api/v1/admin/triggers", createRequest, TestJsonOptions.SnakeCase);

        var created = await createResponse.Content.ReadFromJsonAsync<JsonElement>();
        var triggerId = created.GetProperty("id").GetString();

        // Test invocation — will fail because httpbin is external, but the
        // endpoint should still return a structured result
        var testResponse = await _adminClient.PostAsync(
            $"/api/v1/admin/triggers/{triggerId}/test", null);

        // Accept both OK (if trigger invocation succeeds) and OK with error details
        Assert.Equal(HttpStatusCode.OK, testResponse.StatusCode);

        var result = await testResponse.Content.ReadFromJsonAsync<JsonElement>();
        Assert.True(result.TryGetProperty("success", out _));
    }

    // ───────────────────────────────────────────────────────────────────
    // Device Trust / Posture Checks (7.58)
    // ───────────────────────────────────────────────────────────────────

    [Fact]
    public async Task DevicePosture_TrustedDevice_NoPolicies_Returns200()
    {
        var posture = new
        {
            OsType = "macOS",
            OsVersion = "14.2",
            IsManaged = true,
            IsEncrypted = true,
            IsJailbroken = false,
            FirewallEnabled = true,
            AntivirusEnabled = true
        };

        var response = await _publicClient.PostAsJsonAsync(
            "/api/v1/auth/device-posture", posture, TestJsonOptions.SnakeCase);

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);

        var json = await response.Content.ReadFromJsonAsync<JsonElement>();
        Assert.True(json.GetProperty("trusted").GetBoolean());
        Assert.Empty(json.GetProperty("violations").EnumerateArray().ToList());
    }

    [Fact]
    public async Task DevicePosture_WithPolicy_CompliantDevice_Returns200()
    {
        // Configure a policy via the service
        using var scope = _factory.Services.CreateScope();
        var service = scope.ServiceProvider.GetRequiredService<IDeviceTrustService>();

        var policy = new DevicePosturePolicy(
            Id: Guid.NewGuid(),
            Name: "Require Encryption",
            RequireEncryption: true,
            RequireManaged: false,
            BlockJailbroken: true,
            AllowedOsTypes: new List<string>(),
            MinOsVersion: null,
            RequireFirewall: false,
            RequireAntivirus: false);

        await service.SavePolicyAsync(Guid.Empty, policy, CancellationToken.None);

        // Submit compliant posture — must pass all policies that other tests may add
        var posture = new
        {
            OsType = "macOS",
            OsVersion = "14.2",
            IsManaged = true,
            IsEncrypted = true,
            IsJailbroken = false,
            FirewallEnabled = true,
            AntivirusEnabled = true
        };

        var response = await _publicClient.PostAsJsonAsync(
            "/api/v1/auth/device-posture", posture, TestJsonOptions.SnakeCase);

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
    }

    [Fact]
    public async Task DevicePosture_JailbrokenDevice_Returns403()
    {
        using var scope = _factory.Services.CreateScope();
        var service = scope.ServiceProvider.GetRequiredService<IDeviceTrustService>();

        var policy = new DevicePosturePolicy(
            Id: Guid.NewGuid(),
            Name: "Block Jailbroken",
            RequireEncryption: false,
            RequireManaged: false,
            BlockJailbroken: true,
            AllowedOsTypes: new List<string>(),
            MinOsVersion: null,
            RequireFirewall: false,
            RequireAntivirus: false);

        await service.SavePolicyAsync(Guid.Empty, policy, CancellationToken.None);

        var posture = new
        {
            OsType = "Android",
            OsVersion = "14",
            IsManaged = false,
            IsEncrypted = false,
            IsJailbroken = true,
            FirewallEnabled = false,
            AntivirusEnabled = false
        };

        var response = await _publicClient.PostAsJsonAsync(
            "/api/v1/auth/device-posture", posture, TestJsonOptions.SnakeCase);

        Assert.Equal(HttpStatusCode.Forbidden, response.StatusCode);

        var json = await response.Content.ReadFromJsonAsync<JsonElement>();
        Assert.False(json.GetProperty("trusted").GetBoolean());
        Assert.NotEmpty(json.GetProperty("violations").EnumerateArray().ToList());
    }

    [Fact]
    public async Task DevicePosture_UnencryptedDevice_ViolatesEncryptionPolicy()
    {
        using var scope = _factory.Services.CreateScope();
        var service = scope.ServiceProvider.GetRequiredService<IDeviceTrustService>();

        var policy = new DevicePosturePolicy(
            Id: Guid.NewGuid(),
            Name: "Strict Security",
            RequireEncryption: true,
            RequireManaged: true,
            BlockJailbroken: true,
            AllowedOsTypes: new List<string> { "macOS", "Windows" },
            MinOsVersion: null,
            RequireFirewall: true,
            RequireAntivirus: true);

        await service.SavePolicyAsync(Guid.Empty, policy, CancellationToken.None);

        var posture = new
        {
            OsType = "Linux",
            OsVersion = "6.1",
            IsManaged = false,
            IsEncrypted = false,
            IsJailbroken = false,
            FirewallEnabled = false,
            AntivirusEnabled = false
        };

        var response = await _publicClient.PostAsJsonAsync(
            "/api/v1/auth/device-posture", posture, TestJsonOptions.SnakeCase);

        Assert.Equal(HttpStatusCode.Forbidden, response.StatusCode);

        var json = await response.Content.ReadFromJsonAsync<JsonElement>();
        var violations = json.GetProperty("violations").EnumerateArray()
            .Select(v => v.GetString())
            .ToList();

        // Should have multiple violations
        Assert.True(violations.Count >= 3);
    }

    // ───────────────────────────────────────────────────────────────────
    // Token Binding (7.59)
    // ───────────────────────────────────────────────────────────────────

    [Fact]
    public void TokenBinding_ExtractHash_ReturnsNullForNullHeader()
    {
        using var scope = _factory.Services.CreateScope();
        var service = scope.ServiceProvider.GetRequiredService<ITokenBindingService>();

        var hash = service.ExtractBindingHash(null);

        Assert.Null(hash);
    }

    [Fact]
    public void TokenBinding_ExtractHash_ReturnsDeterministicHash()
    {
        using var scope = _factory.Services.CreateScope();
        var service = scope.ServiceProvider.GetRequiredService<ITokenBindingService>();

        const string header = "AIkAAgBBQLG5cBYGxfMHBj3dPmcRZ1bPPmi4HQT87Y8GZnHcXqZjX23rpSM_GGnxkUWJL0LUq_GveT40ElhFhBhNRK0PEZAA";

        var hash1 = service.ExtractBindingHash(header);
        var hash2 = service.ExtractBindingHash(header);

        Assert.NotNull(hash1);
        Assert.Equal(hash1, hash2);
    }

    [Fact]
    public void TokenBinding_Validate_BothNullReturnsTrue()
    {
        using var scope = _factory.Services.CreateScope();
        var service = scope.ServiceProvider.GetRequiredService<ITokenBindingService>();

        Assert.True(service.ValidateBinding(null, null));
    }

    [Fact]
    public void TokenBinding_Validate_MismatchReturnsFalse()
    {
        using var scope = _factory.Services.CreateScope();
        var service = scope.ServiceProvider.GetRequiredService<ITokenBindingService>();

        Assert.False(service.ValidateBinding("hash-a", "hash-b"));
    }

    [Fact]
    public void TokenBinding_Validate_OneNullReturnsFalse()
    {
        using var scope = _factory.Services.CreateScope();
        var service = scope.ServiceProvider.GetRequiredService<ITokenBindingService>();

        Assert.False(service.ValidateBinding("some-hash", null));
        Assert.False(service.ValidateBinding(null, "some-hash"));
    }

    [Fact]
    public void TokenBinding_Validate_MatchingHashesReturnTrue()
    {
        using var scope = _factory.Services.CreateScope();
        var service = scope.ServiceProvider.GetRequiredService<ITokenBindingService>();

        var hash = service.ExtractBindingHash("test-binding-header");
        Assert.NotNull(hash);

        Assert.True(service.ValidateBinding(hash, hash));
    }

    // ───────────────────────────────────────────────────────────────────
    // Status Endpoint (7.55)
    // ───────────────────────────────────────────────────────────────────

    [Fact]
    public async Task StatusEndpoint_ReturnsStatusWithComponents()
    {
        var response = await _publicClient.GetAsync("/api/v1/status");

        // 200 (operational/degraded) or 503 (down) are both valid — depends on
        // backing service health in the test environment.
        Assert.True(
            response.StatusCode is HttpStatusCode.OK or HttpStatusCode.ServiceUnavailable,
            $"Expected 200 or 503, got {(int)response.StatusCode}");

        var json = await response.Content.ReadFromJsonAsync<JsonElement>();
        Assert.True(json.TryGetProperty("status", out _));
        Assert.True(json.TryGetProperty("components", out var components));
        Assert.NotEmpty(components.EnumerateArray().ToList());
    }

    [Fact]
    public async Task StatusEndpoint_NoAuth_AllowsPublicAccess()
    {
        var response = await _publicClient.GetAsync("/api/v1/status");

        // Should not return 401/403 — status endpoint is public.
        Assert.True(
            response.StatusCode is HttpStatusCode.OK or HttpStatusCode.ServiceUnavailable,
            $"Expected 200 or 503 (public access), got {(int)response.StatusCode}");
    }

    // ───────────────────────────────────────────────────────────────────
    // Compliance Endpoints (7.55)
    // ───────────────────────────────────────────────────────────────────

    [Fact]
    public async Task ComplianceFrameworks_ListsAvailableFrameworks()
    {
        var response = await _adminClient.GetAsync(
            "/api/v1/admin/compliance/frameworks");

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);

        var json = await response.Content.ReadFromJsonAsync<JsonElement>();
        Assert.True(json.TryGetProperty("frameworks", out var frameworks));

        var names = frameworks.EnumerateArray()
            .Select(f => f.GetString())
            .ToList();

        Assert.Contains("Soc2", names);
        Assert.Contains("Iso27001", names);
    }

    [Fact]
    public async Task ComplianceReport_Soc2_ReturnsReport()
    {
        var response = await _adminClient.GetAsync(
            "/api/v1/admin/compliance/Soc2");

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);

        var json = await response.Content.ReadFromJsonAsync<JsonElement>();
        Assert.True(json.TryGetProperty("framework", out _));
        Assert.True(json.TryGetProperty("sections", out _));
    }

    [Fact]
    public async Task ComplianceReport_Iso27001_ReturnsReport()
    {
        var response = await _adminClient.GetAsync(
            "/api/v1/admin/compliance/Iso27001");

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);

        var json = await response.Content.ReadFromJsonAsync<JsonElement>();
        Assert.True(json.TryGetProperty("framework", out _));
    }

    [Fact]
    public async Task ComplianceReport_UnknownFramework_Returns400()
    {
        var response = await _adminClient.GetAsync(
            "/api/v1/admin/compliance/UnknownFramework");

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
    }

    [Fact]
    public async Task ComplianceEndpoints_RequireAuth_Returns401()
    {
        var response = await _publicClient.GetAsync(
            "/api/v1/admin/compliance/frameworks");

        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
    }

    // ───────────────────────────────────────────────────────────────────
    // Helm Chart Validation (template structure)
    // ───────────────────────────────────────────────────────────────────

    [Fact]
    public void HelmChart_ValuesYaml_ContainsPodDisruptionBudget()
    {
        var valuesPath = Path.Combine(
            AppContext.BaseDirectory, "..", "..", "..", "..", "..",
            "helm", "gatekeeper", "values.yaml");

        // Normalize and check if file exists (skip if not in expected layout)
        valuesPath = Path.GetFullPath(valuesPath);
        if (!File.Exists(valuesPath))
        {
            // Try alternative path from test project root
            valuesPath = Path.GetFullPath(
                Path.Combine(Directory.GetCurrentDirectory(),
                    "..", "..", "..", "..", "..",
                    "helm", "gatekeeper", "values.yaml"));
        }

        Assert.True(File.Exists(valuesPath), $"Helm values.yaml not found at {valuesPath}");

        var content = File.ReadAllText(valuesPath);
        Assert.Contains("podDisruptionBudget:", content);
        Assert.Contains("minAvailable:", content);
        Assert.Contains("podAntiAffinity:", content);
    }

    [Fact]
    public void HelmChart_PdbTemplate_Exists()
    {
        var pdbPath = Path.Combine(
            AppContext.BaseDirectory, "..", "..", "..", "..", "..",
            "helm", "gatekeeper", "templates", "pdb.yaml");

        pdbPath = Path.GetFullPath(pdbPath);
        if (!File.Exists(pdbPath))
        {
            pdbPath = Path.GetFullPath(
                Path.Combine(Directory.GetCurrentDirectory(),
                    "..", "..", "..", "..", "..",
                    "helm", "gatekeeper", "templates", "pdb.yaml"));
        }

        Assert.True(File.Exists(pdbPath), $"Helm PDB template not found at {pdbPath}");

        var content = File.ReadAllText(pdbPath);
        Assert.Contains("PodDisruptionBudget", content);
        Assert.Contains("policy/v1", content);
    }

    [Fact]
    public void HelmChart_DeploymentTemplate_ContainsPodAntiAffinity()
    {
        var deployPath = Path.Combine(
            AppContext.BaseDirectory, "..", "..", "..", "..", "..",
            "helm", "gatekeeper", "templates", "deployment.yaml");

        deployPath = Path.GetFullPath(deployPath);
        if (!File.Exists(deployPath))
        {
            deployPath = Path.GetFullPath(
                Path.Combine(Directory.GetCurrentDirectory(),
                    "..", "..", "..", "..", "..",
                    "helm", "gatekeeper", "templates", "deployment.yaml"));
        }

        Assert.True(File.Exists(deployPath), $"Helm deployment.yaml not found at {deployPath}");

        var content = File.ReadAllText(deployPath);
        Assert.Contains("podAntiAffinity", content);
        Assert.Contains("topologyKey", content);
    }
}
