using System.Net;
using System.Net.Http.Json;
using System.Reflection;
using FluentAssertions;
using Gatekeeper.Core.Constants;
using Gatekeeper.Core.Interfaces;
using Gatekeeper.Core.Models;
using Gatekeeper.Server.Attributes;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.Abstractions;
using Microsoft.AspNetCore.Mvc.Filters;
using Microsoft.AspNetCore.Routing;
using NSubstitute;

namespace Gatekeeper.Server.Tests;

/// <summary>
/// Integration and unit tests for the <see cref="FeatureGateAttribute"/> filter.
/// Integration tests use the SCIM ServiceProviderConfig endpoint (<c>/scim/v2/ServiceProviderConfig</c>)
/// which is gated by <c>FeatureGateKeys.Scim</c> and publicly accessible (no auth required).
/// Unit tests verify the tenant-scoped cascade logic directly.
/// </summary>
[Collection("Gatekeeper Integration Tests")]
public sealed class FeatureGateTests
{
    private readonly HttpClient _adminClient;
    private readonly HttpClient _publicClient;

    public FeatureGateTests(GatekeeperWebApplicationFactory factory)
    {
        _adminClient = factory.CreateAdminClient();
        _publicClient = factory.CreateClient();
    }

    // ── Integration Tests (Global Flag Cascade) ──────────────────

    [Fact]
    public async Task GatedEndpoint_NoFlagRegistered_ReturnsNormally()
    {
        // Arrange: Ensure no flag exists for "protocol.scim".
        await DeleteFlagIfExistsAsync(FeatureGateKeys.Scim);
        await ReloadCacheAsync();

        // Act
        HttpResponseMessage response = await _publicClient.GetAsync("/scim/v2/ServiceProviderConfig");

        // Assert: default-open — no flag registered means feature is ON.
        response.StatusCode.Should().Be(HttpStatusCode.OK);
    }

    [Fact]
    public async Task GatedEndpoint_GlobalFlagDisabled_Returns404()
    {
        // Arrange: Create a global flag with IsEnabled = false.
        await EnsureGlobalFlagAsync(FeatureGateKeys.Scim, enabled: false);
        await ReloadCacheAsync();

        // Act
        HttpResponseMessage response = await _publicClient.GetAsync("/scim/v2/ServiceProviderConfig");

        // Assert: global kill switch — 404.
        response.StatusCode.Should().Be(HttpStatusCode.NotFound);

        // Cleanup
        await DeleteFlagIfExistsAsync(FeatureGateKeys.Scim);
        await ReloadCacheAsync();
    }

    [Fact]
    public async Task GatedEndpoint_GlobalFlagEnabled_ReturnsNormally()
    {
        // Arrange: Create a global flag with IsEnabled = true.
        await EnsureGlobalFlagAsync(FeatureGateKeys.Scim, enabled: true);
        await ReloadCacheAsync();

        // Act
        HttpResponseMessage response = await _publicClient.GetAsync("/scim/v2/ServiceProviderConfig");

        // Assert: global flag enabled, no tenant override → ON.
        response.StatusCode.Should().Be(HttpStatusCode.OK);

        // Cleanup
        await DeleteFlagIfExistsAsync(FeatureGateKeys.Scim);
        await ReloadCacheAsync();
    }

    [Fact]
    public async Task GatedEndpoint_FlagToggled_BehaviorChangesAtRuntime()
    {
        // Step 1: No flag → endpoint works (default-open).
        await DeleteFlagIfExistsAsync(FeatureGateKeys.Scim);
        await ReloadCacheAsync();

        HttpResponseMessage response1 = await _publicClient.GetAsync("/scim/v2/ServiceProviderConfig");
        response1.StatusCode.Should().Be(HttpStatusCode.OK, "default-open when no flag exists");

        // Step 2: Create disabled flag → endpoint returns 404.
        await EnsureGlobalFlagAsync(FeatureGateKeys.Scim, enabled: false);
        await ReloadCacheAsync();

        HttpResponseMessage response2 = await _publicClient.GetAsync("/scim/v2/ServiceProviderConfig");
        response2.StatusCode.Should().Be(HttpStatusCode.NotFound, "disabled flag should block endpoint");

        // Step 3: Re-enable flag → endpoint works again.
        await EnsureGlobalFlagAsync(FeatureGateKeys.Scim, enabled: true);
        await ReloadCacheAsync();

        HttpResponseMessage response3 = await _publicClient.GetAsync("/scim/v2/ServiceProviderConfig");
        response3.StatusCode.Should().Be(HttpStatusCode.OK, "re-enabled flag should restore endpoint");

        // Cleanup
        await DeleteFlagIfExistsAsync(FeatureGateKeys.Scim);
        await ReloadCacheAsync();
    }

    // ── Unit Tests (Tenant Cascade Logic) ────────────────────────
    // The DefaultTenantProvider returns null in tests, so tenant-scoped
    // cascade paths are tested via direct attribute invocation with mocks.

    [Fact]
    public async Task Filter_GlobalEnabled_TenantDisabled_Returns404()
    {
        // Arrange: Global flag enabled, tenant flag disabled for tenant override.
        Guid tenantId = Guid.NewGuid();
        var flagService = Substitute.For<IFeatureFlagService>();
        var tenantProvider = Substitute.For<ITenantProvider>();

        flagService.GetAsync("protocol.scim", Arg.Any<CancellationToken>())
            .Returns(new FeatureFlag { Key = "protocol.scim", IsEnabled = true });
        flagService.IsEnabledAsync("protocol.scim", tenantId, Arg.Any<CancellationToken>())
            .Returns(false);
        tenantProvider.GetCurrentTenantId().Returns(tenantId);

        var attribute = new FeatureGateAttribute(FeatureGateKeys.Scim);
        ActionExecutingContext context = CreateFilterContext(flagService, tenantProvider);

        // Act
        await attribute.OnActionExecutionAsync(context, () => Task.FromResult(CreateExecutedContext(context)));

        // Assert: tenant override disables the feature → 404.
        context.Result.Should().BeOfType<NotFoundResult>();
    }

    [Fact]
    public async Task Filter_GlobalDisabled_TenantEnabled_Returns404()
    {
        // Arrange: Global flag disabled (kill switch), tenant flag enabled.
        Guid tenantId = Guid.NewGuid();
        var flagService = Substitute.For<IFeatureFlagService>();
        var tenantProvider = Substitute.For<ITenantProvider>();

        flagService.GetAsync("protocol.scim", Arg.Any<CancellationToken>())
            .Returns(new FeatureFlag { Key = "protocol.scim", IsEnabled = false });
        tenantProvider.GetCurrentTenantId().Returns(tenantId);

        var attribute = new FeatureGateAttribute(FeatureGateKeys.Scim);
        ActionExecutingContext context = CreateFilterContext(flagService, tenantProvider);

        // Act
        await attribute.OnActionExecutionAsync(context, () => Task.FromResult(CreateExecutedContext(context)));

        // Assert: global kill switch wins — 404 regardless of tenant flag.
        context.Result.Should().BeOfType<NotFoundResult>();
        // IsEnabledAsync should NOT have been called (short-circuit on global disabled).
        await flagService.DidNotReceive().IsEnabledAsync(
            Arg.Any<string>(), Arg.Any<Guid?>(), Arg.Any<CancellationToken>());
    }

    // ── Naming Convention Validation ─────────────────────────────

    [Fact]
    public void FeatureGateKeys_AllKeysFollowNamingConvention()
    {
        FieldInfo[] fields = typeof(FeatureGateKeys)
            .GetFields(BindingFlags.Public | BindingFlags.Static | BindingFlags.DeclaredOnly)
            .Where(f => f.IsLiteral && f.FieldType == typeof(string))
            .ToArray();

        fields.Should().NotBeEmpty("FeatureGateKeys should have const string fields");

        foreach (FieldInfo field in fields)
        {
            string? value = field.GetRawConstantValue() as string;
            value.Should().NotBeNullOrWhiteSpace($"field {field.Name} should have a non-empty value");
            value.Should().MatchRegex(@"^[a-z][a-z0-9]*(\.[a-z][a-z0-9_]*)+$",
                $"field {field.Name} = \"{value}\" should follow dot.notation_naming");
        }
    }

    // ── Helpers ──────────────────────────────────────────────────

    private async Task EnsureGlobalFlagAsync(string key, bool enabled)
    {
        await DeleteFlagIfExistsAsync(key);

        var request = new
        {
            Key = key,
            IsEnabled = enabled,
            Description = $"Test flag for {key}"
        };

        HttpResponseMessage response = await _adminClient.PostAsJsonAsync(
            "/api/v1/feature-flags", request, TestJsonOptions.SnakeCase);
        response.StatusCode.Should().BeOneOf(
            [HttpStatusCode.Created, HttpStatusCode.OK],
            $"creating global flag {key} should succeed");
    }

    private async Task DeleteFlagIfExistsAsync(string key)
    {
        await _adminClient.DeleteAsync($"/api/v1/feature-flags/{key}");
    }

    private async Task ReloadCacheAsync()
    {
        HttpResponseMessage response = await _adminClient.PostAsync(
            "/api/v1/feature-flags/config/reload", content: null);
        response.StatusCode.Should().Be(HttpStatusCode.OK, "cache reload should succeed");
    }

    private static ActionExecutingContext CreateFilterContext(
        IFeatureFlagService flagService, ITenantProvider tenantProvider)
    {
        var httpContext = new DefaultHttpContext();
        httpContext.RequestServices = new TestServiceProvider(flagService, tenantProvider);

        var actionContext = new ActionContext(httpContext, new RouteData(), new ActionDescriptor());
        return new ActionExecutingContext(
            actionContext,
            new List<IFilterMetadata>(),
            new Dictionary<string, object?>(),
            controller: null!);
    }

    private static ActionExecutedContext CreateExecutedContext(ActionExecutingContext context)
    {
        return new ActionExecutedContext(context, new List<IFilterMetadata>(), controller: null!);
    }

    /// <summary>
    /// Minimal service provider that resolves IFeatureFlagService and ITenantProvider for unit tests.
    /// </summary>
    private sealed class TestServiceProvider(
        IFeatureFlagService flagService, ITenantProvider tenantProvider) : IServiceProvider
    {
        public object? GetService(Type serviceType)
        {
            if (serviceType == typeof(IFeatureFlagService)) return flagService;
            if (serviceType == typeof(ITenantProvider)) return tenantProvider;
            return null;
        }
    }
}
