using Gatekeeper.Core.Interfaces;
using Gatekeeper.Core.Models;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.Filters;

namespace Gatekeeper.Server.Attributes;

/// <summary>
/// Gates an HTTP endpoint behind a feature flag. When the flag is disabled
/// (globally or for the current tenant), the endpoint returns 404 Not Found
/// so that gated features appear nonexistent to callers.
/// </summary>
/// <remarks>
/// Cascade logic:
/// <list type="bullet">
///   <item>No global flag registered → ON (default-open).</item>
///   <item>Global flag disabled → OFF (kill switch, ignores tenant).</item>
///   <item>Global flag enabled, no tenant flag → ON.</item>
///   <item>Global flag enabled, tenant flag disabled → OFF (tenant override).</item>
///   <item>Global flag enabled, tenant flag enabled → ON.</item>
/// </list>
/// Fail-secure: if required services are unavailable, returns 404.
/// </remarks>
[AttributeUsage(AttributeTargets.Method | AttributeTargets.Class, AllowMultiple = false)]
public sealed class FeatureGateAttribute : Attribute, IAsyncActionFilter
{
    /// <summary>
    /// Initializes a new instance of <see cref="FeatureGateAttribute"/> with the specified flag key.
    /// </summary>
    /// <param name="flagKey">The feature flag key (e.g., <c>FeatureGateKeys.Scim</c>).</param>
    public FeatureGateAttribute(string flagKey)
    {
        FlagKey = flagKey;
    }

    /// <summary>The feature flag key this gate checks.</summary>
    public string FlagKey { get; }

    /// <inheritdoc />
    public async Task OnActionExecutionAsync(ActionExecutingContext context, ActionExecutionDelegate next)
    {
        IFeatureFlagService? flagService = context.HttpContext.RequestServices.GetService<IFeatureFlagService>();
        ITenantProvider? tenantProvider = context.HttpContext.RequestServices.GetService<ITenantProvider>();

        // Fail-secure: if services are unavailable, treat the feature as disabled.
        if (flagService is null || tenantProvider is null)
        {
            context.Result = new NotFoundResult();
            return;
        }

        CancellationToken ct = context.HttpContext.RequestAborted;

        // Step 1: Check the global flag (TenantId = null).
        FeatureFlag? globalFlag = await flagService.GetAsync(FlagKey, ct);

        if (globalFlag is null)
        {
            // No flag registered → default-open.
            await next();
            return;
        }

        if (!globalFlag.IsEnabled)
        {
            // Global kill switch — disabled regardless of tenant.
            context.Result = new NotFoundResult();
            return;
        }

        // Step 2: Global flag is enabled. Check tenant override.
        Guid? tenantId = tenantProvider.GetCurrentTenantId();
        if (tenantId.HasValue)
        {
            bool enabled = await flagService.IsEnabledAsync(FlagKey, tenantId, ct);
            if (!enabled)
            {
                // Tenant-scoped override disables this feature.
                context.Result = new NotFoundResult();
                return;
            }
        }

        await next();
    }
}
