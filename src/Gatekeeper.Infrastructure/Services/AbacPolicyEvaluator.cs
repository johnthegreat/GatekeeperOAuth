using System.Text.Json;
using Gatekeeper.Core.Constants;
using Gatekeeper.Core.Events;
using Gatekeeper.Core.Interfaces;
using Gatekeeper.Core.Models;
using Gatekeeper.Core.Models.Dtos;
using Microsoft.Extensions.Caching.Memory;
using Microsoft.Extensions.Logging;

namespace Gatekeeper.Infrastructure.Services;

/// <summary>
/// Attribute-Based Access Control (ABAC) policy evaluator.
/// Evaluates policy rules against subject, resource, action, and environment attributes.
/// Supports combining algorithms: DenyOverrides, AllowOverrides, FirstApplicable.
/// </summary>
public sealed class AbacPolicyEvaluator : IPolicyEvaluator
{
    private const string CacheKeyPrefix = "policy_sets:tenant:";
    private const int DefaultCacheTtlMinutes = 5;

    private readonly IPolicyStore _policyStore;
    private readonly ITenantProvider _tenantProvider;
    private readonly IEventPublisher _eventPublisher;
    private readonly IMemoryCache _cache;
    private readonly ILogger<AbacPolicyEvaluator> _logger;
    private readonly int _cacheTtlMinutes;

    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        PropertyNameCaseInsensitive = true
    };

    /// <summary>
    /// Initializes a new instance of <see cref="AbacPolicyEvaluator"/>.
    /// </summary>
    public AbacPolicyEvaluator(
        IPolicyStore policyStore,
        ITenantProvider tenantProvider,
        IEventPublisher eventPublisher,
        IMemoryCache cache,
        ILogger<AbacPolicyEvaluator> logger,
        int cacheTtlMinutes = DefaultCacheTtlMinutes)
    {
        _policyStore = policyStore;
        _tenantProvider = tenantProvider;
        _eventPublisher = eventPublisher;
        _cache = cache;
        _logger = logger;
        _cacheTtlMinutes = cacheTtlMinutes;
    }

    /// <inheritdoc />
    /// <remarks>
    /// Legacy method: wraps the simple policy/context into a <see cref="PolicyEvaluationRequest"/>
    /// and delegates to the full ABAC evaluator.
    /// </remarks>
    public async Task<bool> EvaluateAsync(string policy, IDictionary<string, object> context, CancellationToken ct)
    {
        var request = new PolicyEvaluationRequest
        {
            SubjectAttributes = context,
            Action = policy
        };

        PolicyEvaluationResult result = await EvaluateAsync(request, ct);
        return result.Allowed;
    }

    /// <inheritdoc />
    public async Task<PolicyEvaluationResult> EvaluateAsync(PolicyEvaluationRequest request, CancellationToken ct)
    {
        Guid tenantId = _tenantProvider.GetCurrentTenantId() ?? Guid.Empty;

        IReadOnlyList<PolicySet> policySets;

        if (request.PolicySetId.HasValue)
        {
            PolicySet? specific = await GetCachedPolicySetAsync(request.PolicySetId.Value, tenantId, ct);
            policySets = specific is not null ? [specific] : [];
        }
        else
        {
            policySets = await GetCachedActivePolicySetsAsync(tenantId, ct);
        }

        if (policySets.Count == 0)
        {
            // No policies → default deny (fail-secure).
            return new PolicyEvaluationResult
            {
                Allowed = false,
                Effect = PolicyEffect.Deny.ToString(),
                Reasons = ["No active policy sets found for evaluation."]
            };
        }

        List<MatchedRule> allMatchedRules = [];
        List<string> reasons = [];
        bool overallAllowed = false;

        // Evaluate each policy set and aggregate results.
        // Multiple sets are combined with DenyOverrides across sets.
        foreach (PolicySet policySet in policySets)
        {
            PolicyEvaluationResult setResult = EvaluatePolicySet(policySet, request);
            allMatchedRules.AddRange(setResult.MatchedRules);
            reasons.AddRange(setResult.Reasons);

            // If any set explicitly denies, the overall result is deny.
            if (!setResult.Allowed && setResult.MatchedRules.Count > 0)
            {
                overallAllowed = false;
                reasons.Add($"Policy set '{policySet.Name}' denied access.");

                PolicyEvaluationResult denyResult = new()
                {
                    Allowed = false,
                    Effect = PolicyEffect.Deny.ToString(),
                    MatchedRules = allMatchedRules,
                    Reasons = reasons
                };

                await PublishEvaluationEventAsync(tenantId, request, denyResult, ct);
                return denyResult;
            }

            if (setResult.Allowed)
            {
                overallAllowed = true;
            }
        }

        string finalEffect = overallAllowed ? PolicyEffect.Allow.ToString() : PolicyEffect.Deny.ToString();

        if (!overallAllowed)
        {
            reasons.Add("No policy set explicitly allowed access.");
        }

        PolicyEvaluationResult finalResult = new()
        {
            Allowed = overallAllowed,
            Effect = finalEffect,
            MatchedRules = allMatchedRules,
            Reasons = reasons
        };

        await PublishEvaluationEventAsync(tenantId, request, finalResult, ct);

        return finalResult;
    }

    /// <summary>
    /// Evaluates a single policy set using its combining algorithm.
    /// </summary>
    private PolicyEvaluationResult EvaluatePolicySet(PolicySet policySet, PolicyEvaluationRequest request)
    {
        List<MatchedRule> matchedRules = [];
        List<string> reasons = [];

        IReadOnlyList<PolicyRule> activeRules = policySet.Rules
            .Where(r => r.IsActive)
            .OrderBy(r => r.Priority)
            .ToList();

        if (activeRules.Count == 0)
        {
            return new PolicyEvaluationResult
            {
                Allowed = false,
                Effect = PolicyEffect.Deny.ToString(),
                Reasons = [$"Policy set '{policySet.Name}' has no active rules."]
            };
        }

        return policySet.CombiningAlgorithm switch
        {
            "DenyOverrides" => EvaluateDenyOverrides(activeRules, request),
            "AllowOverrides" => EvaluateAllowOverrides(activeRules, request),
            "FirstApplicable" => EvaluateFirstApplicable(activeRules, request),
            _ => new PolicyEvaluationResult
            {
                Allowed = false,
                Effect = PolicyEffect.Deny.ToString(),
                Reasons = [$"Unknown combining algorithm '{policySet.CombiningAlgorithm}'. Defaulting to deny."]
            }
        };
    }

    /// <summary>
    /// DenyOverrides: If any matching rule denies, the result is deny.
    /// If no deny and at least one allow, the result is allow.
    /// </summary>
    private PolicyEvaluationResult EvaluateDenyOverrides(
        IReadOnlyList<PolicyRule> rules, PolicyEvaluationRequest request)
    {
        List<MatchedRule> matched = [];
        List<string> reasons = [];
        bool hasAllow = false;

        foreach (PolicyRule rule in rules)
        {
            if (!EvaluateConditions(rule, request))
                continue;

            matched.Add(new MatchedRule
            {
                RuleId = rule.Id,
                RuleName = rule.Name,
                Effect = rule.Effect.ToString()
            });

            if (rule.Effect == PolicyEffect.Deny)
            {
                reasons.Add($"Rule '{rule.Name}' denied access (DenyOverrides).");
                return new PolicyEvaluationResult
                {
                    Allowed = false,
                    Effect = PolicyEffect.Deny.ToString(),
                    MatchedRules = matched,
                    Reasons = reasons
                };
            }

            if (rule.Effect == PolicyEffect.Allow)
            {
                hasAllow = true;
                reasons.Add($"Rule '{rule.Name}' allows access.");
            }
        }

        return new PolicyEvaluationResult
        {
            Allowed = hasAllow,
            Effect = hasAllow ? PolicyEffect.Allow.ToString() : PolicyEffect.Deny.ToString(),
            MatchedRules = matched,
            Reasons = hasAllow ? reasons : ["No matching allow rule found (DenyOverrides)."]
        };
    }

    /// <summary>
    /// AllowOverrides: If any matching rule allows, the result is allow.
    /// </summary>
    private PolicyEvaluationResult EvaluateAllowOverrides(
        IReadOnlyList<PolicyRule> rules, PolicyEvaluationRequest request)
    {
        List<MatchedRule> matched = [];
        List<string> reasons = [];
        bool hasDeny = false;

        foreach (PolicyRule rule in rules)
        {
            if (!EvaluateConditions(rule, request))
                continue;

            matched.Add(new MatchedRule
            {
                RuleId = rule.Id,
                RuleName = rule.Name,
                Effect = rule.Effect.ToString()
            });

            if (rule.Effect == PolicyEffect.Allow)
            {
                reasons.Add($"Rule '{rule.Name}' allows access (AllowOverrides).");
                return new PolicyEvaluationResult
                {
                    Allowed = true,
                    Effect = PolicyEffect.Allow.ToString(),
                    MatchedRules = matched,
                    Reasons = reasons
                };
            }

            if (rule.Effect == PolicyEffect.Deny)
            {
                hasDeny = true;
                reasons.Add($"Rule '{rule.Name}' denies access.");
            }
        }

        return new PolicyEvaluationResult
        {
            Allowed = false,
            Effect = PolicyEffect.Deny.ToString(),
            MatchedRules = matched,
            Reasons = hasDeny ? reasons : ["No matching allow rule found (AllowOverrides)."]
        };
    }

    /// <summary>
    /// FirstApplicable: The first matching rule determines the result.
    /// </summary>
    private PolicyEvaluationResult EvaluateFirstApplicable(
        IReadOnlyList<PolicyRule> rules, PolicyEvaluationRequest request)
    {
        foreach (PolicyRule rule in rules)
        {
            if (!EvaluateConditions(rule, request))
                continue;

            bool allowed = rule.Effect == PolicyEffect.Allow;
            return new PolicyEvaluationResult
            {
                Allowed = allowed,
                Effect = rule.Effect.ToString(),
                MatchedRules =
                [
                    new MatchedRule
                    {
                        RuleId = rule.Id,
                        RuleName = rule.Name,
                        Effect = rule.Effect.ToString()
                    }
                ],
                Reasons = [$"First applicable rule '{rule.Name}' {(allowed ? "allows" : "denies")} access."]
            };
        }

        return new PolicyEvaluationResult
        {
            Allowed = false,
            Effect = PolicyEffect.Deny.ToString(),
            Reasons = ["No applicable rule found (FirstApplicable). Defaulting to deny."]
        };
    }

    /// <summary>
    /// Evaluates all conditions in a rule against the request attributes.
    /// All conditions must match (AND logic) for the rule to be applicable.
    /// </summary>
    private bool EvaluateConditions(PolicyRule rule, PolicyEvaluationRequest request)
    {
        List<PolicyCondition>? conditions;
        try
        {
            conditions = JsonSerializer.Deserialize<List<PolicyCondition>>(rule.ConditionsJson, JsonOptions);
        }
        catch (JsonException ex)
        {
            _logger.LogWarning(ex, "Failed to deserialize conditions for rule {RuleId}. Skipping rule.", rule.Id);
            return false;
        }

        if (conditions is null || conditions.Count == 0)
        {
            // A rule with no conditions matches all requests.
            return true;
        }

        foreach (PolicyCondition condition in conditions)
        {
            object? actualValue = ResolveAttribute(condition.Attribute, request);
            if (!EvaluateCondition(condition, actualValue))
                return false;
        }

        return true;
    }

    /// <summary>
    /// Resolves an attribute path from the request context.
    /// Paths are dotted: "subject.role", "resource.type", "environment.ip", "action".
    /// </summary>
    private static object? ResolveAttribute(string attributePath, PolicyEvaluationRequest request)
    {
        if (string.Equals(attributePath, "action", StringComparison.OrdinalIgnoreCase))
            return request.Action;

        string[] parts = attributePath.Split('.', 2);
        if (parts.Length < 2)
            return null;

        string category = parts[0].ToLowerInvariant();
        string key = parts[1];

        IDictionary<string, object>? attributes = category switch
        {
            "subject" => request.SubjectAttributes,
            "resource" => request.ResourceAttributes,
            "environment" => request.EnvironmentAttributes,
            _ => null
        };

        if (attributes is null)
            return null;

        return attributes.TryGetValue(key, out object? value) ? value : null;
    }

    /// <summary>
    /// Evaluates a single condition against an actual attribute value.
    /// </summary>
    private static bool EvaluateCondition(PolicyCondition condition, object? actualValue)
    {
        string op = condition.Operator.ToLowerInvariant();
        string expectedValue = condition.Value ?? string.Empty;

        // Null-safe: the attribute was not found in the request context.
        string actualString = ConvertToString(actualValue);

        return op switch
        {
            "equals" => string.Equals(actualString, expectedValue, StringComparison.OrdinalIgnoreCase),
            "not_equals" => !string.Equals(actualString, expectedValue, StringComparison.OrdinalIgnoreCase),
            "contains" => actualString.Contains(expectedValue, StringComparison.OrdinalIgnoreCase),
            "in" => EvaluateInOperator(actualString, expectedValue),
            "greater_than" => CompareNumeric(actualString, expectedValue) > 0,
            "less_than" => CompareNumeric(actualString, expectedValue) < 0,
            "starts_with" => actualString.StartsWith(expectedValue, StringComparison.OrdinalIgnoreCase),
            "ends_with" => actualString.EndsWith(expectedValue, StringComparison.OrdinalIgnoreCase),
            _ => false
        };
    }

    /// <summary>
    /// Converts an attribute value to string for comparison.
    /// Handles JsonElement values from System.Text.Json deserialization.
    /// </summary>
    private static string ConvertToString(object? value)
    {
        if (value is null) return string.Empty;
        if (value is JsonElement jsonElement)
        {
            return jsonElement.ValueKind switch
            {
                JsonValueKind.String => jsonElement.GetString() ?? string.Empty,
                JsonValueKind.Number => jsonElement.GetRawText(),
                JsonValueKind.True => "true",
                JsonValueKind.False => "false",
                _ => jsonElement.GetRawText()
            };
        }
        return value.ToString() ?? string.Empty;
    }

    /// <summary>
    /// Evaluates the "in" operator: checks if the actual value is in a comma-separated list.
    /// </summary>
    private static bool EvaluateInOperator(string actual, string commaSeparatedValues)
    {
        string[] values = commaSeparatedValues.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
        return values.Any(v => string.Equals(v, actual, StringComparison.OrdinalIgnoreCase));
    }

    /// <summary>
    /// Compares two values numerically. Returns positive if left > right, negative if left &lt; right, 0 if equal.
    /// Falls back to string comparison if numeric parsing fails.
    /// </summary>
    private static int CompareNumeric(string left, string right)
    {
        if (double.TryParse(left, out double leftNum) && double.TryParse(right, out double rightNum))
            return leftNum.CompareTo(rightNum);

        return string.Compare(left, right, StringComparison.OrdinalIgnoreCase);
    }

    // ── Caching ──────────────────────────────────────────────────

    /// <summary>
    /// Gets active policy sets for a tenant with in-memory caching.
    /// </summary>
    private async Task<IReadOnlyList<PolicySet>> GetCachedActivePolicySetsAsync(Guid tenantId, CancellationToken ct)
    {
        string cacheKey = $"{CacheKeyPrefix}{tenantId}:active";

        if (_cache.TryGetValue(cacheKey, out IReadOnlyList<PolicySet>? cached) && cached is not null)
            return cached;

        IReadOnlyList<PolicySet> policySets = await _policyStore.GetActivePolicySetsAsync(tenantId, ct);
        _cache.Set(cacheKey, policySets, TimeSpan.FromMinutes(_cacheTtlMinutes));
        return policySets;
    }

    /// <summary>
    /// Gets a specific policy set by ID with in-memory caching.
    /// </summary>
    private async Task<PolicySet?> GetCachedPolicySetAsync(Guid policySetId, Guid tenantId, CancellationToken ct)
    {
        string cacheKey = $"{CacheKeyPrefix}{tenantId}:set:{policySetId}";

        if (_cache.TryGetValue(cacheKey, out PolicySet? cached))
            return cached;

        PolicySet? policySet = await _policyStore.GetPolicySetByIdAsync(policySetId, ct);
        if (policySet is not null)
        {
            _cache.Set(cacheKey, policySet, TimeSpan.FromMinutes(_cacheTtlMinutes));
        }
        return policySet;
    }

    /// <summary>
    /// Invalidates all cached policy sets for a tenant.
    /// Called by the PolicyController after CRUD operations.
    /// </summary>
    public void InvalidateCache(Guid tenantId)
    {
        // Remove the active sets cache entry.
        _cache.Remove($"{CacheKeyPrefix}{tenantId}:active");
        // Individual set entries will expire via TTL.
    }

    // ── Event Publishing ─────────────────────────────────────────

    /// <summary>
    /// Publishes a PolicyEvaluated domain event.
    /// </summary>
    private async Task PublishEvaluationEventAsync(
        Guid tenantId,
        PolicyEvaluationRequest request,
        PolicyEvaluationResult result,
        CancellationToken ct)
    {
        try
        {
            await _eventPublisher.PublishAsync(new DomainEvent(
                Id: Guid.NewGuid(),
                EventType: EventType.PolicyEvaluated,
                TenantId: tenantId == Guid.Empty ? null : tenantId,
                ActorType: ActorType.System,
                ActorId: null,
                TargetType: "Policy",
                TargetId: request.PolicySetId?.ToString(),
                Timestamp: DateTimeOffset.UtcNow,
                CorrelationId: null,
                Data: new Dictionary<string, object>
                {
                    ["action"] = request.Action,
                    ["allowed"] = result.Allowed,
                    ["effect"] = result.Effect,
                    ["matchedRuleCount"] = result.MatchedRules.Count
                }
            ), ct);
        }
        catch (Exception ex)
        {
            // Event publishing failure should not break policy evaluation.
            _logger.LogWarning(ex, "Failed to publish PolicyEvaluated event");
        }
    }
}

/// <summary>
/// Represents a single condition within a policy rule's ConditionsJson.
/// </summary>
internal sealed record PolicyCondition
{
    /// <summary>The attribute path to evaluate (e.g., "subject.role", "resource.type").</summary>
    public string Attribute { get; init; } = string.Empty;

    /// <summary>The comparison operator (equals, not_equals, contains, in, greater_than, less_than, starts_with, ends_with).</summary>
    public string Operator { get; init; } = string.Empty;

    /// <summary>The expected value to compare against.</summary>
    public string? Value { get; init; }
}
