using System.Text.Json;
using Gatekeeper.Core.Interfaces;
using Gatekeeper.Core.Models.Dtos;
using Microsoft.Extensions.Logging;

namespace Gatekeeper.Infrastructure.Services;

/// <summary>
/// Evaluates JSON-based rule definitions against a context dictionary.
/// Supports conditions with operators: equals, not_equals, greater_than,
/// less_than, contains, in, exists. Conditions within a rule use AND logic.
/// </summary>
public sealed class JsonRulesEngine : IRulesEngine
{
    private readonly ILogger<JsonRulesEngine> _logger;

    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        PropertyNameCaseInsensitive = true
    };

    /// <summary>
    /// Initializes a new instance of <see cref="JsonRulesEngine"/>.
    /// </summary>
    public JsonRulesEngine(ILogger<JsonRulesEngine> logger)
    {
        _logger = logger;
    }

    /// <inheritdoc />
    public Task<RuleEvaluationResult> EvaluateAsync(
        string ruleDefinitionJson,
        IDictionary<string, object> context,
        CancellationToken ct)
    {
        try
        {
            using JsonDocument doc = JsonDocument.Parse(ruleDefinitionJson);
            JsonElement root = doc.RootElement;

            string? ruleName = root.TryGetProperty("name", out JsonElement nameElement)
                ? nameElement.GetString()
                : null;

            string? action = root.TryGetProperty("action", out JsonElement actionElement)
                ? actionElement.GetString()
                : null;

            if (!root.TryGetProperty("conditions", out JsonElement conditionsElement) ||
                conditionsElement.ValueKind != JsonValueKind.Array)
            {
                return Task.FromResult(new RuleEvaluationResult(
                    Matched: false,
                    RuleName: ruleName,
                    Action: action,
                    Reasons: ["Rule has no valid conditions array."]));
            }

            List<string> matchReasons = [];
            List<string> failReasons = [];

            foreach (JsonElement condition in conditionsElement.EnumerateArray())
            {
                string? field = condition.TryGetProperty("field", out JsonElement fieldElement)
                    ? fieldElement.GetString()
                    : null;

                string? op = condition.TryGetProperty("operator", out JsonElement opElement)
                    ? opElement.GetString()
                    : null;

                if (string.IsNullOrEmpty(field) || string.IsNullOrEmpty(op))
                {
                    failReasons.Add("Condition missing required 'field' or 'operator' property.");
                    continue;
                }

                // The "exists" operator does not require a "value" property
                if (op == "exists")
                {
                    if (context.ContainsKey(field))
                    {
                        matchReasons.Add($"Field '{field}' exists.");
                    }
                    else
                    {
                        failReasons.Add($"Field '{field}' does not exist.");
                    }
                    continue;
                }

                // For all other operators, get value from condition and context
                JsonElement? conditionValue = condition.TryGetProperty("value", out JsonElement valueElement)
                    ? valueElement
                    : null;

                if (!context.TryGetValue(field, out object? contextValue))
                {
                    failReasons.Add($"Field '{field}' not found in context.");
                    continue;
                }

                bool conditionMatched = EvaluateCondition(op, contextValue, conditionValue, field);

                if (conditionMatched)
                {
                    matchReasons.Add($"Condition '{field}' {op} matched.");
                }
                else
                {
                    failReasons.Add($"Condition '{field}' {op} did not match.");
                }
            }

            // AND logic: all conditions must match (no fail reasons)
            bool allMatched = failReasons.Count == 0 && matchReasons.Count > 0;

            return Task.FromResult(new RuleEvaluationResult(
                Matched: allMatched,
                RuleName: ruleName,
                Action: allMatched ? action : null,
                Reasons: allMatched ? matchReasons : failReasons));
        }
        catch (JsonException ex)
        {
            _logger.LogWarning(ex, "Failed to parse rule definition JSON");
            return Task.FromResult(new RuleEvaluationResult(
                Matched: false,
                RuleName: null,
                Action: null,
                Reasons: [$"Failed to parse rule definition: {ex.Message}"]));
        }
    }

    /// <inheritdoc />
    public async Task<List<RuleEvaluationResult>> EvaluateAllAsync(
        IEnumerable<string> ruleDefinitions,
        IDictionary<string, object> context,
        CancellationToken ct)
    {
        List<RuleEvaluationResult> results = [];
        foreach (string ruleDefinition in ruleDefinitions)
        {
            RuleEvaluationResult result = await EvaluateAsync(ruleDefinition, context, ct);
            results.Add(result);
        }
        return results;
    }

    /// <summary>
    /// Evaluates a single condition operator against a context value and condition value.
    /// </summary>
    private static bool EvaluateCondition(
        string op,
        object? contextValue,
        JsonElement? conditionValue,
        string field)
    {
        string contextStr = ConvertToString(contextValue);

        return op switch
        {
            "equals" => StringEquals(contextStr, conditionValue),
            "not_equals" => !StringEquals(contextStr, conditionValue),
            "greater_than" => CompareNumeric(contextValue, conditionValue) > 0,
            "less_than" => CompareNumeric(contextValue, conditionValue) < 0,
            "contains" => contextStr.Contains(
                conditionValue?.GetString() ?? string.Empty, StringComparison.OrdinalIgnoreCase),
            "in" => EvaluateIn(contextStr, conditionValue),
            _ => false
        };
    }

    private static bool StringEquals(string contextStr, JsonElement? conditionValue)
    {
        if (conditionValue is null) return false;

        string conditionStr = conditionValue.Value.ValueKind switch
        {
            JsonValueKind.String => conditionValue.Value.GetString() ?? string.Empty,
            JsonValueKind.Number => conditionValue.Value.GetRawText(),
            JsonValueKind.True => "true",
            JsonValueKind.False => "false",
            _ => conditionValue.Value.GetRawText()
        };

        return string.Equals(contextStr, conditionStr, StringComparison.OrdinalIgnoreCase);
    }

    private static int CompareNumeric(object? contextValue, JsonElement? conditionValue)
    {
        double contextNum = ConvertToDouble(contextValue);
        double conditionNum = conditionValue.HasValue && conditionValue.Value.TryGetDouble(out double d)
            ? d
            : 0;

        return contextNum.CompareTo(conditionNum);
    }

    private static bool EvaluateIn(string contextStr, JsonElement? conditionValue)
    {
        if (conditionValue is null || conditionValue.Value.ValueKind != JsonValueKind.Array)
            return false;

        foreach (JsonElement item in conditionValue.Value.EnumerateArray())
        {
            string itemStr = item.ValueKind switch
            {
                JsonValueKind.String => item.GetString() ?? string.Empty,
                JsonValueKind.Number => item.GetRawText(),
                JsonValueKind.True => "true",
                JsonValueKind.False => "false",
                _ => item.GetRawText()
            };

            if (string.Equals(contextStr, itemStr, StringComparison.OrdinalIgnoreCase))
                return true;
        }

        return false;
    }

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

    private static double ConvertToDouble(object? value)
    {
        if (value is null) return 0;
        if (value is JsonElement jsonElement && jsonElement.TryGetDouble(out double d)) return d;
        if (value is int i) return i;
        if (value is long l) return l;
        if (value is float f) return f;
        if (value is double dv) return dv;
        if (value is decimal dec) return (double)dec;
        if (double.TryParse(value.ToString(), out double parsed)) return parsed;
        return 0;
    }
}
