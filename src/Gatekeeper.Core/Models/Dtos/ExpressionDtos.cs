using System.Text.Json.Serialization;

namespace Gatekeeper.Core.Models.Dtos;

/// <summary>
/// The evaluation context passed to an expression evaluator.
/// Provides the Subject, Resource, Action, and Environment variables
/// that an expression may reference.
/// </summary>
/// <param name="Subject">
/// Attributes of the principal being evaluated (user ID, roles, groups, email, etc.).
/// </param>
/// <param name="Resource">
/// Attributes of the resource being accessed (client ID, scopes, API endpoint, etc.).
/// Null when the expression is not resource-scoped.
/// </param>
/// <param name="Action">
/// The action being performed (e.g., <c>"token.issue"</c>, <c>"login"</c>, <c>"consent"</c>).
/// </param>
/// <param name="Environment">
/// Ambient context such as IP address, time-of-day, device posture, and risk score.
/// </param>
/// <param name="CustomVariables">
/// Additional caller-supplied key-value pairs injected into the expression scope.
/// </param>
public sealed record ExpressionContext(
    Dictionary<string, object> Subject,
    Dictionary<string, object>? Resource,
    string? Action,
    Dictionary<string, object>? Environment,
    Dictionary<string, object>? CustomVariables
);

/// <summary>
/// The result of evaluating an expression against an <see cref="ExpressionContext"/>.
/// </summary>
/// <param name="Success">
/// <c>true</c> if the expression was evaluated without error; <c>false</c> on any evaluation failure.
/// </param>
/// <param name="Value">
/// The value produced by the expression (e.g., <c>true</c>/<c>false</c> for policy conditions,
/// or a structured object for enrichment expressions). May be null.
/// </param>
/// <param name="Error">
/// Human-readable error message when <paramref name="Success"/> is <c>false</c>.
/// </param>
public sealed record ExpressionResult(
    bool Success,
    object? Value,
    string? Error
);
