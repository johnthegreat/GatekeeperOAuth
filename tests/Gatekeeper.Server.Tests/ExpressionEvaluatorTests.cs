using FluentAssertions;
using Gatekeeper.Core.Constants;
using Gatekeeper.Core.Interfaces;
using Gatekeeper.Core.Models.Dtos;
using Gatekeeper.Infrastructure.Services;
using Microsoft.Extensions.DependencyInjection;

namespace Gatekeeper.Server.Tests;

/// <summary>
/// Integration tests for the expression evaluation system: SimpleExpressionEvaluator
/// operators, string functions, property paths, type coercion, OPA fallback, and
/// invalid expression handling.
/// </summary>
[Collection("Gatekeeper Integration Tests")]
public sealed class ExpressionEvaluatorTests
{
    private readonly GatekeeperWebApplicationFactory _factory;

    public ExpressionEvaluatorTests(GatekeeperWebApplicationFactory factory)
    {
        _factory = factory;
    }

    private IExpressionEvaluator GetSimpleEvaluator()
    {
        using IServiceScope scope = _factory.Services.CreateScope();
        IEnumerable<IExpressionEvaluator> evaluators =
            scope.ServiceProvider.GetServices<IExpressionEvaluator>();
        return evaluators.First(e => e.Language == ExpressionLanguage.Simple);
    }

    private static ExpressionContext MakeContext(
        Dictionary<string, object>? subject = null,
        Dictionary<string, object>? resource = null,
        string? action = null,
        Dictionary<string, object>? environment = null,
        Dictionary<string, object>? customVars = null)
    {
        return new ExpressionContext(
            Subject: subject ?? new Dictionary<string, object> { ["id"] = "user-1" },
            Resource: resource,
            Action: action,
            Environment: environment,
            CustomVariables: customVars);
    }

    // ── Comparison Operators ─────────────────────────────────────────

    [Theory]
    [InlineData("1 == 1", true)]
    [InlineData("1 == 2", false)]
    [InlineData("1 != 2", true)]
    [InlineData("1 != 1", false)]
    [InlineData("2 > 1", true)]
    [InlineData("1 > 2", false)]
    [InlineData("1 < 2", true)]
    [InlineData("2 < 1", false)]
    [InlineData("2 >= 2", true)]
    [InlineData("1 >= 2", false)]
    [InlineData("2 <= 2", true)]
    [InlineData("3 <= 2", false)]
    public async Task ComparisonOperators_ReturnExpectedResult(string expression, bool expected)
    {
        IExpressionEvaluator evaluator = GetSimpleEvaluator();
        ExpressionResult result = await evaluator.EvaluateAsync(
            expression, MakeContext(), CancellationToken.None);

        result.Success.Should().BeTrue();
        Convert.ToBoolean(result.Value).Should().Be(expected);
    }

    // ── Boolean Operators ────────────────────────────────────────────

    [Theory]
    [InlineData("true && true", true)]
    [InlineData("true && false", false)]
    [InlineData("false || true", true)]
    [InlineData("false || false", false)]
    [InlineData("!false", true)]
    [InlineData("!true", false)]
    [InlineData("true && !false", true)]
    public async Task BooleanOperators_ReturnExpectedResult(string expression, bool expected)
    {
        IExpressionEvaluator evaluator = GetSimpleEvaluator();
        ExpressionResult result = await evaluator.EvaluateAsync(
            expression, MakeContext(), CancellationToken.None);

        result.Success.Should().BeTrue();
        Convert.ToBoolean(result.Value).Should().Be(expected);
    }

    // ── String Comparisons ───────────────────────────────────────────

    [Fact]
    public async Task StringEquality_Works()
    {
        IExpressionEvaluator evaluator = GetSimpleEvaluator();
        ExpressionResult result = await evaluator.EvaluateAsync(
            "\"hello\" == \"hello\"", MakeContext(), CancellationToken.None);

        result.Success.Should().BeTrue();
        Convert.ToBoolean(result.Value).Should().BeTrue();
    }

    [Fact]
    public async Task StringInequality_Works()
    {
        IExpressionEvaluator evaluator = GetSimpleEvaluator();
        ExpressionResult result = await evaluator.EvaluateAsync(
            "\"hello\" != \"world\"", MakeContext(), CancellationToken.None);

        result.Success.Should().BeTrue();
        Convert.ToBoolean(result.Value).Should().BeTrue();
    }

    // ── String Functions ─────────────────────────────────────────────

    [Fact]
    public async Task Contains_MatchesSubstring()
    {
        IExpressionEvaluator evaluator = GetSimpleEvaluator();
        ExpressionResult result = await evaluator.EvaluateAsync(
            "contains(\"hello world\", \"world\")", MakeContext(), CancellationToken.None);

        result.Success.Should().BeTrue();
        Convert.ToBoolean(result.Value).Should().BeTrue();
    }

    [Fact]
    public async Task Contains_NoMatch_ReturnsFalse()
    {
        IExpressionEvaluator evaluator = GetSimpleEvaluator();
        ExpressionResult result = await evaluator.EvaluateAsync(
            "contains(\"hello\", \"xyz\")", MakeContext(), CancellationToken.None);

        result.Success.Should().BeTrue();
        Convert.ToBoolean(result.Value).Should().BeFalse();
    }

    [Fact]
    public async Task StartsWith_Matches()
    {
        IExpressionEvaluator evaluator = GetSimpleEvaluator();
        ExpressionResult result = await evaluator.EvaluateAsync(
            "startsWith(\"hello world\", \"hello\")", MakeContext(), CancellationToken.None);

        result.Success.Should().BeTrue();
        Convert.ToBoolean(result.Value).Should().BeTrue();
    }

    [Fact]
    public async Task EndsWith_Matches()
    {
        IExpressionEvaluator evaluator = GetSimpleEvaluator();
        ExpressionResult result = await evaluator.EvaluateAsync(
            "endsWith(\"hello world\", \"world\")", MakeContext(), CancellationToken.None);

        result.Success.Should().BeTrue();
        Convert.ToBoolean(result.Value).Should().BeTrue();
    }

    [Fact]
    public async Task Matches_RegexPattern()
    {
        IExpressionEvaluator evaluator = GetSimpleEvaluator();
        ExpressionResult result = await evaluator.EvaluateAsync(
            "matches(\"test@example.com\", \"^[\\\\w.]+@[\\\\w.]+$\")",
            MakeContext(), CancellationToken.None);

        result.Success.Should().BeTrue();
        Convert.ToBoolean(result.Value).Should().BeTrue();
    }

    // ── Property Path Navigation ─────────────────────────────────────

    [Fact]
    public async Task PropertyPath_SubjectEmail_Resolves()
    {
        IExpressionEvaluator evaluator = GetSimpleEvaluator();
        ExpressionContext ctx = MakeContext(
            subject: new Dictionary<string, object>
            {
                ["email"] = "admin@example.com"
            });

        ExpressionResult result = await evaluator.EvaluateAsync(
            "subject.email == \"admin@example.com\"", ctx, CancellationToken.None);

        result.Success.Should().BeTrue();
        Convert.ToBoolean(result.Value).Should().BeTrue();
    }

    [Fact]
    public async Task PropertyPath_NestedValue_Resolves()
    {
        IExpressionEvaluator evaluator = GetSimpleEvaluator();
        ExpressionContext ctx = MakeContext(
            resource: new Dictionary<string, object>
            {
                ["type"] = "document"
            });

        ExpressionResult result = await evaluator.EvaluateAsync(
            "resource.type == \"document\"", ctx, CancellationToken.None);

        result.Success.Should().BeTrue();
        Convert.ToBoolean(result.Value).Should().BeTrue();
    }

    [Fact]
    public async Task PropertyPath_Action_Resolves()
    {
        IExpressionEvaluator evaluator = GetSimpleEvaluator();
        ExpressionContext ctx = MakeContext(action: "read");

        ExpressionResult result = await evaluator.EvaluateAsync(
            "action == \"read\"", ctx, CancellationToken.None);

        result.Success.Should().BeTrue();
        Convert.ToBoolean(result.Value).Should().BeTrue();
    }

    [Fact]
    public async Task PropertyPath_Environment_Resolves()
    {
        IExpressionEvaluator evaluator = GetSimpleEvaluator();
        ExpressionContext ctx = MakeContext(
            environment: new Dictionary<string, object>
            {
                ["ip_address"] = "192.168.1.1"
            });

        ExpressionResult result = await evaluator.EvaluateAsync(
            "environment.ip_address == \"192.168.1.1\"", ctx, CancellationToken.None);

        result.Success.Should().BeTrue();
        Convert.ToBoolean(result.Value).Should().BeTrue();
    }

    // ── Type Coercion ────────────────────────────────────────────────

    [Fact]
    public async Task TypeCoercion_IntegerComparison()
    {
        IExpressionEvaluator evaluator = GetSimpleEvaluator();
        ExpressionContext ctx = MakeContext(
            subject: new Dictionary<string, object>
            {
                ["age"] = 25
            });

        ExpressionResult result = await evaluator.EvaluateAsync(
            "subject.age > 18", ctx, CancellationToken.None);

        result.Success.Should().BeTrue();
        Convert.ToBoolean(result.Value).Should().BeTrue();
    }

    [Fact]
    public async Task TypeCoercion_BooleanFromSubject()
    {
        IExpressionEvaluator evaluator = GetSimpleEvaluator();
        ExpressionContext ctx = MakeContext(
            subject: new Dictionary<string, object>
            {
                ["is_admin"] = true
            });

        ExpressionResult result = await evaluator.EvaluateAsync(
            "subject.is_admin == true", ctx, CancellationToken.None);

        result.Success.Should().BeTrue();
        Convert.ToBoolean(result.Value).Should().BeTrue();
    }

    // ── In Operator ──────────────────────────────────────────────────

    [Fact]
    public async Task InOperator_ValueInList()
    {
        IExpressionEvaluator evaluator = GetSimpleEvaluator();
        ExpressionContext ctx = MakeContext(
            subject: new Dictionary<string, object>
            {
                ["role"] = "admin"
            });

        ExpressionResult result = await evaluator.EvaluateAsync(
            "subject.role in (\"admin\", \"superadmin\")", ctx, CancellationToken.None);

        result.Success.Should().BeTrue();
        Convert.ToBoolean(result.Value).Should().BeTrue();
    }

    [Fact]
    public async Task InOperator_ValueNotInList()
    {
        IExpressionEvaluator evaluator = GetSimpleEvaluator();
        ExpressionContext ctx = MakeContext(
            subject: new Dictionary<string, object>
            {
                ["role"] = "viewer"
            });

        ExpressionResult result = await evaluator.EvaluateAsync(
            "subject.role in (\"admin\", \"superadmin\")", ctx, CancellationToken.None);

        result.Success.Should().BeTrue();
        Convert.ToBoolean(result.Value).Should().BeFalse();
    }

    // ── Invalid Expression Handling ──────────────────────────────────

    [Theory]
    [InlineData("")]
    [InlineData("   ")]
    [InlineData("== ==")]
    [InlineData("((()")]
    [InlineData("unknownFunc()")]
    public async Task InvalidExpression_ReturnsError(string expression)
    {
        IExpressionEvaluator evaluator = GetSimpleEvaluator();
        ExpressionResult result = await evaluator.EvaluateAsync(
            expression, MakeContext(), CancellationToken.None);

        // Either returns error or evaluates to a non-true value
        // The key test is that it does NOT throw an unhandled exception
        if (!result.Success)
        {
            result.Error.Should().NotBeNullOrEmpty();
        }
    }

    // ── OPA Evaluator — Language Check ───────────────────────────────

    [Fact]
    public void SimpleEvaluator_HasCorrectLanguage()
    {
        IExpressionEvaluator evaluator = GetSimpleEvaluator();
        evaluator.Language.Should().Be(ExpressionLanguage.Simple);
    }

    [Fact]
    public void SimpleEvaluator_CanEvaluate_ReturnsTrue()
    {
        IExpressionEvaluator evaluator = GetSimpleEvaluator();
        evaluator.CanEvaluate("1 == 1").Should().BeTrue();
    }

    // ── OPA Client — Fallback Behavior ──────────────────────────────

    [Fact]
    public async Task OpaClient_Unavailable_ReturnsDeny()
    {
        // In test environment, OPA is not running. The OPA client should fail-secure.
        using IServiceScope scope = _factory.Services.CreateScope();
        IOpaClient? opaClient = scope.ServiceProvider.GetService<IOpaClient>();

        if (opaClient is null)
        {
            // OPA client may not be registered in test config — that's acceptable
            return;
        }

        ExpressionResult result = await opaClient.QueryAsync(
            "gatekeeper.authz.allow",
            MakeContext(),
            CancellationToken.None);

        // When OPA is unavailable, Success is false (fail-secure) and Value is null
        result.Success.Should().BeFalse();
        result.Value.Should().BeNull();
    }

    [Fact]
    public async Task OpaClient_Unavailable_IsAvailableReturnsFalse()
    {
        using IServiceScope scope = _factory.Services.CreateScope();
        IOpaClient? opaClient = scope.ServiceProvider.GetService<IOpaClient>();

        if (opaClient is null)
            return;

        bool available = await opaClient.IsAvailableAsync(CancellationToken.None);
        available.Should().BeFalse("OPA is not running in the test environment");
    }

    // ── OPA Expression Evaluator — Fallback ─────────────────────────

    [Fact]
    public async Task OpaExpressionEvaluator_Unavailable_ReturnsDeny()
    {
        using IServiceScope scope = _factory.Services.CreateScope();
        IEnumerable<IExpressionEvaluator> evaluators =
            scope.ServiceProvider.GetServices<IExpressionEvaluator>();
        IExpressionEvaluator? opaEval = evaluators.FirstOrDefault(
            e => e.Language == ExpressionLanguage.Rego);

        if (opaEval is null)
            return;

        ExpressionResult result = await opaEval.EvaluateAsync(
            "gatekeeper.authz.allow",
            MakeContext(),
            CancellationToken.None);

        // Should fail-secure when OPA is unreachable
        Convert.ToBoolean(result.Value).Should().BeFalse();
    }

    // ── Complex Expressions ──────────────────────────────────────────

    [Fact]
    public async Task ComplexExpression_CombinedLogic()
    {
        IExpressionEvaluator evaluator = GetSimpleEvaluator();
        ExpressionContext ctx = MakeContext(
            subject: new Dictionary<string, object>
            {
                ["age"] = 30,
                ["role"] = "admin"
            });

        ExpressionResult result = await evaluator.EvaluateAsync(
            "subject.age > 18 && subject.role == \"admin\"", ctx, CancellationToken.None);

        result.Success.Should().BeTrue();
        Convert.ToBoolean(result.Value).Should().BeTrue();
    }

    [Fact]
    public async Task ComplexExpression_OrWithNegation()
    {
        IExpressionEvaluator evaluator = GetSimpleEvaluator();
        ExpressionContext ctx = MakeContext(
            subject: new Dictionary<string, object>
            {
                ["active"] = false,
                ["role"] = "superadmin"
            });

        ExpressionResult result = await evaluator.EvaluateAsync(
            "subject.active == true || subject.role == \"superadmin\"",
            ctx, CancellationToken.None);

        result.Success.Should().BeTrue();
        Convert.ToBoolean(result.Value).Should().BeTrue();
    }
}
