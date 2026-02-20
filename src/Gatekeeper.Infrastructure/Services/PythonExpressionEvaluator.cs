using Gatekeeper.Core.Constants;
using Gatekeeper.Core.Interfaces;
using Gatekeeper.Core.Models.Dtos;

namespace Gatekeeper.Infrastructure.Services;

/// <summary>
/// Evaluates policy expressions written in Python by delegating to <see cref="PythonScriptEngine"/>.
/// Registered as an <see cref="IExpressionEvaluator"/> for the <see cref="ExpressionLanguage.Python"/> language.
/// </summary>
public sealed class PythonExpressionEvaluator : IExpressionEvaluator
{
    private readonly PythonScriptEngine _engine;

    /// <summary>
    /// Initializes a new instance of the <see cref="PythonExpressionEvaluator"/> class.
    /// </summary>
    public PythonExpressionEvaluator(PythonScriptEngine engine) => _engine = engine;

    /// <inheritdoc />
    public ExpressionLanguage Language => ExpressionLanguage.Python;

    /// <inheritdoc />
    public async Task<ExpressionResult> EvaluateAsync(string expression, ExpressionContext context, CancellationToken ct)
    {
        var scriptContext = new ScriptContext(
            User: context.Subject,
            Client: context.Resource,
            Scopes: null,
            Environment: context.Environment,
            Parameters: context.CustomVariables?.ToDictionary(kv => kv.Key, kv => kv.Value?.ToString() ?? "")
        );

        var result = await _engine.ExecuteAsync(expression, scriptContext, 5000, 16, ct);
        return new ExpressionResult(result.Success, result.Output, result.Error);
    }

    /// <inheritdoc />
    public bool CanEvaluate(string expression) => _engine.ValidateSyntax(expression).IsValid;
}
