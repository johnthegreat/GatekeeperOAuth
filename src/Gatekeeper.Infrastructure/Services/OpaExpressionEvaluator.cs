using Gatekeeper.Core.Constants;
using Gatekeeper.Core.Interfaces;
using Gatekeeper.Core.Models.Dtos;
using Gatekeeper.Infrastructure.Configuration;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

namespace Gatekeeper.Infrastructure.Services;

/// <summary>
/// Expression evaluator that delegates to an Open Policy Agent (OPA) instance
/// for evaluating Rego policy expressions. Implements <see cref="IExpressionEvaluator"/>
/// with <see cref="ExpressionLanguage.Rego"/> so the expression engine automatically
/// routes Rego expressions to this evaluator.
/// </summary>
/// <remarks>
/// The <paramref name="expression"/> parameter is interpreted as the OPA policy path
/// (e.g., <c>"gatekeeper.authz.allow"</c> or <c>"authz/allow"</c>). If the expression
/// is empty or whitespace, the default policy path from <see cref="OpaOptions"/> is used.
/// </remarks>
public sealed class OpaExpressionEvaluator : IExpressionEvaluator
{
    private readonly IOpaClient _opaClient;
    private readonly OpaOptions _options;
    private readonly ILogger<OpaExpressionEvaluator> _logger;

    /// <summary>
    /// Initializes a new instance of the <see cref="OpaExpressionEvaluator"/> class.
    /// </summary>
    /// <param name="opaClient">The OPA client for policy evaluation.</param>
    /// <param name="options">OPA configuration options.</param>
    /// <param name="logger">The logger instance for structured logging.</param>
    public OpaExpressionEvaluator(
        IOpaClient opaClient,
        IOptions<OpaOptions> options,
        ILogger<OpaExpressionEvaluator> logger)
    {
        _opaClient = opaClient;
        _options = options.Value;
        _logger = logger;
    }

    /// <inheritdoc />
    public ExpressionLanguage Language => ExpressionLanguage.Rego;

    /// <inheritdoc />
    /// <remarks>
    /// Performs a basic syntax check on the expression string. For Rego expressions,
    /// the expression is treated as a policy path and must be a non-empty string
    /// containing only alphanumeric characters, dots, slashes, and underscores.
    /// Full Rego syntax validation is deferred to the OPA server at evaluation time.
    /// </remarks>
    public bool CanEvaluate(string expression)
    {
        if (string.IsNullOrWhiteSpace(expression))
        {
            // Empty expression means "use default policy path", which is valid.
            return true;
        }

        // Validate that the expression looks like a valid OPA policy path.
        // Policy paths consist of dot-separated or slash-separated segments
        // containing alphanumeric characters and underscores.
        foreach (char c in expression)
        {
            if (!char.IsLetterOrDigit(c) && c != '.' && c != '/' && c != '_' && c != '-')
            {
                return false;
            }
        }

        return true;
    }

    /// <inheritdoc />
    /// <remarks>
    /// Maps the <paramref name="expression"/> to an OPA policy path and delegates
    /// evaluation to the <see cref="IOpaClient"/>. The <see cref="ExpressionContext"/>
    /// is passed as the OPA input document, providing subject, resource, action,
    /// environment, and custom variables for the Rego policy to evaluate.
    /// </remarks>
    public async Task<ExpressionResult> EvaluateAsync(
        string expression,
        ExpressionContext context,
        CancellationToken ct)
    {
        // Determine the policy path: use the expression if provided, otherwise the default.
        string policyPath = string.IsNullOrWhiteSpace(expression)
            ? _options.DefaultPolicyPath
            : expression;

        _logger.LogDebug(
            "Evaluating Rego expression via OPA at policy path {PolicyPath}",
            policyPath);

        try
        {
            ExpressionResult result = await _opaClient.QueryAsync(policyPath, context, ct);

            if (!result.Success)
            {
                _logger.LogWarning(
                    "OPA evaluation failed for policy {PolicyPath}: {Error}",
                    policyPath, result.Error);
            }
            else
            {
                _logger.LogDebug(
                    "OPA evaluation succeeded for policy {PolicyPath}, result: {Value}",
                    policyPath, result.Value);
            }

            return result;
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            _logger.LogError(
                ex,
                "Unexpected error during OPA evaluation for policy {PolicyPath}",
                policyPath);

            // Fail-secure: return a deny result on any unexpected error.
            return new ExpressionResult(false, null, $"OPA evaluation error: {ex.Message}");
        }
    }
}
