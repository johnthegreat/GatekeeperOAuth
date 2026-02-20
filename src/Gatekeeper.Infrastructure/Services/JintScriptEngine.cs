using Gatekeeper.Core.Constants;
using Gatekeeper.Core.Interfaces;
using Gatekeeper.Core.Models.Dtos;
using Jint;
using Jint.Runtime;
using Microsoft.Extensions.Logging;
using System.Diagnostics;
using System.Security.Cryptography;
using System.Text;

namespace Gatekeeper.Infrastructure.Services;

/// <summary>
/// Sandboxed JavaScript script engine powered by the Jint interpreter.
/// Provides memory, statement count, recursion, and timeout limits.
/// </summary>
public sealed class JintScriptEngine : IScriptEngine
{
    private readonly ILogger<JintScriptEngine> _logger;

    /// <summary>
    /// Initializes a new instance of the <see cref="JintScriptEngine"/> class.
    /// </summary>
    public JintScriptEngine(ILogger<JintScriptEngine> logger) => _logger = logger;

    /// <inheritdoc />
    public ExpressionLanguage Language => ExpressionLanguage.JavaScript;

    /// <inheritdoc />
    public Task<ScriptExecutionResult> ExecuteAsync(
        string sourceCode, ScriptContext context,
        int maxExecutionMs, int maxMemoryMb, CancellationToken ct)
    {
        var logs = new List<string>();
        var sw = Stopwatch.StartNew();

        try
        {
            var engine = new Engine(cfg =>
            {
                cfg.TimeoutInterval(TimeSpan.FromMilliseconds(maxExecutionMs));
                cfg.MaxStatements(100_000);
                cfg.LimitMemory(maxMemoryMb * 1024L * 1024L);
                cfg.LimitRecursion(64);
                cfg.Strict();
            });

            // Inject context object
            engine.SetValue("context", new
            {
                user = context.User ?? new Dictionary<string, object>(),
                client = context.Client ?? new Dictionary<string, object>(),
                scopes = context.Scopes ?? new List<string>(),
                environment = context.Environment ?? new Dictionary<string, object>(),
                parameters = context.Parameters ?? new Dictionary<string, string>()
            });

            // Built-in helpers
            engine.SetValue("log", (Action<object>)(msg => logs.Add(msg?.ToString() ?? "null")));
            engine.SetValue("base64Encode", (Func<string, string>)(s => Convert.ToBase64String(Encoding.UTF8.GetBytes(s))));
            engine.SetValue("base64Decode", (Func<string, string>)(s => Encoding.UTF8.GetString(Convert.FromBase64String(s))));
            engine.SetValue("sha256", (Func<string, string>)(s =>
            {
                byte[] hash = SHA256.HashData(Encoding.UTF8.GetBytes(s));
                return Convert.ToHexStringLower(hash);
            }));

            // Result container
            engine.SetValue("__result", Jint.Native.JsValue.Undefined);
            engine.Execute("var __output = undefined;");

            // Execute the user code
            engine.Execute(sourceCode);

            // Try to get __output if user set it, otherwise try evaluating the last expression
            var output = engine.GetValue("__output");
            object? resultValue = null;
            if (!output.IsUndefined() && !output.IsNull())
            {
                resultValue = output.ToObject();
            }
            else
            {
                // Try evaluating sourceCode as an expression
                try
                {
                    var evalResult = engine.Evaluate(sourceCode);
                    if (!evalResult.IsUndefined())
                        resultValue = evalResult.ToObject();
                }
                catch
                {
                    // Not an expression, that's fine — the script already executed via Execute()
                }
            }

            sw.Stop();
            return Task.FromResult(new ScriptExecutionResult(true, resultValue, null, (int)sw.ElapsedMilliseconds, logs));
        }
        catch (TimeoutException)
        {
            sw.Stop();
            return Task.FromResult(new ScriptExecutionResult(false, null, $"Script execution timed out after {maxExecutionMs}ms", (int)sw.ElapsedMilliseconds, logs));
        }
        catch (MemoryLimitExceededException)
        {
            sw.Stop();
            return Task.FromResult(new ScriptExecutionResult(false, null, "Script exceeded memory limit", (int)sw.ElapsedMilliseconds, logs));
        }
        catch (StatementsCountOverflowException)
        {
            sw.Stop();
            return Task.FromResult(new ScriptExecutionResult(false, null, "Script exceeded maximum statement count", (int)sw.ElapsedMilliseconds, logs));
        }
        catch (JavaScriptException ex)
        {
            sw.Stop();
            _logger.LogWarning(ex, "JavaScript execution error");
            return Task.FromResult(new ScriptExecutionResult(false, null, ex.Message, (int)sw.ElapsedMilliseconds, logs));
        }
        catch (Exception ex)
        {
            sw.Stop();
            _logger.LogError(ex, "Unexpected error in JavaScript engine");
            return Task.FromResult(new ScriptExecutionResult(false, null, $"Internal error: {ex.Message}", (int)sw.ElapsedMilliseconds, logs));
        }
    }

    /// <inheritdoc />
    public ScriptValidationResult ValidateSyntax(string sourceCode)
    {
        try
        {
            // Create a restricted engine and execute to validate syntax.
            // Jint parses the script on Execute, so a syntax error will throw.
            var engine = new Engine(cfg =>
            {
                cfg.Strict();
                cfg.MaxStatements(1);
                cfg.TimeoutInterval(TimeSpan.FromMilliseconds(100));
            });
            engine.Execute(sourceCode);
            return new ScriptValidationResult(true, []);
        }
        catch (Acornima.ParseErrorException ex)
        {
            return new ScriptValidationResult(false, [ex.Message]);
        }
        catch (JavaScriptException ex)
        {
            // Runtime error means syntax was valid but execution failed — that's OK for syntax validation
            _ = ex;
            return new ScriptValidationResult(true, []);
        }
        catch (StatementsCountOverflowException)
        {
            // Statement limit hit means syntax was valid
            return new ScriptValidationResult(true, []);
        }
        catch (TimeoutException)
        {
            // Timeout means syntax was valid
            return new ScriptValidationResult(true, []);
        }
        catch (Exception ex)
        {
            return new ScriptValidationResult(false, [ex.Message]);
        }
    }

    /// <inheritdoc />
    public ScriptEngineCapabilities GetCapabilities() =>
        new(
            Language: "JavaScript",
            MaxExecutionMs: 30000,
            MaxMemoryMb: 64,
            BuiltInHelpers: ["log", "base64Encode", "base64Decode", "sha256"],
            BlockedApis: ["require", "import", "fetch", "XMLHttpRequest", "process", "fs"]
        );
}
