using Gatekeeper.Core.Constants;
using Gatekeeper.Core.Interfaces;
using Gatekeeper.Core.Models.Dtos;
using Microsoft.Extensions.Logging;
using System.Diagnostics;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

namespace Gatekeeper.Infrastructure.Services;

/// <summary>
/// Python script engine that executes scripts via a sandboxed Python3 subprocess.
/// Scripts run with restricted builtins (no os, sys, subprocess, importlib, open, exec, eval, compile, __import__).
/// If Python3 is not available on the host, execution returns an error.
/// </summary>
public sealed class PythonScriptEngine : IScriptEngine
{
    private readonly ILogger<PythonScriptEngine> _logger;

    /// <summary>Blocked import and function patterns scanned in user source before execution.</summary>
    private static readonly string[] BlockedPatterns =
    [
        "import os", "import sys", "import subprocess", "import importlib",
        "import shutil", "import signal", "import ctypes", "import socket", "import http",
        "__import__", "exec(", "eval(", "compile(", "open("
    ];

    /// <summary>
    /// Initializes a new instance of the <see cref="PythonScriptEngine"/> class.
    /// </summary>
    public PythonScriptEngine(ILogger<PythonScriptEngine> logger) => _logger = logger;

    /// <inheritdoc />
    public ExpressionLanguage Language => ExpressionLanguage.Python;

    /// <inheritdoc />
    public async Task<ScriptExecutionResult> ExecuteAsync(
        string sourceCode, ScriptContext context,
        int maxExecutionMs, int maxMemoryMb, CancellationToken ct)
    {
        var sw = Stopwatch.StartNew();
        var logs = new List<string>();

        // Pre-scan for blocked operations
        foreach (var blocked in BlockedPatterns)
        {
            if (sourceCode.Contains(blocked, StringComparison.Ordinal))
            {
                sw.Stop();
                return new ScriptExecutionResult(false, null,
                    $"Blocked operation: '{blocked}' is not allowed",
                    (int)sw.ElapsedMilliseconds, logs);
            }
        }

        // Locate Python3 on this host
        string? pythonPath = FindPython();
        if (pythonPath is null)
        {
            sw.Stop();
            return new ScriptExecutionResult(false, null,
                "Python3 is not available on this system",
                (int)sw.ElapsedMilliseconds, logs);
        }

        // Serialize context for injection
        string contextJson = JsonSerializer.Serialize(new
        {
            user = context.User ?? new Dictionary<string, object>(),
            client = context.Client ?? new Dictionary<string, object>(),
            scopes = context.Scopes ?? new List<string>(),
            environment = context.Environment ?? new Dictionary<string, object>(),
            parameters = context.Parameters ?? new Dictionary<string, string>()
        });

        // Build the sandboxed wrapper that executes user code with restricted builtins
        string wrapper = BuildWrapper(sourceCode, contextJson);

        string tempFile = Path.Combine(Path.GetTempPath(), $"gk_{Guid.NewGuid():N}.py");
        try
        {
            await File.WriteAllTextAsync(tempFile, wrapper, Encoding.UTF8, ct);

            using var process = new Process();
            process.StartInfo = new ProcessStartInfo
            {
                FileName = pythonPath,
                Arguments = $"\"{tempFile}\"",
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                UseShellExecute = false,
                CreateNoWindow = true
            };

            process.Start();

            using var cts = CancellationTokenSource.CreateLinkedTokenSource(ct);
            cts.CancelAfter(maxExecutionMs);

            string stdout, stderr;
            try
            {
                var stdoutTask = process.StandardOutput.ReadToEndAsync(cts.Token);
                var stderrTask = process.StandardError.ReadToEndAsync(cts.Token);
                stdout = await stdoutTask;
                stderr = await stderrTask;
                await process.WaitForExitAsync(cts.Token);
            }
            catch (OperationCanceledException)
            {
                try { process.Kill(entireProcessTree: true); }
                catch { /* best-effort cleanup */ }

                sw.Stop();
                return new ScriptExecutionResult(false, null,
                    $"Script execution timed out after {maxExecutionMs}ms",
                    (int)sw.ElapsedMilliseconds, logs);
            }

            sw.Stop();

            if (process.ExitCode != 0)
            {
                string errorMsg = stderr.Length > 2000 ? stderr[..2000] : stderr;
                _logger.LogWarning("Python script execution failed with exit code {ExitCode}", process.ExitCode);
                return new ScriptExecutionResult(false, null, errorMsg, (int)sw.ElapsedMilliseconds, logs);
            }

            // Parse the structured result emitted by the wrapper
            return ParseOutput(stdout, logs, (int)sw.ElapsedMilliseconds);
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            sw.Stop();
            _logger.LogError(ex, "Unexpected error in Python script engine");
            return new ScriptExecutionResult(false, null,
                $"Internal error: {ex.Message}",
                (int)sw.ElapsedMilliseconds, logs);
        }
        finally
        {
            try { File.Delete(tempFile); }
            catch { /* best-effort cleanup */ }
        }
    }

    /// <inheritdoc />
    public ScriptValidationResult ValidateSyntax(string sourceCode)
    {
        var errors = new List<string>();

        // Check for blocked operations
        foreach (var blocked in BlockedPatterns)
        {
            if (sourceCode.Contains(blocked, StringComparison.Ordinal))
                errors.Add($"Blocked operation: '{blocked}' is not allowed");
        }

        if (errors.Count > 0)
            return new ScriptValidationResult(false, errors);

        // Attempt a syntax check via python3 -c "compile(...)"
        string? pythonPath = FindPython();
        if (pythonPath is not null)
        {
            try
            {
                // Write source to temp file and compile it
                string tempFile = Path.Combine(Path.GetTempPath(), $"gk_validate_{Guid.NewGuid():N}.py");
                try
                {
                    string checkScript =
                        $"import sys; compile(open(sys.argv[1]).read(), '<script>', 'exec')";
                    File.WriteAllText(tempFile, sourceCode, Encoding.UTF8);

                    using var process = new Process();
                    process.StartInfo = new ProcessStartInfo
                    {
                        FileName = pythonPath,
                        Arguments = $"-c \"{checkScript}\" \"{tempFile}\"",
                        RedirectStandardError = true,
                        UseShellExecute = false,
                        CreateNoWindow = true
                    };
                    process.Start();
                    process.WaitForExit(5000);

                    if (process.ExitCode != 0)
                    {
                        string stderr = process.StandardError.ReadToEnd();
                        errors.Add(stderr.Length > 500 ? stderr[..500] : stderr);
                    }
                }
                finally
                {
                    try { File.Delete(tempFile); }
                    catch { /* best-effort cleanup */ }
                }
            }
            catch
            {
                // Cannot validate syntax without Python — accept the source
            }
        }

        return new ScriptValidationResult(errors.Count == 0, errors);
    }

    /// <inheritdoc />
    public ScriptEngineCapabilities GetCapabilities() =>
        new(
            Language: "Python",
            MaxExecutionMs: 30000,
            MaxMemoryMb: 64,
            BuiltInHelpers: ["log", "base64_encode", "base64_decode", "sha256"],
            BlockedApis: ["os", "sys", "subprocess", "importlib", "socket", "http",
                          "exec", "eval", "compile", "open", "__import__"]
        );

    /// <summary>
    /// Builds the Python wrapper script that sets up a restricted execution sandbox,
    /// injects helpers and context, then runs the user code.
    /// </summary>
    private static string BuildWrapper(string sourceCode, string contextJson)
    {
        // Escape single quotes in both context JSON and user source for embedding in Python triple-quoted strings.
        // Use a unique sentinel so we can safely embed arbitrary content.
        string escapedContext = contextJson.Replace("\\", "\\\\").Replace("'", "\\'");
        string escapedSource = sourceCode.Replace("\\", "\\\\").Replace("'", "\\'");

        return $$"""
import json, hashlib, base64, sys

# Build restricted builtins — remove dangerous functions
_blocked_names = {'exec', 'eval', 'compile', '__import__', 'open', 'breakpoint', 'exit', 'quit'}
if hasattr(__builtins__, '__dict__'):
    _safe_builtins = {k: v for k, v in __builtins__.__dict__.items() if k not in _blocked_names}
else:
    _safe_builtins = {k: v for k, v in __builtins__.items() if k not in _blocked_names}

__logs = []

def log(msg):
    __logs.append(str(msg))

def base64_encode(s):
    return base64.b64encode(s.encode('utf-8')).decode('utf-8')

def base64_decode(s):
    return base64.b64decode(s.encode('utf-8')).decode('utf-8')

def sha256(s):
    return hashlib.sha256(s.encode('utf-8')).hexdigest()

context = json.loads('{{escapedContext}}')

# Inject helpers and context into safe builtins
_safe_builtins['log'] = log
_safe_builtins['base64_encode'] = base64_encode
_safe_builtins['base64_decode'] = base64_decode
_safe_builtins['sha256'] = sha256
_safe_builtins['context'] = context
_safe_builtins['json'] = json
_safe_builtins['hashlib'] = hashlib
_safe_builtins['base64'] = base64

_user_code = '{{escapedSource}}'

_local_vars = {
    '__output': None,
    'context': context,
    'log': log,
    'base64_encode': base64_encode,
    'base64_decode': base64_decode,
    'sha256': sha256,
    'json': json
}

exec(_user_code, {"__builtins__": _safe_builtins}, _local_vars)

_result = {"output": _local_vars.get('__output'), "logs": __logs}
print("__RESULT__" + json.dumps(_result))
""";
    }

    /// <summary>
    /// Parses the structured result emitted by the Python wrapper.
    /// </summary>
    private static ScriptExecutionResult ParseOutput(string stdout, List<string> logs, int durationMs)
    {
        const string marker = "__RESULT__";
        int idx = stdout.IndexOf(marker, StringComparison.Ordinal);
        if (idx < 0)
        {
            // No structured result found — return raw stdout
            return new ScriptExecutionResult(true, stdout.Trim(), null, durationMs, logs);
        }

        string json = stdout[(idx + marker.Length)..].Trim();
        using var doc = JsonDocument.Parse(json);
        var root = doc.RootElement;

        object? output = null;
        if (root.TryGetProperty("output", out var outEl) && outEl.ValueKind != JsonValueKind.Null)
        {
            output = outEl.ValueKind switch
            {
                JsonValueKind.String => outEl.GetString(),
                JsonValueKind.Number => outEl.GetDouble(),
                JsonValueKind.True => true,
                JsonValueKind.False => false,
                _ => outEl.GetRawText()
            };
        }

        if (root.TryGetProperty("logs", out var logsEl))
        {
            foreach (var entry in logsEl.EnumerateArray())
                logs.Add(entry.GetString() ?? "");
        }

        return new ScriptExecutionResult(true, output, null, durationMs, logs);
    }

    /// <summary>
    /// Searches the system PATH for python3 or python and returns the first working executable, or null.
    /// </summary>
    private static string? FindPython()
    {
        foreach (var name in new[] { "python3", "python" })
        {
            try
            {
                using var process = new Process();
                process.StartInfo = new ProcessStartInfo
                {
                    FileName = name,
                    Arguments = "--version",
                    RedirectStandardOutput = true,
                    RedirectStandardError = true,
                    UseShellExecute = false,
                    CreateNoWindow = true
                };
                process.Start();
                process.WaitForExit(3000);
                if (process.ExitCode == 0)
                    return name;
            }
            catch
            {
                // Not found — try next candidate
            }
        }

        return null;
    }
}
