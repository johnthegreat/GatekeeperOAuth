using System.Globalization;
using System.Text.RegularExpressions;
using Gatekeeper.Core.Constants;
using Gatekeeper.Core.Interfaces;
using Gatekeeper.Core.Models.Dtos;
using Microsoft.Extensions.Logging;

namespace Gatekeeper.Infrastructure.Services;

/// <summary>
/// A built-in recursive-descent expression evaluator supporting comparisons,
/// logical operators, string functions, collection operators, property path
/// navigation, and literal types. This is the default evaluator used for
/// <see cref="ExpressionLanguage.Simple"/> conditions.
/// </summary>
public sealed class SimpleExpressionEvaluator : IExpressionEvaluator
{
    private readonly ILogger<SimpleExpressionEvaluator> _logger;

    /// <summary>
    /// Initializes a new instance of <see cref="SimpleExpressionEvaluator"/>.
    /// </summary>
    /// <param name="logger">Logger for diagnostics.</param>
    public SimpleExpressionEvaluator(ILogger<SimpleExpressionEvaluator> logger)
    {
        _logger = logger;
    }

    /// <inheritdoc />
    public ExpressionLanguage Language => ExpressionLanguage.Simple;

    /// <inheritdoc />
    public bool CanEvaluate(string expression)
    {
        return true;
    }

    /// <inheritdoc />
    public Task<ExpressionResult> EvaluateAsync(
        string expression,
        ExpressionContext context,
        CancellationToken ct)
    {
        if (string.IsNullOrWhiteSpace(expression))
        {
            return Task.FromResult(new ExpressionResult(true, true, null));
        }

        try
        {
            List<Token> tokens = Tokenize(expression);
            var parser = new Parser(tokens, context);
            object? result = parser.ParseExpression();
            return Task.FromResult(new ExpressionResult(true, result, null));
        }
        catch (ExpressionEvaluationException ex)
        {
            _logger.LogWarning(
                "Expression evaluation failed: {Error} for expression: {Expression}",
                ex.Message, expression);
            return Task.FromResult(new ExpressionResult(false, null, ex.Message));
        }
        catch (Exception ex)
        {
            _logger.LogError(
                ex,
                "Unexpected error evaluating expression: {Expression}",
                expression);
            return Task.FromResult(new ExpressionResult(false, null, $"Unexpected error: {ex.Message}"));
        }
    }

    // ── Token types ─────────────────────────────────────────────────

    private enum TokenType
    {
        Identifier,
        StringLiteral,
        IntegerLiteral,
        DoubleLiteral,
        BooleanLiteral,
        NullLiteral,
        Dot,
        LeftParen,
        RightParen,
        LeftBracket,
        RightBracket,
        Comma,
        Equal,
        NotEqual,
        LessThan,
        LessThanOrEqual,
        GreaterThan,
        GreaterThanOrEqual,
        And,
        Or,
        Not,
        In,
        End
    }

    private sealed record Token(TokenType Type, string Value, int Position);

    // ── Tokenizer ───────────────────────────────────────────────────

    /// <summary>
    /// Tokenizes the input expression into a list of tokens.
    /// </summary>
    private static List<Token> Tokenize(string input)
    {
        var tokens = new List<Token>();
        int pos = 0;

        while (pos < input.Length)
        {
            char c = input[pos];

            // Skip whitespace
            if (char.IsWhiteSpace(c))
            {
                pos++;
                continue;
            }

            // String literal
            if (c == '"')
            {
                int start = pos;
                pos++;
                var sb = new System.Text.StringBuilder();
                while (pos < input.Length && input[pos] != '"')
                {
                    if (input[pos] == '\\' && pos + 1 < input.Length)
                    {
                        char escaped = input[pos + 1];
                        sb.Append(escaped switch
                        {
                            'n' => '\n',
                            't' => '\t',
                            'r' => '\r',
                            '\\' => '\\',
                            '"' => '"',
                            _ => escaped
                        });
                        pos += 2;
                    }
                    else
                    {
                        sb.Append(input[pos]);
                        pos++;
                    }
                }

                if (pos >= input.Length)
                {
                    throw new ExpressionEvaluationException($"Unterminated string literal at position {start}");
                }

                pos++; // Skip closing quote
                tokens.Add(new Token(TokenType.StringLiteral, sb.ToString(), start));
                continue;
            }

            // Number literal
            if (char.IsDigit(c) || (c == '-' && pos + 1 < input.Length && char.IsDigit(input[pos + 1]) && ShouldTreatMinusAsUnary(tokens)))
            {
                int start = pos;
                if (c == '-') pos++;
                while (pos < input.Length && char.IsDigit(input[pos]))
                    pos++;

                if (pos < input.Length && input[pos] == '.')
                {
                    pos++;
                    while (pos < input.Length && char.IsDigit(input[pos]))
                        pos++;
                    tokens.Add(new Token(TokenType.DoubleLiteral, input[start..pos], start));
                }
                else
                {
                    tokens.Add(new Token(TokenType.IntegerLiteral, input[start..pos], start));
                }
                continue;
            }

            // Two-character operators
            if (pos + 1 < input.Length)
            {
                string twoChar = input.Substring(pos, 2);
                switch (twoChar)
                {
                    case "==":
                        tokens.Add(new Token(TokenType.Equal, "==", pos));
                        pos += 2;
                        continue;
                    case "!=":
                        tokens.Add(new Token(TokenType.NotEqual, "!=", pos));
                        pos += 2;
                        continue;
                    case "<=":
                        tokens.Add(new Token(TokenType.LessThanOrEqual, "<=", pos));
                        pos += 2;
                        continue;
                    case ">=":
                        tokens.Add(new Token(TokenType.GreaterThanOrEqual, ">=", pos));
                        pos += 2;
                        continue;
                    case "&&":
                        tokens.Add(new Token(TokenType.And, "&&", pos));
                        pos += 2;
                        continue;
                    case "||":
                        tokens.Add(new Token(TokenType.Or, "||", pos));
                        pos += 2;
                        continue;
                    case "[]":
                        tokens.Add(new Token(TokenType.LeftBracket, "[", pos));
                        tokens.Add(new Token(TokenType.RightBracket, "]", pos + 1));
                        pos += 2;
                        continue;
                }
            }

            // Single-character operators/punctuation
            switch (c)
            {
                case '<':
                    tokens.Add(new Token(TokenType.LessThan, "<", pos));
                    pos++;
                    continue;
                case '>':
                    tokens.Add(new Token(TokenType.GreaterThan, ">", pos));
                    pos++;
                    continue;
                case '!':
                    tokens.Add(new Token(TokenType.Not, "!", pos));
                    pos++;
                    continue;
                case '.':
                    tokens.Add(new Token(TokenType.Dot, ".", pos));
                    pos++;
                    continue;
                case '(':
                    tokens.Add(new Token(TokenType.LeftParen, "(", pos));
                    pos++;
                    continue;
                case ')':
                    tokens.Add(new Token(TokenType.RightParen, ")", pos));
                    pos++;
                    continue;
                case '[':
                    tokens.Add(new Token(TokenType.LeftBracket, "[", pos));
                    pos++;
                    continue;
                case ']':
                    tokens.Add(new Token(TokenType.RightBracket, "]", pos));
                    pos++;
                    continue;
                case ',':
                    tokens.Add(new Token(TokenType.Comma, ",", pos));
                    pos++;
                    continue;
            }

            // Identifiers and keywords
            if (char.IsLetter(c) || c == '_')
            {
                int start = pos;
                while (pos < input.Length && (char.IsLetterOrDigit(input[pos]) || input[pos] == '_'))
                    pos++;

                string word = input[start..pos];

                TokenType tokenType = word switch
                {
                    "true" or "false" => TokenType.BooleanLiteral,
                    "null" => TokenType.NullLiteral,
                    "in" => TokenType.In,
                    _ => TokenType.Identifier
                };

                tokens.Add(new Token(tokenType, word, start));
                continue;
            }

            throw new ExpressionEvaluationException($"Unexpected character '{c}' at position {pos}");
        }

        tokens.Add(new Token(TokenType.End, "", pos));
        return tokens;
    }

    /// <summary>
    /// Determines whether a minus sign should be treated as a unary negation
    /// (rather than a subtraction operator) based on the preceding token.
    /// </summary>
    private static bool ShouldTreatMinusAsUnary(List<Token> tokens)
    {
        if (tokens.Count == 0) return true;
        TokenType lastType = tokens[^1].Type;
        return lastType is TokenType.LeftParen
            or TokenType.Comma
            or TokenType.Equal
            or TokenType.NotEqual
            or TokenType.LessThan
            or TokenType.LessThanOrEqual
            or TokenType.GreaterThan
            or TokenType.GreaterThanOrEqual
            or TokenType.And
            or TokenType.Or
            or TokenType.Not
            or TokenType.In;
    }

    // ── Recursive descent parser ────────────────────────────────────

    /// <summary>
    /// Recursive-descent parser that evaluates expressions against an
    /// <see cref="ExpressionContext"/>.
    /// </summary>
    private sealed class Parser
    {
        private readonly List<Token> _tokens;
        private readonly ExpressionContext _context;
        private int _pos;

        public Parser(List<Token> tokens, ExpressionContext context)
        {
            _tokens = tokens;
            _context = context;
            _pos = 0;
        }

        private Token Current => _tokens[_pos];

        private Token Advance()
        {
            Token token = _tokens[_pos];
            _pos++;
            return token;
        }

        private Token Expect(TokenType type)
        {
            if (Current.Type != type)
            {
                throw new ExpressionEvaluationException(
                    $"Expected {type} at position {Current.Position}, got {Current.Type} ('{Current.Value}')");
            }
            return Advance();
        }

        /// <summary>
        /// Entry point: parses a full expression.
        /// Grammar (simplified):
        /// expression     = or_expression
        /// or_expression  = and_expression ( "||" and_expression )*
        /// and_expression = not_expression ( "&&" not_expression )*
        /// not_expression = "!" not_expression | comparison
        /// comparison     = in_expression ( ("==" | "!=" | "&lt;" | "&gt;" | "&lt;=" | "&gt;=") in_expression )?
        /// in_expression  = primary ( "in" primary )?
        /// primary        = literal | function_call | property_path | "(" expression ")"
        /// </summary>
        public object? ParseExpression()
        {
            object? result = ParseOrExpression();

            if (Current.Type != TokenType.End)
            {
                throw new ExpressionEvaluationException(
                    $"Unexpected token '{Current.Value}' at position {Current.Position}");
            }

            return result;
        }

        private object? ParseOrExpression()
        {
            object? left = ParseAndExpression();

            while (Current.Type == TokenType.Or)
            {
                Advance();
                object? right = ParseAndExpression();
                left = CoerceToBool(left) || CoerceToBool(right);
            }

            return left;
        }

        private object? ParseAndExpression()
        {
            object? left = ParseNotExpression();

            while (Current.Type == TokenType.And)
            {
                Advance();
                object? right = ParseNotExpression();
                left = CoerceToBool(left) && CoerceToBool(right);
            }

            return left;
        }

        private object? ParseNotExpression()
        {
            if (Current.Type == TokenType.Not)
            {
                Advance();
                object? operand = ParseNotExpression();
                return !CoerceToBool(operand);
            }

            return ParseComparison();
        }

        private object? ParseComparison()
        {
            object? left = ParseInExpression();

            if (Current.Type is TokenType.Equal or TokenType.NotEqual
                or TokenType.LessThan or TokenType.LessThanOrEqual
                or TokenType.GreaterThan or TokenType.GreaterThanOrEqual)
            {
                Token op = Advance();
                object? right = ParseInExpression();
                return EvaluateComparison(left, op.Type, right);
            }

            return left;
        }

        private object? ParseInExpression()
        {
            object? left = ParsePrimary();

            if (Current.Type == TokenType.In)
            {
                Advance();

                // Handle in (...) with comma-separated list
                if (Current.Type == TokenType.LeftParen)
                {
                    Advance();
                    var list = new List<object?>();
                    if (Current.Type != TokenType.RightParen)
                    {
                        list.Add(ParseOrExpression());
                        while (Current.Type == TokenType.Comma)
                        {
                            Advance();
                            list.Add(ParseOrExpression());
                        }
                    }
                    Expect(TokenType.RightParen);
                    return EvaluateIn(left, list);
                }

                object? right = ParsePrimary();
                return EvaluateIn(left, right);
            }

            return left;
        }

        private object? ParsePrimary()
        {
            Token token = Current;

            switch (token.Type)
            {
                case TokenType.StringLiteral:
                    Advance();
                    return token.Value;

                case TokenType.IntegerLiteral:
                    Advance();
                    if (long.TryParse(token.Value, NumberStyles.Integer, CultureInfo.InvariantCulture, out long longVal))
                        return longVal;
                    throw new ExpressionEvaluationException($"Invalid integer literal: {token.Value}");

                case TokenType.DoubleLiteral:
                    Advance();
                    if (double.TryParse(token.Value, NumberStyles.Float, CultureInfo.InvariantCulture, out double dblVal))
                        return dblVal;
                    throw new ExpressionEvaluationException($"Invalid double literal: {token.Value}");

                case TokenType.BooleanLiteral:
                    Advance();
                    return string.Equals(token.Value, "true", StringComparison.Ordinal);

                case TokenType.NullLiteral:
                    Advance();
                    return null;

                case TokenType.LeftParen:
                    Advance();
                    object? result = ParseOrExpression();
                    Expect(TokenType.RightParen);
                    return result;

                case TokenType.Identifier:
                    return ParseIdentifierOrFunction();

                default:
                    throw new ExpressionEvaluationException(
                        $"Unexpected token '{token.Value}' at position {token.Position}");
            }
        }

        private object? ParseIdentifierOrFunction()
        {
            Token identifier = Advance();

            // Check for built-in function calls: contains(a, b), startsWith(a, b), etc.
            if (Current.Type == TokenType.LeftParen)
            {
                return ParseFunctionCall(identifier.Value);
            }

            // It's a property path reference: user.email, resource.type, etc.
            return ResolvePropertyPath(identifier.Value);
        }

        private object? ParseFunctionCall(string functionName)
        {
            Expect(TokenType.LeftParen);

            var args = new List<object?>();
            if (Current.Type != TokenType.RightParen)
            {
                args.Add(ParseOrExpression());
                while (Current.Type == TokenType.Comma)
                {
                    Advance();
                    args.Add(ParseOrExpression());
                }
            }

            Expect(TokenType.RightParen);

            return functionName switch
            {
                "contains" => EvaluateContains(args),
                "startsWith" => EvaluateStartsWith(args),
                "endsWith" => EvaluateEndsWith(args),
                "matches" => EvaluateMatches(args),
                _ => throw new ExpressionEvaluationException($"Unknown function: {functionName}")
            };
        }

        /// <summary>
        /// Resolves a property path starting from a root identifier.
        /// Handles dotted paths like user.email, user.groups[].name.
        /// </summary>
        private object? ResolvePropertyPath(string rootIdentifier)
        {
            // Build the full path by consuming dot-separated segments
            // First resolve the root dictionary
            string rootPrefix = rootIdentifier;
            Dictionary<string, object>? dictionary = null;

            // Check if the next token is a dot (property access)
            if (Current.Type == TokenType.Dot)
            {
                Advance();

                // Map root identifier to context dictionary
                dictionary = rootPrefix switch
                {
                    "user" or "subject" => _context.Subject,
                    "resource" => _context.Resource,
                    "action" => null, // action is a string, not a dictionary
                    "env" or "environment" => _context.Environment,
                    "custom" => _context.CustomVariables,
                    _ => null
                };

                if (rootPrefix is "action")
                {
                    // action.* doesn't make sense since Action is a string
                    // but we'll try to resolve sub-properties
                    return _context.Action;
                }

                if (dictionary is null)
                {
                    // Unknown root or null dictionary - return null
                    SkipRemainingPath();
                    return null;
                }

                // Parse the rest of the path
                return ResolvePathFromDictionary(dictionary);
            }

            // Standalone identifier (e.g., just "user" or "resource")
            return rootPrefix switch
            {
                "user" or "subject" => _context.Subject,
                "resource" => _context.Resource as object,
                "action" => _context.Action,
                "env" or "environment" => _context.Environment as object,
                "custom" => _context.CustomVariables as object,
                "true" => true,
                "false" => false,
                "null" => null,
                _ => null // Unknown identifier
            };
        }

        /// <summary>
        /// Resolves a dotted property path from a dictionary.
        /// </summary>
        private object? ResolvePathFromDictionary(Dictionary<string, object> dictionary)
        {
            if (Current.Type != TokenType.Identifier)
            {
                throw new ExpressionEvaluationException(
                    $"Expected property name at position {Current.Position}, got '{Current.Value}'");
            }

            Token propertyToken = Advance();
            string propertyName = propertyToken.Value;

            // Handle array/collection accessor: property[]
            bool isCollectionAccess = false;
            if (Current.Type == TokenType.LeftBracket)
            {
                Advance();
                if (Current.Type == TokenType.RightBracket)
                {
                    Advance();
                    isCollectionAccess = true;
                }
                else
                {
                    throw new ExpressionEvaluationException(
                        $"Expected ']' at position {Current.Position}");
                }
            }

            // Look up the value
            if (!dictionary.TryGetValue(propertyName, out object? value))
            {
                // Property not found - skip remaining path and return null
                SkipRemainingPath();
                return null;
            }

            // If there's more path to traverse
            if (Current.Type == TokenType.Dot)
            {
                Advance();

                if (isCollectionAccess && value is IEnumerable<object> collection)
                {
                    // Collection projection: e.g., user.groups[].name
                    // Returns a list of the property values from each element
                    return ProjectCollection(collection);
                }

                if (value is Dictionary<string, object> nestedDict)
                {
                    return ResolvePathFromDictionary(nestedDict);
                }

                if (value is IDictionary<string, object> nestedIDict)
                {
                    return ResolvePathFromDictionary(new Dictionary<string, object>(nestedIDict));
                }

                // Cannot navigate further - skip remaining and return null
                SkipRemainingPath();
                return null;
            }

            return value;
        }

        /// <summary>
        /// Projects a property from each element in a collection.
        /// E.g., for user.groups[].name, returns the "name" from each group.
        /// </summary>
        private object? ProjectCollection(IEnumerable<object> collection)
        {
            if (Current.Type != TokenType.Identifier)
            {
                throw new ExpressionEvaluationException(
                    $"Expected property name after '[].' at position {Current.Position}");
            }

            Token propertyToken = Advance();
            string propertyName = propertyToken.Value;

            var results = new List<object?>();
            foreach (object item in collection)
            {
                if (item is Dictionary<string, object> itemDict)
                {
                    results.Add(itemDict.TryGetValue(propertyName, out object? val) ? val : null);
                }
                else if (item is IDictionary<string, object> itemIDict)
                {
                    results.Add(itemIDict.TryGetValue(propertyName, out object? val) ? val : null);
                }
                else
                {
                    results.Add(null);
                }
            }

            return results;
        }

        /// <summary>
        /// Skips remaining dotted path segments that cannot be resolved.
        /// </summary>
        private void SkipRemainingPath()
        {
            while (Current.Type == TokenType.Dot)
            {
                Advance();
                if (Current.Type == TokenType.Identifier)
                {
                    Advance();
                    // Skip array brackets if present
                    if (Current.Type == TokenType.LeftBracket)
                    {
                        Advance();
                        if (Current.Type == TokenType.RightBracket)
                            Advance();
                    }
                }
            }
        }

        // ── Comparison evaluation ───────────────────────────────────

        private static object EvaluateComparison(object? left, TokenType op, object? right)
        {
            // Handle null comparisons
            if (left is null || right is null)
            {
                return op switch
                {
                    TokenType.Equal => left is null && right is null,
                    TokenType.NotEqual => !(left is null && right is null),
                    _ => false // Null can't participate in ordering comparisons
                };
            }

            // Attempt numeric comparison
            double? leftNum = CoerceToDouble(left);
            double? rightNum = CoerceToDouble(right);

            if (leftNum.HasValue && rightNum.HasValue)
            {
                return op switch
                {
                    TokenType.Equal => Math.Abs(leftNum.Value - rightNum.Value) < double.Epsilon,
                    TokenType.NotEqual => Math.Abs(leftNum.Value - rightNum.Value) >= double.Epsilon,
                    TokenType.LessThan => leftNum.Value < rightNum.Value,
                    TokenType.LessThanOrEqual => leftNum.Value <= rightNum.Value,
                    TokenType.GreaterThan => leftNum.Value > rightNum.Value,
                    TokenType.GreaterThanOrEqual => leftNum.Value >= rightNum.Value,
                    _ => false
                };
            }

            // String comparison
            string leftStr = CoerceToString(left);
            string rightStr = CoerceToString(right);

            int cmp = string.Compare(leftStr, rightStr, StringComparison.Ordinal);

            return op switch
            {
                TokenType.Equal => cmp == 0,
                TokenType.NotEqual => cmp != 0,
                TokenType.LessThan => cmp < 0,
                TokenType.LessThanOrEqual => cmp <= 0,
                TokenType.GreaterThan => cmp > 0,
                TokenType.GreaterThanOrEqual => cmp >= 0,
                _ => false
            };
        }

        /// <summary>
        /// Evaluates the <c>in</c> operator. Checks if the left operand exists
        /// within the right operand (which should be a collection).
        /// </summary>
        private static object EvaluateIn(object? left, object? right)
        {
            if (right is null)
                return false;

            if (right is IEnumerable<object> enumerable)
            {
                string leftStr = CoerceToString(left);
                foreach (object item in enumerable)
                {
                    if (string.Equals(CoerceToString(item), leftStr, StringComparison.Ordinal))
                        return true;
                }
                return false;
            }

            if (right is IEnumerable<object?> nullableEnumerable)
            {
                string leftStr = CoerceToString(left);
                foreach (object? item in nullableEnumerable)
                {
                    if (item is not null && string.Equals(CoerceToString(item), leftStr, StringComparison.Ordinal))
                        return true;
                }
                return false;
            }

            // If right is a string, check if left string is contained
            if (right is string rightString && left is string leftString)
            {
                return rightString.Contains(leftString, StringComparison.Ordinal);
            }

            return false;
        }

        // ── Built-in functions ──────────────────────────────────────

        private static object EvaluateContains(List<object?> args)
        {
            if (args.Count != 2)
                throw new ExpressionEvaluationException("contains() requires exactly 2 arguments");

            string str = CoerceToString(args[0]);
            string substr = CoerceToString(args[1]);
            return str.Contains(substr, StringComparison.Ordinal);
        }

        private static object EvaluateStartsWith(List<object?> args)
        {
            if (args.Count != 2)
                throw new ExpressionEvaluationException("startsWith() requires exactly 2 arguments");

            string str = CoerceToString(args[0]);
            string prefix = CoerceToString(args[1]);
            return str.StartsWith(prefix, StringComparison.Ordinal);
        }

        private static object EvaluateEndsWith(List<object?> args)
        {
            if (args.Count != 2)
                throw new ExpressionEvaluationException("endsWith() requires exactly 2 arguments");

            string str = CoerceToString(args[0]);
            string suffix = CoerceToString(args[1]);
            return str.EndsWith(suffix, StringComparison.Ordinal);
        }

        private static object EvaluateMatches(List<object?> args)
        {
            if (args.Count != 2)
                throw new ExpressionEvaluationException("matches() requires exactly 2 arguments");

            string str = CoerceToString(args[0]);
            string pattern = CoerceToString(args[1]);

            try
            {
                return Regex.IsMatch(str, pattern, RegexOptions.None, TimeSpan.FromSeconds(1));
            }
            catch (RegexParseException ex)
            {
                throw new ExpressionEvaluationException($"Invalid regex pattern: {ex.Message}");
            }
        }

        // ── Type coercion helpers ───────────────────────────────────

        private static bool CoerceToBool(object? value)
        {
            return value switch
            {
                null => false,
                bool b => b,
                string s => !string.IsNullOrEmpty(s) && !string.Equals(s, "false", StringComparison.OrdinalIgnoreCase),
                int i => i != 0,
                long l => l != 0,
                double d => d != 0.0,
                _ => true
            };
        }

        private static string CoerceToString(object? value)
        {
            return value switch
            {
                null => string.Empty,
                string s => s,
                bool b => b ? "true" : "false",
                IFormattable f => f.ToString(null, CultureInfo.InvariantCulture),
                _ => value.ToString() ?? string.Empty
            };
        }

        private static double? CoerceToDouble(object? value)
        {
            return value switch
            {
                null => null,
                int i => i,
                long l => l,
                double d => d,
                float f => f,
                decimal dec => (double)dec,
                string s when double.TryParse(s, NumberStyles.Float, CultureInfo.InvariantCulture, out double parsed) => parsed,
                System.Text.Json.JsonElement je when je.ValueKind == System.Text.Json.JsonValueKind.Number => je.GetDouble(),
                _ => null
            };
        }
    }

    // ── Custom exception ────────────────────────────────────────────

    /// <summary>
    /// Thrown when an expression cannot be evaluated due to syntax or runtime errors.
    /// </summary>
    private sealed class ExpressionEvaluationException : Exception
    {
        public ExpressionEvaluationException(string message) : base(message)
        {
        }
    }
}
