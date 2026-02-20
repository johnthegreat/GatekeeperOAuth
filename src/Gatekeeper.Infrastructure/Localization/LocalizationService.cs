using System.Collections.Concurrent;
using System.Text.Json;
using Gatekeeper.Core.Interfaces;
using Microsoft.Extensions.Logging;

namespace Gatekeeper.Infrastructure.Localization;

/// <summary>
/// File-system backed localization service.
/// Loads JSON string resource files from a configurable directory,
/// caches them in memory, and resolves locale from Accept-Language
/// header quality values with fallback to "en".
/// </summary>
public sealed class LocalizationService : ILocalizationService
{
    private const string FallbackLocale = "en";

    private readonly string _resourceDirectory;
    private readonly ILogger<LocalizationService> _logger;
    private readonly ConcurrentDictionary<string, IReadOnlyDictionary<string, string>> _cache = new();
    private readonly IReadOnlyList<string> _supportedLocales;

    /// <summary>
    /// Initializes a new instance of <see cref="LocalizationService"/>.
    /// </summary>
    /// <param name="resourceDirectory">
    /// Absolute path to the directory containing <c>strings.{locale}.json</c> files.
    /// </param>
    /// <param name="logger">Structured logger.</param>
    public LocalizationService(string resourceDirectory, ILogger<LocalizationService> logger)
    {
        _resourceDirectory = resourceDirectory;
        _logger = logger;
        _supportedLocales = DiscoverSupportedLocales();
    }

    /// <inheritdoc />
    public string GetString(string key, string? locale = null)
    {
        string resolvedLocale = ResolveLocale(locale);
        IReadOnlyDictionary<string, string> strings = LoadStrings(resolvedLocale);

        if (strings.TryGetValue(key, out string? value))
            return value;

        // Fallback to English if not found in the requested locale
        if (resolvedLocale != FallbackLocale)
        {
            IReadOnlyDictionary<string, string> fallback = LoadStrings(FallbackLocale);
            if (fallback.TryGetValue(key, out string? fallbackValue))
                return fallbackValue;
        }

        // Return key itself as last resort
        _logger.LogWarning("Localization key not found: {Key} for locale {Locale}", key, resolvedLocale);
        return key;
    }

    /// <inheritdoc />
    public IReadOnlyDictionary<string, string> GetAllStrings(string locale)
    {
        string resolvedLocale = ResolveLocale(locale);
        return LoadStrings(resolvedLocale);
    }

    /// <inheritdoc />
    public IReadOnlyList<string> GetSupportedLocales() => _supportedLocales;

    /// <summary>
    /// Parses an Accept-Language header value (RFC 7231 §5.3.5) and returns
    /// the best matching supported locale, falling back to "en".
    /// </summary>
    /// <param name="acceptLanguageHeader">
    /// The raw Accept-Language header value (e.g., "fr-CH, fr;q=0.9, en;q=0.8").
    /// </param>
    /// <returns>The best-matching supported locale code.</returns>
    public string ResolveFromAcceptLanguage(string? acceptLanguageHeader)
    {
        if (string.IsNullOrWhiteSpace(acceptLanguageHeader))
            return FallbackLocale;

        // Parse quality-value pairs and sort by quality descending
        List<(string Locale, double Quality)> candidates = [];

        foreach (string part in acceptLanguageHeader.Split(',', StringSplitOptions.RemoveEmptyEntries))
        {
            string trimmed = part.Trim();
            double quality = 1.0;
            string tag = trimmed;

            int qIndex = trimmed.IndexOf(";q=", StringComparison.OrdinalIgnoreCase);
            if (qIndex >= 0)
            {
                tag = trimmed[..qIndex].Trim();
                if (double.TryParse(trimmed[(qIndex + 3)..].Trim(),
                    System.Globalization.NumberStyles.Float,
                    System.Globalization.CultureInfo.InvariantCulture,
                    out double parsedQ))
                {
                    quality = parsedQ;
                }
            }

            if (!string.IsNullOrWhiteSpace(tag))
                candidates.Add((tag.ToLowerInvariant(), quality));
        }

        candidates.Sort((a, b) => b.Quality.CompareTo(a.Quality));

        foreach ((string locale, _) in candidates)
        {
            // Try exact match first (e.g., "fr-CH" → "fr-ch")
            string normalized = locale.ToLowerInvariant();
            if (_supportedLocales.Any(s => s.Equals(normalized, StringComparison.OrdinalIgnoreCase)))
                return normalized;

            // Try language-only prefix match (e.g., "fr-CH" → "fr")
            string languageOnly = normalized.Contains('-') ? normalized[..normalized.IndexOf('-')] : normalized;
            if (_supportedLocales.Any(s => s.Equals(languageOnly, StringComparison.OrdinalIgnoreCase)))
                return languageOnly;
        }

        return FallbackLocale;
    }

    // ── Private helpers ────────────────────────────────────────────

    private string ResolveLocale(string? locale)
    {
        if (string.IsNullOrWhiteSpace(locale))
            return FallbackLocale;

        string normalized = locale.Trim().ToLowerInvariant();

        if (_supportedLocales.Any(s => s.Equals(normalized, StringComparison.OrdinalIgnoreCase)))
            return normalized;

        // Try language-only prefix
        string languageOnly = normalized.Contains('-') ? normalized[..normalized.IndexOf('-')] : normalized;
        if (_supportedLocales.Any(s => s.Equals(languageOnly, StringComparison.OrdinalIgnoreCase)))
            return languageOnly;

        return FallbackLocale;
    }

    private IReadOnlyDictionary<string, string> LoadStrings(string locale)
    {
        return _cache.GetOrAdd(locale, l =>
        {
            string filePath = Path.Combine(_resourceDirectory, $"strings.{l}.json");

            if (!File.Exists(filePath))
            {
                _logger.LogWarning("Locale file not found: {FilePath}", filePath);
                return new Dictionary<string, string>();
            }

            try
            {
                string json = File.ReadAllText(filePath);
                Dictionary<string, string>? parsed =
                    JsonSerializer.Deserialize<Dictionary<string, string>>(json);
                return parsed ?? new Dictionary<string, string>();
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "Failed to load locale file: {FilePath}", filePath);
                return new Dictionary<string, string>();
            }
        });
    }

    private IReadOnlyList<string> DiscoverSupportedLocales()
    {
        if (!Directory.Exists(_resourceDirectory))
            return [FallbackLocale];

        List<string> locales = [];
        foreach (string file in Directory.GetFiles(_resourceDirectory, "strings.*.json"))
        {
            string fileName = Path.GetFileNameWithoutExtension(file); // strings.en
            int dotIndex = fileName.IndexOf('.');
            if (dotIndex >= 0)
            {
                string locale = fileName[(dotIndex + 1)..].ToLowerInvariant();
                if (!string.IsNullOrWhiteSpace(locale))
                    locales.Add(locale);
            }
        }

        if (!locales.Contains(FallbackLocale))
            locales.Insert(0, FallbackLocale);

        return locales.AsReadOnly();
    }
}
