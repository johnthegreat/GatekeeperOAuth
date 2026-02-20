namespace Gatekeeper.Core.Interfaces;

/// <summary>
/// Provides localization/internationalization support for UI strings and error messages.
/// Resolves locale from Accept-Language header, locale query parameter, or defaults to "en".
/// </summary>
public interface ILocalizationService
{
    /// <summary>
    /// Returns the localized string for the given key in the given locale.
    /// Falls back to "en" if the locale is not supported or the key is missing.
    /// </summary>
    /// <param name="key">The string resource key (e.g., "error.invalid_request").</param>
    /// <param name="locale">
    /// BCP 47 locale tag (e.g., "en", "es", "fr"). If null, defaults to "en".
    /// </param>
    /// <returns>The localized string, or the key itself if no translation is found.</returns>
    string GetString(string key, string? locale = null);

    /// <summary>
    /// Returns all localized strings for the given locale as a dictionary.
    /// Falls back to "en" if the locale is not supported.
    /// </summary>
    /// <param name="locale">BCP 47 locale tag (e.g., "en", "es", "fr").</param>
    /// <returns>A read-only dictionary of all string resource keys and their translations.</returns>
    IReadOnlyDictionary<string, string> GetAllStrings(string locale);

    /// <summary>
    /// Returns the list of supported locale codes (e.g., ["en", "es", "fr"]).
    /// </summary>
    IReadOnlyList<string> GetSupportedLocales();
}
