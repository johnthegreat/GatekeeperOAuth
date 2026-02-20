using Gatekeeper.Core.Interfaces;
using Gatekeeper.Infrastructure.Localization;
using Microsoft.AspNetCore.Mvc;

namespace Gatekeeper.Server.Controllers;

/// <summary>
/// Public endpoints for retrieving localized UI strings and supported locales.
/// No authentication required — safe to call from browser-side code.
/// </summary>
[ApiController]
[Route("api/v1/locale")]
public sealed class LocaleController : ControllerBase
{
    private readonly ILocalizationService _localizationService;

    /// <summary>
    /// Initializes a new instance of <see cref="LocaleController"/>.
    /// </summary>
    /// <param name="localizationService">The localization service.</param>
    public LocaleController(ILocalizationService localizationService)
    {
        _localizationService = localizationService;
    }

    /// <summary>
    /// Returns all localized strings for the specified locale.
    /// Falls back to English ("en") if the locale is not supported.
    /// </summary>
    /// <param name="locale">BCP 47 locale code (e.g., "en", "es", "fr").</param>
    [HttpGet("{locale}")]
    public IActionResult GetLocaleStrings(string locale)
    {
        if (string.IsNullOrWhiteSpace(locale))
            return BadRequest(new
            {
                type = "https://httpstatuses.com/400",
                title = "Bad Request",
                status = 400,
                detail = "Locale parameter is required."
            });

        IReadOnlyDictionary<string, string> strings = _localizationService.GetAllStrings(locale);
        return Ok(strings);
    }

    /// <summary>
    /// Returns the list of supported locale codes and resolves the best locale
    /// from the incoming Accept-Language header.
    /// </summary>
    [HttpGet]
    public IActionResult GetSupportedLocales()
    {
        IReadOnlyList<string> supported = _localizationService.GetSupportedLocales();

        // Resolve best locale from Accept-Language header if the service supports it
        string? acceptLanguage = Request.Headers.AcceptLanguage.FirstOrDefault();
        string? resolvedLocale = null;

        if (_localizationService is LocalizationService concreteService)
            resolvedLocale = concreteService.ResolveFromAcceptLanguage(acceptLanguage);

        return Ok(new
        {
            supported_locales = supported,
            resolved_locale = resolvedLocale ?? supported.FirstOrDefault() ?? "en"
        });
    }
}
