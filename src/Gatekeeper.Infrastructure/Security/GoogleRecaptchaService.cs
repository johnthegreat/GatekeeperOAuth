using System.Text.Json;
using Gatekeeper.Core.Interfaces;
using Microsoft.Extensions.Logging;

namespace Gatekeeper.Infrastructure.Security;

/// <summary>
/// Implements CAPTCHA verification using Google reCAPTCHA v2/v3.
/// </summary>
public sealed class GoogleRecaptchaService : ICaptchaService
{
    private const string VerifyEndpoint = "https://www.google.com/recaptcha/api/siteverify";
    private readonly HttpClient _httpClient;
    private readonly string _secretKey;
    private readonly bool _enabled;
    private readonly ILogger<GoogleRecaptchaService> _logger;

    public GoogleRecaptchaService(
        HttpClient httpClient,
        string secretKey,
        bool enabled,
        ILogger<GoogleRecaptchaService> logger)
    {
        _httpClient = httpClient;
        _secretKey = secretKey;
        _enabled = enabled;
        _logger = logger;
    }

    /// <inheritdoc />
    public async Task<bool> VerifyTokenAsync(string token, string? remoteIp, CancellationToken ct)
    {
        if (!_enabled || string.IsNullOrWhiteSpace(_secretKey))
        {
            _logger.LogDebug("CAPTCHA verification disabled or not configured");
            return true; // Fail-open when CAPTCHA is disabled
        }

        if (string.IsNullOrWhiteSpace(token))
        {
            _logger.LogWarning("CAPTCHA token is missing");
            return false;
        }

        try
        {
            var formData = new Dictionary<string, string>
            {
                ["secret"] = _secretKey,
                ["response"] = token
            };

            if (!string.IsNullOrWhiteSpace(remoteIp))
            {
                formData["remoteip"] = remoteIp;
            }

            HttpResponseMessage response = await _httpClient.PostAsync(
                VerifyEndpoint,
                new FormUrlEncodedContent(formData),
                ct);

            if (!response.IsSuccessStatusCode)
            {
                _logger.LogWarning("reCAPTCHA API returned status {StatusCode}, failing open", response.StatusCode);
                return true; // Fail-open for availability
            }

            string responseBody = await response.Content.ReadAsStringAsync(ct);
            using JsonDocument doc = JsonDocument.Parse(responseBody);

            bool success = doc.RootElement.TryGetProperty("success", out JsonElement successElement)
                && successElement.GetBoolean();

            if (!success && doc.RootElement.TryGetProperty("error-codes", out JsonElement errorsElement))
            {
                string[] errors = errorsElement.EnumerateArray()
                    .Select(e => e.GetString() ?? string.Empty)
                    .ToArray();
                _logger.LogWarning("reCAPTCHA verification failed: {Errors}", string.Join(", ", errors));
            }

            return success;
        }
        catch (HttpRequestException ex)
        {
            _logger.LogWarning(ex, "reCAPTCHA API request failed, failing open");
            return true; // Fail-open for availability
        }
        catch (TaskCanceledException ex)
        {
            _logger.LogWarning(ex, "reCAPTCHA API request timed out, failing open");
            return true; // Fail-open for availability
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "Unexpected error verifying CAPTCHA, failing open");
            return true; // Fail-open for availability
        }
    }
}
