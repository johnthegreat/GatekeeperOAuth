namespace Gatekeeper.Server.Configuration;

/// <summary>
/// Configuration for CAPTCHA verification (Google reCAPTCHA, hCaptcha, Cloudflare Turnstile, etc.).
/// </summary>
public sealed class CaptchaOptions
{
    /// <summary>Whether CAPTCHA is enabled for registration and login endpoints.</summary>
    public bool Enabled { get; set; } = false;

    /// <summary>CAPTCHA provider type (recaptcha, hcaptcha, turnstile).</summary>
    public string Provider { get; set; } = "recaptcha";

    /// <summary>Site key (public key) for client-side CAPTCHA widget.</summary>
    public string SiteKey { get; set; } = string.Empty;

    /// <summary>Secret key for server-side CAPTCHA verification.</summary>
    public string SecretKey { get; set; } = string.Empty;

    /// <summary>Minimum score threshold for reCAPTCHA v3 (0.0 to 1.0, default 0.5).</summary>
    public double MinScore { get; set; } = 0.5;
}
