namespace Gatekeeper.Core.Constants;

/// <summary>
/// Enumerates the input field types available in the form builder.
/// </summary>
public enum FormFieldType
{
    /// <summary>Single-line text input.</summary>
    Text = 0,

    /// <summary>Email address input with browser-native validation.</summary>
    Email = 1,

    /// <summary>Password input (masked).</summary>
    Password = 2,

    /// <summary>Dropdown / select list.</summary>
    Select = 3,

    /// <summary>Boolean checkbox.</summary>
    Checkbox = 4,

    /// <summary>Radio button group (mutually-exclusive options).</summary>
    Radio = 5,

    /// <summary>Hidden field (not rendered to the user).</summary>
    Hidden = 6,

    /// <summary>Phone number input.</summary>
    Phone = 7,

    /// <summary>Date picker input.</summary>
    Date = 8,

    /// <summary>Multi-line text area.</summary>
    TextArea = 9,

    /// <summary>OAuth consent scope checkbox (auto-generated from requested scopes).</summary>
    OAuthConsent = 10
}
