namespace Gatekeeper.Core.Constants;

/// <summary>
/// Specifies the certificate-based authentication mode required for a client or tenant.
/// </summary>
public enum CertificateAuthMethod
{
    /// <summary>
    /// No client certificate is required or expected.
    /// </summary>
    None = 0,

    /// <summary>
    /// A client certificate may be presented but is not required.
    /// If provided, it will be validated and used for authentication.
    /// </summary>
    Optional = 1,

    /// <summary>
    /// A valid client certificate must be presented for authentication to succeed.
    /// </summary>
    Required = 2
}
