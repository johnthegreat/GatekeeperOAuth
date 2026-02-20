namespace Gatekeeper.Server.Configuration;

/// <summary>
/// Server-level configuration options for JWE (JSON Web Encryption) per RFC 7516.
/// Bound from the "GATEKEEPER:JWE" configuration section.
/// </summary>
public sealed class JweOptions
{
    /// <summary>Configuration section name for binding.</summary>
    public const string SectionName = "GATEKEEPER:JWE";

    /// <summary>
    /// Whether JWE token encryption is enabled server-wide.
    /// When disabled, all encryption requests return the original JWS unchanged.
    /// </summary>
    public bool Enabled { get; set; } = true;

    /// <summary>
    /// Default content encryption algorithm when a client specifies a key management
    /// algorithm but does not specify a content encryption algorithm.
    /// </summary>
    public string DefaultContentEncryption { get; set; } = "A256GCM";

    /// <summary>
    /// Allowed key management algorithms. Requests specifying an algorithm
    /// not in this list will be rejected.
    /// </summary>
    public string[] AllowedAlgorithms { get; set; } =
    [
        "RSA-OAEP",
        "RSA-OAEP-256",
        "ECDH-ES",
        "ECDH-ES+A128KW",
        "ECDH-ES+A256KW",
        "A128KW",
        "A256KW"
    ];

    /// <summary>
    /// Allowed content encryption algorithms. Requests specifying an algorithm
    /// not in this list will be rejected.
    /// </summary>
    public string[] AllowedContentEncryptions { get; set; } =
    [
        "A128CBC-HS256",
        "A256CBC-HS512",
        "A128GCM",
        "A256GCM"
    ];
}
