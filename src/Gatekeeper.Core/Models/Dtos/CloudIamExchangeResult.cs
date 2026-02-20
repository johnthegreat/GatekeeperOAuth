namespace Gatekeeper.Core.Models.Dtos;

/// <summary>
/// Result of a cloud IAM token exchange operation.
/// </summary>
/// <param name="Success">Whether the exchange succeeded.</param>
/// <param name="Provider">The cloud provider used.</param>
/// <param name="AccessKeyId">AWS: Access Key ID. Azure/GCP: null.</param>
/// <param name="SecretAccessKey">AWS: Secret Access Key. Azure/GCP: null.</param>
/// <param name="SessionToken">AWS: Session Token. Azure: Access Token. GCP: Access Token.</param>
/// <param name="Expiration">When the credentials expire.</param>
/// <param name="Error">Error code if failed.</param>
/// <param name="ErrorDescription">Human-readable error description if failed.</param>
public sealed record CloudIamExchangeResult(
    bool Success,
    string? Provider = null,
    string? AccessKeyId = null,
    string? SecretAccessKey = null,
    string? SessionToken = null,
    DateTimeOffset? Expiration = null,
    string? Error = null,
    string? ErrorDescription = null
);
