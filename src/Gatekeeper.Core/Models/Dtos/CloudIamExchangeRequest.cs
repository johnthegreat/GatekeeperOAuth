namespace Gatekeeper.Core.Models.Dtos;

/// <summary>
/// Request to exchange a Gatekeeper access token for cloud-native credentials.
/// </summary>
/// <param name="SubjectToken">The Gatekeeper access token to exchange.</param>
/// <param name="Provider">Target cloud provider (aws, azure, gcp).</param>
/// <param name="RoleArn">AWS: IAM Role ARN. Azure: Resource URI. GCP: Service account email.</param>
/// <param name="SessionName">Optional session name for the cloud credentials.</param>
/// <param name="DurationSeconds">Optional credential duration (default provider-specific).</param>
public sealed record CloudIamExchangeRequest(
    string SubjectToken,
    string Provider,
    string? RoleArn = null,
    string? SessionName = null,
    int? DurationSeconds = null
);
