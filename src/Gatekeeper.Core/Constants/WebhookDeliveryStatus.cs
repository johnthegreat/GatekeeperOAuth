namespace Gatekeeper.Core.Constants;

/// <summary>
/// Status of a webhook delivery attempt.
/// </summary>
public enum WebhookDeliveryStatus
{
    /// <summary>Delivery is pending and has not yet been attempted.</summary>
    Pending,

    /// <summary>Delivery was successful.</summary>
    Success,

    /// <summary>Delivery failed after all retry attempts.</summary>
    Failed
}
