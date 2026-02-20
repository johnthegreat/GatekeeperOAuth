using Gatekeeper.Core.Models.Dtos;

namespace Gatekeeper.Core.Interfaces;

/// <summary>
/// Pluggable handler for a specific RAR (Rich Authorization Request)
/// authorization detail type, as defined in RFC 9396.
/// Each distinct <c>type</c> value in an <c>authorization_details</c> parameter
/// must have a corresponding registered implementation.
/// </summary>
/// <remarks>
/// Adding support for a new authorization detail type requires only implementing
/// this interface and registering the implementation via DI. The <see cref="IRarService"/>
/// discovers all registered handlers and routes validation by <see cref="Type"/>.
/// </remarks>
public interface IRarTypeHandler
{
    /// <summary>
    /// The <c>type</c> string this handler is responsible for
    /// (e.g. "payment_initiation", "account_information").
    /// Must match the <c>type</c> field in the <c>authorization_details</c> object exactly.
    /// </summary>
    string Type { get; }

    /// <summary>
    /// Performs type-specific validation of the supplied authorization detail.
    /// This is called after structural validation (required fields, JSON schema) has
    /// already passed.
    /// </summary>
    /// <remarks>
    /// Implementations should verify that:
    /// <list type="bullet">
    ///   <item>Required type-specific fields are present and well-formed.</item>
    ///   <item>Requested locations and actions are within supported values.</item>
    ///   <item>Business rules specific to this authorization type are satisfied.</item>
    /// </list>
    /// Per the fail-secure architecture rule, any ambiguous or unexpected input
    /// must result in a return value of <c>false</c>, not an exception.
    /// </remarks>
    /// <param name="detail">The authorization detail object to validate.</param>
    /// <param name="ct">Cancellation token.</param>
    /// <returns><c>true</c> if the detail is valid; <c>false</c> otherwise.</returns>
    Task<bool> ValidateAsync(AuthorizationDetailDto detail, CancellationToken ct);
}
