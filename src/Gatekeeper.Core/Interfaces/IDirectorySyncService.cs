using Gatekeeper.Core.Models;

namespace Gatekeeper.Core.Interfaces;

/// <summary>
/// Orchestrates directory synchronization between an LDAP/AD source and the
/// Gatekeeper user store. Provisions, updates, and deprovisions accounts and
/// groups based on the remote directory state.
/// </summary>
public interface IDirectorySyncService
{
    /// <summary>
    /// Runs a directory synchronization for the specified LDAP connection.
    /// </summary>
    /// <remarks>
    /// When <paramref name="fullSync"/> is <c>true</c>, all directory entries are
    /// re-evaluated and users absent from the directory are disabled.
    /// When <c>false</c>, only entries modified since the last sync are processed
    /// (delta/incremental sync using directory change timestamps or cookies).
    /// </remarks>
    /// <param name="connectionId">Identifier of the <c>LdapConnectionConfig</c> to sync.</param>
    /// <param name="fullSync">
    /// <c>true</c> to perform a full reconciliation; <c>false</c> for an incremental sync.
    /// </param>
    /// <param name="ct">Cancellation token.</param>
    /// <returns>
    /// A <see cref="DirectorySyncResult"/> record describing what was created, updated,
    /// and disabled, plus any error details.
    /// </returns>
    Task<DirectorySyncResult> SyncAsync(Guid connectionId, bool fullSync, CancellationToken ct);

    /// <summary>
    /// Retrieves the most recent <see cref="DirectorySyncResult"/> for the given connection.
    /// </summary>
    /// <param name="connectionId">Identifier of the <c>LdapConnectionConfig</c>.</param>
    /// <param name="ct">Cancellation token.</param>
    /// <returns>
    /// The most recent <see cref="DirectorySyncResult"/>, or <c>null</c> if no sync
    /// has ever been run for this connection.
    /// </returns>
    Task<DirectorySyncResult?> GetLastSyncResultAsync(Guid connectionId, CancellationToken ct);
}
