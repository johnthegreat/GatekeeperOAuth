namespace Gatekeeper.Core.Models;

/// <summary>
/// Join entity linking a client to an allowed scope.
/// </summary>
public sealed class ClientScope
{
    /// <summary>Unique identifier.</summary>
    public Guid Id { get; set; }

    /// <summary>FK to the client.</summary>
    public Guid ClientId { get; set; }

    /// <summary>FK to the scope.</summary>
    public Guid ScopeId { get; set; }

    /// <summary>Timestamp when this scope was assigned.</summary>
    public DateTimeOffset CreatedAt { get; set; }

    /// <summary>Navigation to client.</summary>
    public Client Client { get; set; } = null!;

    /// <summary>Navigation to scope.</summary>
    public Scope Scope { get; set; } = null!;
}
