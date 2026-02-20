using Gatekeeper.Core.Interfaces;
using Gatekeeper.Core.Models;
using Gatekeeper.Infrastructure.Persistence;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Logging;

namespace Gatekeeper.Infrastructure.Services;

/// <summary>
/// EF Core / PostgreSQL implementation of <see cref="IUserStore"/>.
/// All persistence operations are delegated to <see cref="GatekeeperDbContext"/>.
/// Password verification is NOT performed here — the store only retrieves users.
/// The calling service is responsible for invoking <see cref="IPasswordHasher"/> after retrieval.
/// </summary>
public sealed class DatabaseUserStore : IUserStore
{
    private readonly GatekeeperDbContext _db;
    private readonly ILogger<DatabaseUserStore> _logger;

    /// <summary>
    /// Initializes a new instance of <see cref="DatabaseUserStore"/>.
    /// </summary>
    public DatabaseUserStore(GatekeeperDbContext db, ILogger<DatabaseUserStore> logger)
    {
        _db = db;
        _logger = logger;
    }

    /// <inheritdoc />
    public async Task<User?> FindByIdAsync(Guid userId, CancellationToken ct)
    {
        return await _db.Users
            .Include(u => u.Credentials)
            .FirstOrDefaultAsync(u => u.Id == userId, ct);
    }

    /// <inheritdoc />
    public async Task<User?> FindByUsernameAsync(string username, CancellationToken ct)
    {
        return await _db.Users
            .Include(u => u.Credentials)
            .FirstOrDefaultAsync(u => u.Username == username, ct);
    }

    /// <inheritdoc />
    public async Task<User?> FindByEmailAsync(string email, CancellationToken ct)
    {
        return await _db.Users
            .Include(u => u.Credentials)
            .FirstOrDefaultAsync(u => u.Email == email, ct);
    }

    /// <inheritdoc />
    public async Task<User> CreateAsync(User user, CancellationToken ct)
    {
        DateTimeOffset now = DateTimeOffset.UtcNow;
        user.CreatedAt = now;
        user.UpdatedAt = now;

        _db.Users.Add(user);
        await _db.SaveChangesAsync(ct);

        _logger.LogInformation("Created user {Username} ({UserId})", user.Username, user.Id);
        return user;
    }

    /// <inheritdoc />
    public async Task<User> UpdateAsync(User user, CancellationToken ct)
    {
        user.UpdatedAt = DateTimeOffset.UtcNow;
        _db.Users.Update(user);
        await _db.SaveChangesAsync(ct);

        _logger.LogInformation("Updated user {Username} ({UserId})", user.Username, user.Id);
        return user;
    }

    /// <inheritdoc />
    public async Task DeleteAsync(Guid userId, CancellationToken ct)
    {
        User? user = await _db.Users.FindAsync([userId], ct);
        if (user is null)
            return;

        _db.Users.Remove(user);
        await _db.SaveChangesAsync(ct);

        _logger.LogInformation("Deleted user {Username} ({UserId})", user.Username, userId);
    }

    /// <inheritdoc />
    /// <remarks>
    /// This method locates the user by username only. It does NOT verify the password.
    /// The <paramref name="passwordHash"/> parameter is accepted to satisfy the interface contract
    /// but is intentionally unused — callers must verify the credential via <see cref="IPasswordHasher"/>
    /// after receiving the returned <see cref="User"/> instance.
    /// </remarks>
    public async Task<User?> AuthenticateAsync(string username, string passwordHash, CancellationToken ct)
    {
        // TODO:HOOK:PRE_AUTHENTICATE — Phase 7: Pre-authentication hook for custom stores
        return await _db.Users
            .Include(u => u.Credentials)
            .FirstOrDefaultAsync(u => u.Username == username, ct);
    }

    /// <inheritdoc />
    /// <remarks>
    /// The <paramref name="provider"/> is matched against <see cref="Core.Models.IdentityProvider.Name"/>
    /// (the internal name, e.g. "google", "planning_center"), not the display name.
    /// </remarks>
    public async Task<User?> FindByExternalIdAsync(string provider, string externalId, CancellationToken ct)
    {
        Guid? identityProviderId = await _db.IdentityProviders
            .Where(idp => idp.Name == provider)
            .Select(idp => (Guid?)idp.Id)
            .FirstOrDefaultAsync(ct);

        if (identityProviderId is null)
            return null;

        UserExternalId? externalLink = await _db.UserExternalIds
            .Include(e => e.User)
                .ThenInclude(u => u.Credentials)
            .FirstOrDefaultAsync(
                e => e.IdentityProviderId == identityProviderId.Value
                  && e.ExternalSubject == externalId,
                ct);

        return externalLink?.User;
    }

    /// <inheritdoc />
    public async Task<IReadOnlyList<User>> SearchAsync(
        Guid tenantId, string query, int page, int pageSize, CancellationToken ct)
    {
        string lowerQuery = query.ToLowerInvariant();

        return await _db.Users
            .Where(u => u.TenantId == tenantId
                && (u.Username.ToLower().Contains(lowerQuery)
                    || u.Email.ToLower().Contains(lowerQuery)
                    || (u.DisplayName != null && u.DisplayName.ToLower().Contains(lowerQuery))))
            .OrderBy(u => u.Username)
            .Skip((page - 1) * pageSize)
            .Take(pageSize)
            .ToListAsync(ct);
    }

    /// <inheritdoc />
    public async Task<bool> ExistsByEmailAsync(string email, CancellationToken ct)
    {
        return await _db.Users.AnyAsync(u => u.Email == email, ct);
    }
}
