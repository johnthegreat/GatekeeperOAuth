using Gatekeeper.Core.Constants;
using Gatekeeper.Core.Interfaces;
using Gatekeeper.Core.Models;
using Gatekeeper.Infrastructure.Persistence;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Logging;

namespace Gatekeeper.Infrastructure.Services;

/// <summary>
/// User management service — CRUD, credential validation, login tracking.
/// </summary>
public sealed class UserService : IUserService
{
    private readonly GatekeeperDbContext _db;
    private readonly IPasswordHasher _passwordHasher;
    private readonly int _lockoutThreshold;
    private readonly int _lockoutDurationMinutes;
    private readonly ILogger<UserService> _logger;

    public UserService(
        GatekeeperDbContext db,
        IPasswordHasher passwordHasher,
        int lockoutThreshold,
        int lockoutDurationMinutes,
        ILogger<UserService> logger)
    {
        _db = db;
        _passwordHasher = passwordHasher;
        _lockoutThreshold = lockoutThreshold;
        _lockoutDurationMinutes = lockoutDurationMinutes;
        _logger = logger;
    }

    /// <inheritdoc />
    public async Task<User?> FindByIdAsync(Guid id, CancellationToken ct)
    {
        return await _db.Users
            .Include(u => u.Credentials)
            .FirstOrDefaultAsync(u => u.Id == id, ct);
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
    public async Task<IReadOnlyList<User>> ListAsync(
        Guid tenantId, int page, int pageSize, CancellationToken ct)
    {
        return await _db.Users
            .Where(u => u.TenantId == tenantId)
            .OrderBy(u => u.Username)
            .Skip((page - 1) * pageSize)
            .Take(pageSize)
            .ToListAsync(ct);
    }

    /// <inheritdoc />
    public async Task<User> CreateAsync(User user, string password, CancellationToken ct)
    {
        DateTimeOffset now = DateTimeOffset.UtcNow;
        user.Id = Guid.NewGuid();
        user.CreatedAt = now;
        user.UpdatedAt = now;
        user.Status = UserStatus.Active;
        user.IsActive = true;

        string hashedPassword = _passwordHasher.HashPassword(password);
        var credential = new UserCredential
        {
            Id = Guid.NewGuid(),
            UserId = user.Id,
            CredentialType = CredentialType.Password,
            HashedValue = hashedPassword,
            IsActive = true,
            CreatedAt = now,
            UpdatedAt = now
        };

        user.Credentials.Add(credential);

        _db.Users.Add(user);
        await _db.SaveChangesAsync(ct);

        _logger.LogInformation(
            "Created user {Username} ({UserId})", user.Username, user.Id);

        return user;
    }

    /// <inheritdoc />
    public async Task<User> UpdateAsync(User user, CancellationToken ct)
    {
        user.UpdatedAt = DateTimeOffset.UtcNow;
        _db.Users.Update(user);
        await _db.SaveChangesAsync(ct);

        _logger.LogInformation("Updated user {Username}", user.Username);
        return user;
    }

    /// <inheritdoc />
    public async Task DeleteAsync(Guid id, CancellationToken ct)
    {
        User? user = await _db.Users.FindAsync([id], ct);
        if (user is null)
            return;

        _db.Users.Remove(user);
        await _db.SaveChangesAsync(ct);

        _logger.LogInformation("Deleted user {Username} ({UserId})", user.Username, user.Id);
    }

    /// <inheritdoc />
    public async Task<bool> ValidatePasswordAsync(
        Guid userId, string password, CancellationToken ct)
    {
        UserCredential? credential = await _db.UserCredentials
            .FirstOrDefaultAsync(
                c => c.UserId == userId
                    && c.CredentialType == CredentialType.Password
                    && c.IsActive,
                ct);

        if (credential is null)
            return false;

        bool valid = _passwordHasher.VerifyPassword(password, credential.HashedValue);

        // Check if rehash is needed (algorithm upgrade).
        if (valid && _passwordHasher.NeedsRehash(credential.HashedValue))
        {
            credential.HashedValue = _passwordHasher.HashPassword(password);
            credential.UpdatedAt = DateTimeOffset.UtcNow;
            await _db.SaveChangesAsync(ct);

            _logger.LogInformation("Rehashed password for user {UserId}", userId);
        }

        return valid;
    }

    /// <inheritdoc />
    public async Task RecordLoginFailureAsync(Guid userId, CancellationToken ct)
    {
        User? user = await _db.Users.FindAsync([userId], ct);
        if (user is null)
            return;

        user.FailedLoginCount++;

        if (user.FailedLoginCount >= _lockoutThreshold)
        {
            user.LockedUntil = DateTimeOffset.UtcNow.AddMinutes(_lockoutDurationMinutes);
            user.Status = UserStatus.Locked;

            _logger.LogWarning(
                "User {UserId} locked after {Count} failed login attempts",
                userId, user.FailedLoginCount);
        }

        await _db.SaveChangesAsync(ct);
    }

    /// <inheritdoc />
    public async Task RecordLoginSuccessAsync(Guid userId, CancellationToken ct)
    {
        User? user = await _db.Users.FindAsync([userId], ct);
        if (user is null)
            return;

        user.FailedLoginCount = 0;
        user.LockedUntil = null;
        user.LastLoginAt = DateTimeOffset.UtcNow;

        if (user.Status == UserStatus.Locked)
            user.Status = UserStatus.Active;

        await _db.SaveChangesAsync(ct);
    }
}
