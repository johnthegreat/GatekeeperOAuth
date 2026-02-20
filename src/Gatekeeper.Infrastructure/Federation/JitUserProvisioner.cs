using System.Security.Cryptography;
using Gatekeeper.Core.Constants;
using Gatekeeper.Core.Events;
using Gatekeeper.Core.Interfaces;
using Gatekeeper.Core.Models;
using Gatekeeper.Core.Models.Dtos;
using Gatekeeper.Infrastructure.Persistence;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Logging;

namespace Gatekeeper.Infrastructure.Federation;

/// <summary>
/// Just-In-Time (JIT) user provisioner for external IdP logins.
/// Links existing users by email or creates new accounts.
/// </summary>
public sealed class JitUserProvisioner
{
    private readonly GatekeeperDbContext _db;
    private readonly IUserService _userService;
    private readonly IAccountLinkingService _accountLinkingService;
    private readonly IEventPublisher _eventPublisher;
    private readonly bool _autoLinkAccountsByEmail;
    private readonly bool _requireEmailVerificationForLinking;
    private readonly ILogger<JitUserProvisioner> _logger;

    public JitUserProvisioner(
        GatekeeperDbContext db,
        IUserService userService,
        IAccountLinkingService accountLinkingService,
        IEventPublisher eventPublisher,
        bool autoLinkAccountsByEmail,
        bool requireEmailVerificationForLinking,
        ILogger<JitUserProvisioner> logger)
    {
        _db = db;
        _userService = userService;
        _accountLinkingService = accountLinkingService;
        _eventPublisher = eventPublisher;
        _autoLinkAccountsByEmail = autoLinkAccountsByEmail;
        _requireEmailVerificationForLinking = requireEmailVerificationForLinking;
        _logger = logger;
    }

    /// <summary>
    /// Provisions or updates a user from an external authentication result.
    /// </summary>
    public async Task<User> ProvisionOrUpdateAsync(
        ExternalAuthResult authResult, Guid providerId, Guid tenantId, CancellationToken ct)
    {
        // Check for existing linkage
        UserExternalId? existingLink = await _db.UserExternalIds
            .Include(e => e.User)
            .FirstOrDefaultAsync(e =>
                e.IdentityProviderId == providerId
                && e.ExternalSubject == authResult.Subject, ct);

        if (existingLink is not null)
        {
            // Update claims
            existingLink.ExternalEmail = authResult.Email;
            existingLink.ExternalDisplayName = authResult.DisplayName;
            existingLink.LastUsedAt = DateTimeOffset.UtcNow;
            await _db.SaveChangesAsync(ct);

            _logger.LogInformation("Updated external link for user {UserId}, provider {ProviderId}",
                existingLink.UserId, providerId);

            return existingLink.User;
        }

        // Check for email match (only if auto-linking is enabled)
        User? existingUser = null;
        if (_autoLinkAccountsByEmail && !string.IsNullOrEmpty(authResult.Email))
        {
            // Check if email verification is required
            bool emailVerified = authResult.Claims?.ContainsKey("email_verified") == true
                && authResult.Claims["email_verified"] == "true";

            bool canAutoLink = !_requireEmailVerificationForLinking || emailVerified;

            if (canAutoLink)
            {
                existingUser = await _userService.FindByEmailAsync(authResult.Email, ct);
            }
            else
            {
                _logger.LogWarning(
                    "Email-based auto-linking skipped for {Email}: email not verified by provider",
                    authResult.Email);
            }
        }

        if (existingUser is not null)
        {
            // Use AccountLinkingService to link to existing user
            UserExternalId link = await _accountLinkingService.LinkAccountAsync(
                existingUser.Id,
                providerId,
                authResult.Subject,
                authResult.Email,
                authResult.DisplayName,
                ct);

            // Update last used timestamp since this is an active authentication
            link.LastUsedAt = DateTimeOffset.UtcNow;
            await _db.SaveChangesAsync(ct);

            _logger.LogInformation(
                "Auto-linked external IdP {ProviderId} to existing user {UserId} by email match",
                providerId, existingUser.Id);

            return existingUser;
        }

        // Create new user
        string username = authResult.Email ?? $"ext_{authResult.Subject}";
        string randomPassword = Convert.ToBase64String(RandomNumberGenerator.GetBytes(32));

        var newUser = new User
        {
            TenantId = tenantId,
            Username = username,
            Email = authResult.Email ?? "",
            DisplayName = authResult.DisplayName,
            EmailVerified = true, // Verified via external IdP
            Status = UserStatus.Active,
            IsActive = true
        };

        User created = await _userService.CreateAsync(newUser, randomPassword, ct);

        // Create external link using AccountLinkingService
        UserExternalId externalLink = await _accountLinkingService.LinkAccountAsync(
            created.Id,
            providerId,
            authResult.Subject,
            authResult.Email,
            authResult.DisplayName,
            ct);

        // Update last used timestamp since this is an active authentication
        externalLink.LastUsedAt = DateTimeOffset.UtcNow;
        await _db.SaveChangesAsync(ct);

        await _eventPublisher.PublishAsync(new DomainEvent(
            Guid.NewGuid(),
            EventType.UserRegistered,
            tenantId,
            ActorType.System,
            null,
            "User",
            created.Id.ToString(),
            DateTimeOffset.UtcNow,
            null,
            new Dictionary<string, object>
            {
                ["source"] = "jit_provisioning",
                ["provider_id"] = providerId.ToString()
            }), ct);

        _logger.LogInformation("JIT-provisioned new user {UserId} from external IdP", created.Id);

        return created;
    }
}
