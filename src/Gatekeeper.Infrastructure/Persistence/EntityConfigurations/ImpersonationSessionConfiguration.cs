using Gatekeeper.Core.Models;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Metadata.Builders;

namespace Gatekeeper.Infrastructure.Persistence.EntityConfigurations;

/// <summary>
/// EF Core entity configuration for <see cref="ImpersonationSession"/>.
/// </summary>
public sealed class ImpersonationSessionConfiguration : IEntityTypeConfiguration<ImpersonationSession>
{
    /// <inheritdoc />
    public void Configure(EntityTypeBuilder<ImpersonationSession> builder)
    {
        builder.ToTable("impersonation_sessions");

        builder.HasKey(s => s.Id);

        builder.Property(s => s.TenantId).IsRequired();
        builder.Property(s => s.AdminUserId).IsRequired();
        builder.Property(s => s.TargetUserId).IsRequired();
        builder.Property(s => s.ClientId).HasMaxLength(256).IsRequired();
        builder.Property(s => s.AccessTokenHash).HasMaxLength(128).IsRequired();
        builder.Property(s => s.IsActive).IsRequired();
        builder.Property(s => s.RevokedReason).HasMaxLength(500);
        builder.Property(s => s.CreatedAt).IsRequired();
        builder.Property(s => s.ExpiresAt).IsRequired();

        // Index on AdminUserId for querying sessions by admin
        builder.HasIndex(s => s.AdminUserId);

        // Index on TargetUserId for querying sessions by impersonated user
        builder.HasIndex(s => s.TargetUserId);

        // Index on IsActive for filtering active sessions
        builder.HasIndex(s => s.IsActive);

        builder.HasOne(s => s.AdminUser)
            .WithMany()
            .HasForeignKey(s => s.AdminUserId)
            .OnDelete(DeleteBehavior.Restrict);

        builder.HasOne(s => s.TargetUser)
            .WithMany()
            .HasForeignKey(s => s.TargetUserId)
            .OnDelete(DeleteBehavior.Restrict);
    }
}
