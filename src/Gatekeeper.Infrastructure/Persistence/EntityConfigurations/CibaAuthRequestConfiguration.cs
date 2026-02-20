using Gatekeeper.Core.Models;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Metadata.Builders;

namespace Gatekeeper.Infrastructure.Persistence.EntityConfigurations;

/// <summary>
/// EF Core entity configuration for <see cref="CibaAuthRequest"/>.
/// </summary>
public sealed class CibaAuthRequestConfiguration : IEntityTypeConfiguration<CibaAuthRequest>
{
    /// <inheritdoc />
    public void Configure(EntityTypeBuilder<CibaAuthRequest> builder)
    {
        builder.ToTable("ciba_auth_requests");

        builder.HasKey(r => r.Id);

        builder.Property(r => r.AuthReqId).IsRequired().HasMaxLength(256);
        builder.Property(r => r.Scope).IsRequired().HasMaxLength(2048);
        builder.Property(r => r.BindingMessage).HasMaxLength(128);
        builder.Property(r => r.UserCode).HasMaxLength(128);
        builder.Property(r => r.ClientNotificationToken).HasMaxLength(1024);

        builder.Property(r => r.Status)
            .IsRequired()
            .HasConversion<string>()
            .HasMaxLength(32);

        builder.Property(r => r.NotificationMode)
            .IsRequired()
            .HasConversion<string>()
            .HasMaxLength(16);

        builder.Property(r => r.ExpiresAt).IsRequired();
        builder.Property(r => r.CreatedAt).IsRequired();

        // auth_req_id must be globally unique for token endpoint lookups.
        builder.HasIndex(r => r.AuthReqId).IsUnique();

        builder.HasIndex(r => r.ClientId);
        builder.HasIndex(r => r.TenantId);
        builder.HasIndex(r => r.Status);
        builder.HasIndex(r => new { r.ClientId, r.Status });
        builder.HasIndex(r => r.ExpiresAt);
    }
}
