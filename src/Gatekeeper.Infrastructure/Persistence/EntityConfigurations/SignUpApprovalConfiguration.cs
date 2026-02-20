using Gatekeeper.Core.Models;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Metadata.Builders;

namespace Gatekeeper.Infrastructure.Persistence.EntityConfigurations;

/// <summary>
/// EF Core entity configuration for <see cref="SignUpApproval"/>.
/// </summary>
public sealed class SignUpApprovalConfiguration : IEntityTypeConfiguration<SignUpApproval>
{
    /// <inheritdoc />
    public void Configure(EntityTypeBuilder<SignUpApproval> builder)
    {
        builder.ToTable("signup_approvals");

        builder.HasKey(a => a.Id);

        builder.Property(a => a.Email)
            .HasMaxLength(320)
            .IsRequired();

        builder.Property(a => a.DisplayName)
            .HasMaxLength(256);

        builder.Property(a => a.Status)
            .IsRequired();

        builder.Property(a => a.ReviewerNotes)
            .HasMaxLength(2000);

        builder.Property(a => a.ReviewedByUserId);

        builder.Property(a => a.RequestedAt)
            .IsRequired();

        builder.Property(a => a.ReviewedAt);

        // RegistrationData is an arbitrary JSON blob — no length cap enforced at DB level.
        builder.Property(a => a.RegistrationData);

        builder.Property(a => a.TenantId);

        // Index on Status — primary filter for admin list queries.
        builder.HasIndex(a => a.Status);

        // Index on TenantId — supports tenant-scoped filtering.
        builder.HasIndex(a => a.TenantId);

        // Index on Email — supports duplicate-request detection and lookup by email.
        builder.HasIndex(a => a.Email);
    }
}
