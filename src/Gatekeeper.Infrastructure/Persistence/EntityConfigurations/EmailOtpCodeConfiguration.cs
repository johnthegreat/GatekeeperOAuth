using Gatekeeper.Core.Models;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Metadata.Builders;

namespace Gatekeeper.Infrastructure.Persistence.EntityConfigurations;

/// <summary>
/// EF Core configuration for <see cref="EmailOtpCode"/>.
/// </summary>
public sealed class EmailOtpCodeConfiguration : IEntityTypeConfiguration<EmailOtpCode>
{
    public void Configure(EntityTypeBuilder<EmailOtpCode> builder)
    {
        builder.ToTable("email_otp_codes");

        builder.HasKey(e => e.Id);

        builder.Property(e => e.CodeHash)
            .IsRequired()
            .HasMaxLength(128);

        builder.Property(e => e.Email)
            .IsRequired()
            .HasMaxLength(256);

        builder.HasIndex(e => new { e.Email, e.CodeHash });

        builder.HasIndex(e => e.UserId);

        builder.HasIndex(e => e.ExpiresAt);

        builder.Ignore(e => e.IsExpired);

        builder.Ignore(e => e.IsInvalidated);

        builder.HasOne(e => e.User)
            .WithMany()
            .HasForeignKey(e => e.UserId)
            .OnDelete(DeleteBehavior.Cascade);
    }
}
