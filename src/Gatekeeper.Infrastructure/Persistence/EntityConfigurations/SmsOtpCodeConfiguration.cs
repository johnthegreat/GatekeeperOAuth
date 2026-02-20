using Gatekeeper.Core.Models;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Metadata.Builders;

namespace Gatekeeper.Infrastructure.Persistence.EntityConfigurations;

/// <summary>
/// EF Core entity configuration for <see cref="SmsOtpCode"/>.
/// </summary>
public sealed class SmsOtpCodeConfiguration : IEntityTypeConfiguration<SmsOtpCode>
{
    /// <inheritdoc />
    public void Configure(EntityTypeBuilder<SmsOtpCode> builder)
    {
        builder.ToTable("sms_otp_codes");

        builder.HasKey(s => s.Id);

        builder.Property(s => s.PhoneNumber).HasMaxLength(20).IsRequired();
        builder.Property(s => s.CodeHash).HasMaxLength(128).IsRequired();
        builder.Property(s => s.AttemptCount).IsRequired();
        builder.Property(s => s.CreatedAt).IsRequired();
        builder.Property(s => s.ExpiresAt).IsRequired();

        // Composite index for the hot verification path: look up by phone + hash
        builder.HasIndex(s => new { s.PhoneNumber, s.CodeHash });

        // Fast lookup of all OTPs for a user (invalidation on re-send)
        builder.HasIndex(s => s.UserId);

        // Supports cleanup of expired OTP records via background job
        builder.HasIndex(s => s.ExpiresAt);

        builder.HasOne(s => s.User)
            .WithMany()
            .HasForeignKey(s => s.UserId)
            .OnDelete(DeleteBehavior.Cascade);
    }
}
