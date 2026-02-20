using Gatekeeper.Core.Models;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Metadata.Builders;

namespace Gatekeeper.Infrastructure.Persistence.EntityConfigurations;

public sealed class MfaRememberDeviceConfiguration : IEntityTypeConfiguration<MfaRememberDevice>
{
    public void Configure(EntityTypeBuilder<MfaRememberDevice> builder)
    {
        builder.ToTable("mfa_remember_devices");

        builder.HasKey(mrd => mrd.Id);
        builder.Property(mrd => mrd.DeviceFingerprint).HasMaxLength(512).IsRequired();
        builder.Property(mrd => mrd.UserAgent).HasMaxLength(1024);
        builder.Property(mrd => mrd.IpAddress).HasMaxLength(45);

        builder.HasIndex(mrd => new { mrd.UserId, mrd.DeviceFingerprint }).IsUnique();
        builder.HasIndex(mrd => mrd.ExpiresAt);

        builder.HasOne(mrd => mrd.User).WithMany(u => u.MfaRememberDevices).HasForeignKey(mrd => mrd.UserId).OnDelete(DeleteBehavior.Cascade);
    }
}
