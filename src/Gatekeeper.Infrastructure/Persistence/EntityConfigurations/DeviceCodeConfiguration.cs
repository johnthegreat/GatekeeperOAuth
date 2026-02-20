using Gatekeeper.Core.Models;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Metadata.Builders;

namespace Gatekeeper.Infrastructure.Persistence.EntityConfigurations;

public sealed class DeviceCodeConfiguration : IEntityTypeConfiguration<DeviceCode>
{
    public void Configure(EntityTypeBuilder<DeviceCode> builder)
    {
        builder.ToTable("device_codes");

        builder.HasKey(dc => dc.Id);
        builder.Property(dc => dc.DeviceCodeHash).HasMaxLength(128).IsRequired();
        builder.Property(dc => dc.UserCode).HasMaxLength(16).IsRequired();
        builder.Property(dc => dc.Scopes).HasMaxLength(2048).IsRequired();
        builder.Property(dc => dc.Status).HasConversion<string>().HasMaxLength(16);

        builder.HasIndex(dc => dc.DeviceCodeHash).IsUnique();
        builder.HasIndex(dc => dc.UserCode).IsUnique();
        builder.HasIndex(dc => dc.ExpiresAt);

        builder.HasOne(dc => dc.Client).WithMany().HasForeignKey(dc => dc.ClientId).OnDelete(DeleteBehavior.Cascade);
        builder.HasOne(dc => dc.User).WithMany().HasForeignKey(dc => dc.UserId).OnDelete(DeleteBehavior.Cascade);
        builder.HasOne(dc => dc.Tenant).WithMany().HasForeignKey(dc => dc.TenantId).OnDelete(DeleteBehavior.Cascade);
    }
}
