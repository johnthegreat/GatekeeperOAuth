using Gatekeeper.Core.Models;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Metadata.Builders;

namespace Gatekeeper.Infrastructure.Persistence.EntityConfigurations;

/// <summary>
/// EF Core entity configuration for <see cref="DeviceFingerprint"/>.
/// </summary>
public sealed class DeviceFingerprintConfiguration : IEntityTypeConfiguration<DeviceFingerprint>
{
    /// <inheritdoc />
    public void Configure(EntityTypeBuilder<DeviceFingerprint> builder)
    {
        builder.ToTable("device_fingerprints");

        builder.HasKey(d => d.Id);

        // FingerprintHash is a 64-char lowercase hex SHA-256; cap at 128 for safety headroom.
        builder.Property(d => d.FingerprintHash).HasMaxLength(128).IsRequired();

        builder.Property(d => d.UserAgent).HasMaxLength(512);
        builder.Property(d => d.AcceptLanguage).HasMaxLength(256);
        builder.Property(d => d.ClientHints).HasMaxLength(512);
        builder.Property(d => d.IpAddress).HasMaxLength(45); // IPv6 max length
        builder.Property(d => d.CreatedAt).IsRequired();
        builder.Property(d => d.LastSeenAt).IsRequired();

        // Fast lookup of all fingerprints for a session (anomaly detection hot path)
        builder.HasIndex(d => d.SessionId);

        // Fast lookup of all fingerprints for a user (device management)
        builder.HasIndex(d => d.UserId);

        // Fast lookup by hash (deduplication and validation hot path)
        builder.HasIndex(d => d.FingerprintHash);

        builder.HasOne(d => d.User)
            .WithMany()
            .HasForeignKey(d => d.UserId)
            .OnDelete(DeleteBehavior.Cascade);
    }
}
