using Gatekeeper.Core.Models;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Metadata.Builders;

namespace Gatekeeper.Infrastructure.Persistence.EntityConfigurations;

/// <summary>
/// EF Core entity configuration for <see cref="EncryptionKey"/>.
/// </summary>
public sealed class EncryptionKeyConfiguration : IEntityTypeConfiguration<EncryptionKey>
{
    /// <inheritdoc />
    public void Configure(EntityTypeBuilder<EncryptionKey> builder)
    {
        builder.ToTable("encryption_keys");

        builder.HasKey(ek => ek.Id);
        builder.Property(ek => ek.TenantId).IsRequired();
        builder.Property(ek => ek.Algorithm).HasMaxLength(64).IsRequired();
        builder.Property(ek => ek.KeyId).HasMaxLength(128).IsRequired();
        builder.Property(ek => ek.EncryptedPrivateKey).IsRequired();
        builder.Property(ek => ek.PublicKey).IsRequired();

        builder.HasIndex(ek => ek.KeyId).IsUnique();
        builder.HasIndex(ek => new { ek.Algorithm, ek.IsActive });
    }
}
