using Gatekeeper.Core.Models;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Metadata.Builders;

namespace Gatekeeper.Infrastructure.Persistence.EntityConfigurations;

public sealed class SigningKeyConfiguration : IEntityTypeConfiguration<SigningKey>
{
    public void Configure(EntityTypeBuilder<SigningKey> builder)
    {
        builder.ToTable("signing_keys");

        builder.HasKey(sk => sk.Id);
        builder.Property(sk => sk.KeyId).HasMaxLength(128).IsRequired();
        builder.Property(sk => sk.Algorithm).HasConversion<string>().HasMaxLength(16);
        builder.Property(sk => sk.PublicKey).IsRequired();
        builder.Property(sk => sk.EncryptedPrivateKey).IsRequired();
        builder.Property(sk => sk.Status).HasConversion<string>().HasMaxLength(16);

        builder.HasIndex(sk => sk.KeyId).IsUnique();
        builder.HasIndex(sk => sk.Status);
    }
}
