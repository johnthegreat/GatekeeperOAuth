using Gatekeeper.Core.Models;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Metadata.Builders;

namespace Gatekeeper.Infrastructure.Persistence.EntityConfigurations;

public sealed class WebAuthnCredentialConfiguration : IEntityTypeConfiguration<WebAuthnCredential>
{
    public void Configure(EntityTypeBuilder<WebAuthnCredential> builder)
    {
        builder.ToTable("webauthn_credentials");

        builder.HasKey(w => w.Id);

        // CredentialId is a variable-length byte array; max 1023 bytes per WebAuthn spec
        builder.Property(w => w.CredentialId).HasMaxLength(1023).IsRequired();
        builder.Property(w => w.PublicKey).IsRequired();
        builder.Property(w => w.UserHandle).IsRequired();
        builder.Property(w => w.AttestationType).HasMaxLength(64).IsRequired();
        builder.Property(w => w.Transports).HasMaxLength(256);
        builder.Property(w => w.FriendlyName).HasMaxLength(128);

        // SignCount stored as bigint to handle uint overflow safety margin
        builder.Property(w => w.SignCount).IsRequired();

        // Fast lookup by credential ID (used on every assertion)
        builder.HasIndex(w => w.CredentialId).IsUnique();

        // Fast lookup by user (list credentials page)
        builder.HasIndex(w => w.UserId);

        builder.HasOne(w => w.User)
            .WithMany(u => u.WebAuthnCredentials)
            .HasForeignKey(w => w.UserId)
            .OnDelete(DeleteBehavior.Cascade);
    }
}
