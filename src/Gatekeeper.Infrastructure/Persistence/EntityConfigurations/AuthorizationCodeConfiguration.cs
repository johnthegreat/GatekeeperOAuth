using Gatekeeper.Core.Models;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Metadata.Builders;

namespace Gatekeeper.Infrastructure.Persistence.EntityConfigurations;

public sealed class AuthorizationCodeConfiguration : IEntityTypeConfiguration<AuthorizationCode>
{
    public void Configure(EntityTypeBuilder<AuthorizationCode> builder)
    {
        builder.ToTable("authorization_codes");

        builder.HasKey(ac => ac.Id);
        builder.Property(ac => ac.CodeHash).HasMaxLength(128).IsRequired();
        builder.Property(ac => ac.Scopes).HasMaxLength(2048).IsRequired();
        builder.Property(ac => ac.RedirectUri).HasMaxLength(2048).IsRequired();
        builder.Property(ac => ac.CodeChallenge).HasMaxLength(256);
        builder.Property(ac => ac.CodeChallengeMethod).HasMaxLength(16);
        builder.Property(ac => ac.Nonce).HasMaxLength(512);

        builder.HasIndex(ac => ac.CodeHash).IsUnique();
        builder.HasIndex(ac => ac.ExpiresAt);

        builder.HasOne(ac => ac.Client).WithMany().HasForeignKey(ac => ac.ClientId).OnDelete(DeleteBehavior.Cascade);
        builder.HasOne(ac => ac.User).WithMany().HasForeignKey(ac => ac.UserId).OnDelete(DeleteBehavior.Cascade);
    }
}
