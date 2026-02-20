using Gatekeeper.Core.Models;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Metadata.Builders;

namespace Gatekeeper.Infrastructure.Persistence.EntityConfigurations;

public sealed class RefreshTokenConfiguration : IEntityTypeConfiguration<RefreshToken>
{
    public void Configure(EntityTypeBuilder<RefreshToken> builder)
    {
        builder.ToTable("refresh_tokens");

        builder.HasKey(rt => rt.Id);
        builder.Property(rt => rt.TokenHash).HasMaxLength(128).IsRequired();
        builder.Property(rt => rt.Scopes).HasMaxLength(2048).IsRequired();
        builder.Property(rt => rt.FamilyId).HasMaxLength(64).IsRequired();
        builder.Property(rt => rt.PreviousTokenHash).HasMaxLength(128);
        builder.Property(rt => rt.ReplacedByTokenHash).HasMaxLength(128);

        builder.HasIndex(rt => rt.TokenHash).IsUnique();
        builder.HasIndex(rt => rt.FamilyId);
        builder.HasIndex(rt => rt.ExpiresAt);

        builder.HasOne(rt => rt.Client).WithMany().HasForeignKey(rt => rt.ClientId).OnDelete(DeleteBehavior.Cascade);
        builder.HasOne(rt => rt.User).WithMany().HasForeignKey(rt => rt.UserId).OnDelete(DeleteBehavior.Cascade);
    }
}
