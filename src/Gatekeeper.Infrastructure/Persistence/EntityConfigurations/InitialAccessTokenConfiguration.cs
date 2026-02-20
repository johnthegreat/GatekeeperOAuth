using Gatekeeper.Core.Models;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Metadata.Builders;

namespace Gatekeeper.Infrastructure.Persistence.EntityConfigurations;

public sealed class InitialAccessTokenConfiguration : IEntityTypeConfiguration<InitialAccessToken>
{
    public void Configure(EntityTypeBuilder<InitialAccessToken> builder)
    {
        builder.ToTable("initial_access_tokens");

        builder.HasKey(t => t.Id);
        builder.Property(t => t.HashedValue).HasMaxLength(128).IsRequired();
        builder.Property(t => t.Description).HasMaxLength(512);

        builder.HasIndex(t => t.HashedValue).IsUnique();
        builder.HasIndex(t => t.TenantId);

        builder.HasOne(t => t.Tenant).WithMany().HasForeignKey(t => t.TenantId).OnDelete(DeleteBehavior.Restrict);
    }
}
