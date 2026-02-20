using Gatekeeper.Core.Models;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Metadata.Builders;

namespace Gatekeeper.Infrastructure.Persistence.EntityConfigurations;

public sealed class UserExternalIdConfiguration : IEntityTypeConfiguration<UserExternalId>
{
    public void Configure(EntityTypeBuilder<UserExternalId> builder)
    {
        builder.ToTable("user_external_ids");

        builder.HasKey(e => e.Id);
        builder.Property(e => e.ExternalSubject).HasMaxLength(512).IsRequired();
        builder.Property(e => e.ExternalEmail).HasMaxLength(256);
        builder.Property(e => e.ExternalDisplayName).HasMaxLength(512);

        builder.HasIndex(e => new { e.IdentityProviderId, e.ExternalSubject }).IsUnique();
        builder.HasIndex(e => e.UserId);

        builder.HasOne(e => e.User).WithMany(u => u.ExternalIds).HasForeignKey(e => e.UserId).OnDelete(DeleteBehavior.Cascade);
        builder.HasOne(e => e.IdentityProvider).WithMany().HasForeignKey(e => e.IdentityProviderId).OnDelete(DeleteBehavior.Restrict);
    }
}
