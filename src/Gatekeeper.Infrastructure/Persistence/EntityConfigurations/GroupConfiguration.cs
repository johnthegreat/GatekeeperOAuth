using Gatekeeper.Core.Models;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Metadata.Builders;

namespace Gatekeeper.Infrastructure.Persistence.EntityConfigurations;

public sealed class GroupConfiguration : IEntityTypeConfiguration<Group>
{
    public void Configure(EntityTypeBuilder<Group> builder)
    {
        builder.ToTable("groups");

        builder.HasKey(g => g.Id);
        builder.Property(g => g.Name).HasMaxLength(256).IsRequired();
        builder.Property(g => g.DisplayName).HasMaxLength(256);
        builder.Property(g => g.Description).HasMaxLength(2048);
        builder.Property(g => g.IsDynamic).HasDefaultValue(false);
        builder.Property(g => g.MembershipRule).HasColumnType("text");

        builder.HasIndex(g => new { g.TenantId, g.Name }).IsUnique();

        builder.HasOne(g => g.Tenant).WithMany().HasForeignKey(g => g.TenantId).OnDelete(DeleteBehavior.Restrict);
    }
}
