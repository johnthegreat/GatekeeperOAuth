using Gatekeeper.Core.Models;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Metadata.Builders;

namespace Gatekeeper.Infrastructure.Persistence.EntityConfigurations;

public sealed class OrganizationMemberConfiguration : IEntityTypeConfiguration<OrganizationMember>
{
    public void Configure(EntityTypeBuilder<OrganizationMember> builder)
    {
        builder.ToTable("organization_members");

        builder.HasKey(om => om.Id);
        builder.Property(om => om.Role).HasConversion<string>().HasMaxLength(32);

        builder.HasIndex(om => new { om.OrganizationId, om.UserId }).IsUnique();
        builder.HasIndex(om => om.UserId);

        builder.HasOne(om => om.Organization).WithMany(o => o.Members).HasForeignKey(om => om.OrganizationId).OnDelete(DeleteBehavior.Cascade);
        builder.HasOne(om => om.User).WithMany().HasForeignKey(om => om.UserId).OnDelete(DeleteBehavior.Cascade);
    }
}
