using Gatekeeper.Core.Models;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Metadata.Builders;

namespace Gatekeeper.Infrastructure.Persistence.EntityConfigurations;

public sealed class GroupRoleConfiguration : IEntityTypeConfiguration<GroupRole>
{
    public void Configure(EntityTypeBuilder<GroupRole> builder)
    {
        builder.ToTable("group_roles");

        builder.HasKey(gr => gr.Id);

        builder.HasIndex(gr => new { gr.GroupId, gr.RoleId }).IsUnique();
        builder.HasIndex(gr => gr.RoleId);

        builder.HasOne(gr => gr.Group).WithMany().HasForeignKey(gr => gr.GroupId).OnDelete(DeleteBehavior.Cascade);
        builder.HasOne(gr => gr.Role).WithMany().HasForeignKey(gr => gr.RoleId).OnDelete(DeleteBehavior.Cascade);
    }
}
