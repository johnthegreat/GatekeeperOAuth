using Gatekeeper.Core.Models;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Metadata.Builders;

namespace Gatekeeper.Infrastructure.Persistence.EntityConfigurations;

public sealed class GroupMemberConfiguration : IEntityTypeConfiguration<GroupMember>
{
    public void Configure(EntityTypeBuilder<GroupMember> builder)
    {
        builder.ToTable("group_members");

        builder.HasKey(gm => gm.Id);

        builder.HasIndex(gm => new { gm.GroupId, gm.UserId }).IsUnique();

        builder.HasOne(gm => gm.Group).WithMany(g => g.Members).HasForeignKey(gm => gm.GroupId).OnDelete(DeleteBehavior.Cascade);
        builder.HasOne(gm => gm.User).WithMany().HasForeignKey(gm => gm.UserId).OnDelete(DeleteBehavior.Cascade);
    }
}
