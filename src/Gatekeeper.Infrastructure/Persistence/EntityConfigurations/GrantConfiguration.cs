using Gatekeeper.Core.Models;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Metadata.Builders;

namespace Gatekeeper.Infrastructure.Persistence.EntityConfigurations;

public sealed class GrantConfiguration : IEntityTypeConfiguration<Grant>
{
    public void Configure(EntityTypeBuilder<Grant> builder)
    {
        builder.ToTable("grants");

        builder.HasKey(g => g.Id);
        builder.Property(g => g.Scopes).HasMaxLength(4096).IsRequired();
        builder.Property(g => g.AuthorizationDetailsJson).HasColumnType("text");

        builder.HasIndex(g => new { g.TenantId, g.UserId, g.ClientId });
        builder.HasIndex(g => g.TenantId);

        builder.HasOne(g => g.Client).WithMany().HasForeignKey(g => g.ClientId).OnDelete(DeleteBehavior.Cascade);
        builder.HasOne(g => g.User).WithMany().HasForeignKey(g => g.UserId).OnDelete(DeleteBehavior.Cascade);
    }
}
