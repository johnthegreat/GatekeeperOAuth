using Gatekeeper.Core.Models;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Metadata.Builders;

namespace Gatekeeper.Infrastructure.Persistence.EntityConfigurations;

public sealed class ScopeConfiguration : IEntityTypeConfiguration<Scope>
{
    public void Configure(EntityTypeBuilder<Scope> builder)
    {
        builder.ToTable("scopes");

        builder.HasKey(s => s.Id);
        builder.Property(s => s.Name).HasMaxLength(256).IsRequired();
        builder.Property(s => s.DisplayName).HasMaxLength(256).IsRequired();
        builder.Property(s => s.Description).HasMaxLength(2048);
        builder.Property(s => s.Claims).HasColumnType("jsonb");

        builder.HasIndex(s => new { s.TenantId, s.Name }).IsUnique();

        builder.HasOne(s => s.Tenant).WithMany().HasForeignKey(s => s.TenantId).OnDelete(DeleteBehavior.Restrict);
    }
}
