using Gatekeeper.Core.Models;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Metadata.Builders;

namespace Gatekeeper.Infrastructure.Persistence.EntityConfigurations;

public sealed class OrganizationConfiguration : IEntityTypeConfiguration<Organization>
{
    public void Configure(EntityTypeBuilder<Organization> builder)
    {
        builder.ToTable("organizations");

        builder.HasKey(o => o.Id);
        builder.Property(o => o.Name).HasMaxLength(256).IsRequired();
        builder.Property(o => o.Slug).HasMaxLength(256).IsRequired();
        builder.Property(o => o.Description).HasMaxLength(2048);
        builder.Property(o => o.CustomDomain).HasMaxLength(253);
        builder.Property(o => o.LogoUrl).HasMaxLength(2048);

        builder.HasIndex(o => new { o.TenantId, o.Slug }).IsUnique();
        builder.HasIndex(o => o.TenantId);

        // Unique filtered index on CustomDomain (only where not null)
        builder.HasIndex(o => o.CustomDomain)
               .IsUnique()
               .HasFilter("custom_domain IS NOT NULL");

        // Index on ParentOrganizationId for efficient hierarchy traversal
        builder.HasIndex(o => o.ParentOrganizationId);

        builder.HasOne(o => o.Tenant)
               .WithMany()
               .HasForeignKey(o => o.TenantId)
               .OnDelete(DeleteBehavior.Restrict);

        // Self-referencing FK — restrict delete so parent cannot be removed while children exist
        builder.HasOne(o => o.ParentOrganization)
               .WithMany(o => o.ChildOrganizations)
               .HasForeignKey(o => o.ParentOrganizationId)
               .OnDelete(DeleteBehavior.Restrict)
               .IsRequired(false);
    }
}
