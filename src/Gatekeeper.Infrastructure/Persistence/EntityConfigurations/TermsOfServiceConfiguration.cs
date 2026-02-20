using Gatekeeper.Core.Models;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Metadata.Builders;

namespace Gatekeeper.Infrastructure.Persistence.EntityConfigurations;

public sealed class TermsOfServiceConfiguration : IEntityTypeConfiguration<TermsOfService>
{
    public void Configure(EntityTypeBuilder<TermsOfService> builder)
    {
        builder.ToTable("terms_of_service");

        builder.HasKey(tos => tos.Id);
        builder.Property(tos => tos.Version).HasMaxLength(64).IsRequired();

        builder.HasIndex(tos => new { tos.TenantId, tos.Version }).IsUnique();
        builder.HasIndex(tos => tos.TenantId);

        builder.HasOne(tos => tos.Tenant).WithMany().HasForeignKey(tos => tos.TenantId).OnDelete(DeleteBehavior.Restrict);
    }
}
