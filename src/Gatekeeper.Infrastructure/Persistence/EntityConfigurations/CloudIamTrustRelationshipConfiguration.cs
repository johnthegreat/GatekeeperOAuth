using Gatekeeper.Core.Models;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Metadata.Builders;

namespace Gatekeeper.Infrastructure.Persistence.EntityConfigurations;

/// <summary>
/// EF Core configuration for <see cref="CloudIamTrustRelationship"/>.
/// </summary>
public sealed class CloudIamTrustRelationshipConfiguration : IEntityTypeConfiguration<CloudIamTrustRelationship>
{
    public void Configure(EntityTypeBuilder<CloudIamTrustRelationship> builder)
    {
        builder.ToTable("cloud_iam_trust_relationships");
        builder.HasKey(t => t.Id);
        builder.Property(t => t.TargetIdentifier).HasMaxLength(512).IsRequired();
        builder.Property(t => t.ProviderConfig).HasMaxLength(1024);
        builder.Property(t => t.Region).HasMaxLength(128);
        builder.Property(t => t.RequestedScopes).HasMaxLength(1024);
        builder.HasIndex(t => new { t.TenantId, t.ClientId, t.Provider }).IsUnique();
        builder.HasOne(t => t.Client).WithMany().HasForeignKey(t => t.ClientId);
    }
}
