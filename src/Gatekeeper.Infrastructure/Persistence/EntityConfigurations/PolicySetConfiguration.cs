using Gatekeeper.Core.Models;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Metadata.Builders;

namespace Gatekeeper.Infrastructure.Persistence.EntityConfigurations;

/// <summary>
/// EF Core entity configuration for <see cref="PolicySet"/>.
/// </summary>
public sealed class PolicySetConfiguration : IEntityTypeConfiguration<PolicySet>
{
    /// <inheritdoc />
    public void Configure(EntityTypeBuilder<PolicySet> builder)
    {
        builder.ToTable("policy_sets");

        builder.HasKey(ps => ps.Id);

        builder.Property(ps => ps.Name).HasMaxLength(256).IsRequired();
        builder.Property(ps => ps.Description).HasMaxLength(2048);
        builder.Property(ps => ps.CombiningAlgorithm).HasMaxLength(64).IsRequired();
        builder.Property(ps => ps.IsActive).IsRequired();
        builder.Property(ps => ps.CreatedAt).IsRequired();
        builder.Property(ps => ps.UpdatedAt).IsRequired();

        // Unique name per tenant.
        builder.HasIndex(ps => new { ps.TenantId, ps.Name }).IsUnique();
    }
}
