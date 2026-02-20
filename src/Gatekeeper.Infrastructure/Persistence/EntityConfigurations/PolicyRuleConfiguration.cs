using Gatekeeper.Core.Models;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Metadata.Builders;

namespace Gatekeeper.Infrastructure.Persistence.EntityConfigurations;

/// <summary>
/// EF Core entity configuration for <see cref="PolicyRule"/>.
/// </summary>
public sealed class PolicyRuleConfiguration : IEntityTypeConfiguration<PolicyRule>
{
    /// <inheritdoc />
    public void Configure(EntityTypeBuilder<PolicyRule> builder)
    {
        builder.ToTable("policy_rules");

        builder.HasKey(r => r.Id);

        builder.Property(r => r.Name).HasMaxLength(256).IsRequired();
        builder.Property(r => r.Description).HasMaxLength(2048);
        builder.Property(r => r.Effect).IsRequired();
        builder.Property(r => r.ConditionsJson).IsRequired();
        builder.Property(r => r.Priority).IsRequired();
        builder.Property(r => r.IsActive).IsRequired();
        builder.Property(r => r.CreatedAt).IsRequired();
        builder.Property(r => r.UpdatedAt).IsRequired();

        // Unique name per tenant.
        builder.HasIndex(r => new { r.TenantId, r.Name }).IsUnique();

        // Fast lookup by policy set.
        builder.HasIndex(r => r.PolicySetId);

        // FK to PolicySet (optional — standalone rules allowed).
        builder.HasOne(r => r.PolicySet)
            .WithMany(ps => ps.Rules)
            .HasForeignKey(r => r.PolicySetId)
            .OnDelete(DeleteBehavior.Cascade);
    }
}
