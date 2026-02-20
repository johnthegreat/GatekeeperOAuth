using Gatekeeper.Core.Models;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Metadata.Builders;

namespace Gatekeeper.Infrastructure.Persistence.EntityConfigurations;

/// <summary>
/// EF Core entity configuration for <see cref="RiskAssessment"/>.
/// </summary>
public sealed class RiskAssessmentConfiguration : IEntityTypeConfiguration<RiskAssessment>
{
    /// <inheritdoc />
    public void Configure(EntityTypeBuilder<RiskAssessment> builder)
    {
        builder.ToTable("risk_assessments");

        builder.HasKey(r => r.Id);

        builder.Property(r => r.TenantId).IsRequired();
        builder.Property(r => r.Score).IsRequired();
        builder.Property(r => r.Level).HasConversion<string>().HasMaxLength(32).IsRequired();
        builder.Property(r => r.FactorScoresJson).HasMaxLength(4096).IsRequired();
        builder.Property(r => r.IpAddress).HasMaxLength(45); // IPv6 max length
        builder.Property(r => r.UserAgent).HasMaxLength(512);
        builder.Property(r => r.StepUpRequired).IsRequired();
        builder.Property(r => r.StepUpCompleted).IsRequired();
        builder.Property(r => r.CreatedAt).IsRequired();

        // Fast lookup of assessments for a specific user.
        builder.HasIndex(r => r.UserId);

        // Fast lookup of recent assessments per tenant (admin listing, reporting).
        builder.HasIndex(r => new { r.TenantId, r.CreatedAt });
    }
}
