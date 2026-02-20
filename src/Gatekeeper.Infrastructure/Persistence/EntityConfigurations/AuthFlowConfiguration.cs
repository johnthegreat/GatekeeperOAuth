using Gatekeeper.Core.Models;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Metadata.Builders;

namespace Gatekeeper.Infrastructure.Persistence.EntityConfigurations;

/// <summary>
/// EF Core entity configuration for <see cref="AuthFlow"/>.
/// </summary>
public sealed class AuthFlowConfiguration : IEntityTypeConfiguration<AuthFlow>
{
    /// <inheritdoc />
    public void Configure(EntityTypeBuilder<AuthFlow> builder)
    {
        builder.ToTable("auth_flows");

        builder.HasKey(af => af.Id);

        builder.Property(af => af.TenantId).IsRequired();
        builder.Property(af => af.Name).HasMaxLength(256).IsRequired();
        builder.Property(af => af.Description).HasMaxLength(1024);
        builder.Property(af => af.StepsJson).IsRequired();
        builder.Property(af => af.IsDefault).IsRequired();
        builder.Property(af => af.IsActive).IsRequired();
        builder.Property(af => af.CreatedAt).IsRequired();
        builder.Property(af => af.UpdatedAt).IsRequired();

        // Fast lookup of all flows for a tenant (admin listing, orchestrator bootstrap).
        builder.HasIndex(af => af.TenantId);

        // Flow names must be unique within a tenant.
        builder.HasIndex(af => new { af.TenantId, af.Name }).IsUnique();
    }
}
