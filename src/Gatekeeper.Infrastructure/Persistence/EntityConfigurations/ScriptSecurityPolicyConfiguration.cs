using Gatekeeper.Core.Models;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Metadata.Builders;

namespace Gatekeeper.Infrastructure.Persistence.EntityConfigurations;

/// <summary>
/// EF Core entity configuration for <see cref="ScriptSecurityPolicy"/>.
/// </summary>
public sealed class ScriptSecurityPolicyConfiguration : IEntityTypeConfiguration<ScriptSecurityPolicy>
{
    /// <inheritdoc />
    public void Configure(EntityTypeBuilder<ScriptSecurityPolicy> builder)
    {
        builder.ToTable("script_security_policies");

        builder.HasKey(e => e.Id);

        builder.Property(e => e.AllowedModulesJson)
            .HasColumnType("jsonb")
            .HasDefaultValue("[]");
        builder.Property(e => e.DeniedOperationsJson)
            .HasColumnType("jsonb")
            .HasDefaultValue("[]");

        builder.HasIndex(e => e.TenantId).IsUnique();
    }
}
