using Gatekeeper.Core.Models;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Metadata.Builders;

namespace Gatekeeper.Infrastructure.Persistence.EntityConfigurations;

/// <summary>
/// EF Core configuration for <see cref="BeyondCorpAccessPolicy"/>.
/// </summary>
public sealed class BeyondCorpAccessPolicyConfiguration : IEntityTypeConfiguration<BeyondCorpAccessPolicy>
{
    public void Configure(EntityTypeBuilder<BeyondCorpAccessPolicy> builder)
    {
        builder.ToTable("beyond_corp_access_policies");
        builder.HasKey(p => p.Id);
        builder.Property(p => p.Name).HasMaxLength(256).IsRequired();
        builder.Property(p => p.Description).HasMaxLength(1024);
        builder.Property(p => p.TargetService).HasMaxLength(512).IsRequired();
        builder.Property(p => p.AllowedNetworks).HasMaxLength(2048);
        builder.Property(p => p.AllowedTimeWindows).HasMaxLength(1024);
        builder.Property(p => p.DefaultAction).HasMaxLength(16).HasDefaultValue("Deny");
        builder.HasIndex(p => new { p.TenantId, p.TargetService });
        builder.HasIndex(p => new { p.TenantId, p.Priority });
    }
}
