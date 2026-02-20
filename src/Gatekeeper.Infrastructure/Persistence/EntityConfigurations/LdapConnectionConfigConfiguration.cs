using Gatekeeper.Core.Models;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Metadata.Builders;

namespace Gatekeeper.Infrastructure.Persistence.EntityConfigurations;

/// <summary>
/// EF Core entity configuration for <see cref="LdapConnectionConfig"/>.
/// </summary>
public sealed class LdapConnectionConfigConfiguration : IEntityTypeConfiguration<LdapConnectionConfig>
{
    /// <inheritdoc />
    public void Configure(EntityTypeBuilder<LdapConnectionConfig> builder)
    {
        builder.ToTable("ldap_connection_configs");

        builder.HasKey(l => l.Id);

        builder.Property(l => l.Name).IsRequired().HasMaxLength(256);
        builder.Property(l => l.Host).IsRequired().HasMaxLength(512);
        builder.Property(l => l.Port).IsRequired();
        builder.Property(l => l.BaseDn).IsRequired().HasMaxLength(1024);
        builder.Property(l => l.BindDn).HasMaxLength(1024);
        builder.Property(l => l.BindCredentialEncrypted).HasMaxLength(4096);
        builder.Property(l => l.SearchFilter).IsRequired().HasMaxLength(512);
        builder.Property(l => l.UserSearchBase).HasMaxLength(1024);
        builder.Property(l => l.GroupSearchBase).HasMaxLength(1024);
        builder.Property(l => l.AttributeMappingsJson).HasColumnType("jsonb");
        builder.Property(l => l.SyncIntervalMinutes).IsRequired();
        builder.Property(l => l.IsActive).IsRequired();
        builder.Property(l => l.CreatedAt).IsRequired();
        builder.Property(l => l.UpdatedAt).IsRequired();

        builder.HasIndex(l => l.TenantId);
        builder.HasIndex(l => new { l.TenantId, l.Name });
    }
}
