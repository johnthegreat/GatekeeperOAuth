using Gatekeeper.Core.Constants;
using Gatekeeper.Core.Models;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Metadata.Builders;

namespace Gatekeeper.Infrastructure.Persistence.EntityConfigurations;

/// <summary>
/// EF Core entity configuration for <see cref="DirectorySyncResult"/>.
/// </summary>
public sealed class DirectorySyncResultConfiguration : IEntityTypeConfiguration<DirectorySyncResult>
{
    /// <inheritdoc />
    public void Configure(EntityTypeBuilder<DirectorySyncResult> builder)
    {
        builder.ToTable("directory_sync_results");

        builder.HasKey(r => r.Id);

        builder.Property(r => r.Status)
            .IsRequired()
            .HasConversion<string>()
            .HasMaxLength(32);

        builder.Property(r => r.UsersCreated).IsRequired();
        builder.Property(r => r.UsersUpdated).IsRequired();
        builder.Property(r => r.UsersDisabled).IsRequired();
        builder.Property(r => r.GroupsCreated).IsRequired();
        builder.Property(r => r.GroupsUpdated).IsRequired();
        builder.Property(r => r.ErrorMessage).HasMaxLength(4096);
        builder.Property(r => r.StartedAt).IsRequired();
        builder.Property(r => r.CreatedAt).IsRequired();

        builder.HasIndex(r => r.LdapConnectionConfigId);
        builder.HasIndex(r => r.TenantId);
        builder.HasIndex(r => new { r.LdapConnectionConfigId, r.StartedAt });

        builder.HasOne(r => r.LdapConnectionConfig)
            .WithMany()
            .HasForeignKey(r => r.LdapConnectionConfigId)
            .OnDelete(DeleteBehavior.Cascade);
    }
}
