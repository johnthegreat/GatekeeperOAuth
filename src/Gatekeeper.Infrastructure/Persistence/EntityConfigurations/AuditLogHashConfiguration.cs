using Gatekeeper.Core.Models;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Metadata.Builders;

namespace Gatekeeper.Infrastructure.Persistence.EntityConfigurations;

/// <summary>
/// EF Core entity configuration for <see cref="AuditLogHash"/>.
/// </summary>
public sealed class AuditLogHashConfiguration : IEntityTypeConfiguration<AuditLogHash>
{
    /// <inheritdoc />
    public void Configure(EntityTypeBuilder<AuditLogHash> builder)
    {
        builder.ToTable("audit_log_hashes");

        builder.HasKey(h => h.Id);

        builder.Property(h => h.AuditLogId).IsRequired();
        builder.Property(h => h.ChainHash).HasMaxLength(128).IsRequired();
        builder.Property(h => h.PreviousHash).HasMaxLength(128).IsRequired();
        builder.Property(h => h.CreatedAt).IsRequired();

        // Unique index on AuditLogId — each audit event has at most one hash entry
        builder.HasIndex(h => h.AuditLogId).IsUnique();

        // Index for ordered chain traversal
        builder.HasIndex(h => h.CreatedAt);
    }
}
