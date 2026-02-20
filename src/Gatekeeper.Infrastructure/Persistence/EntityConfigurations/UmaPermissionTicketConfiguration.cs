using Gatekeeper.Core.Models;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Metadata.Builders;

namespace Gatekeeper.Infrastructure.Persistence.EntityConfigurations;

public sealed class UmaPermissionTicketConfiguration : IEntityTypeConfiguration<UmaPermissionTicket>
{
    public void Configure(EntityTypeBuilder<UmaPermissionTicket> builder)
    {
        builder.ToTable("uma_permission_tickets");
        builder.HasKey(t => t.Id);
        builder.Property(t => t.TenantId).IsRequired();
        builder.Property(t => t.Ticket).HasMaxLength(512).IsRequired();
        builder.Property(t => t.ResourceId).IsRequired();
        builder.Property(t => t.Scopes).HasMaxLength(2048).IsRequired();
        builder.Property(t => t.ClientId).IsRequired();
        builder.Property(t => t.CreatedAt).IsRequired();
        builder.Property(t => t.ExpiresAt).IsRequired();
        builder.Property(t => t.IsConsumed).IsRequired();

        builder.HasIndex(t => new { t.TenantId, t.Ticket }).IsUnique();
    }
}
