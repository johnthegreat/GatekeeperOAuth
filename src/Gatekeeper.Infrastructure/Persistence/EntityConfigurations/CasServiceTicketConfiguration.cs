using Gatekeeper.Core.Models;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Metadata.Builders;

namespace Gatekeeper.Infrastructure.Persistence.EntityConfigurations;

/// <summary>
/// EF Core entity configuration for <see cref="CasServiceTicket"/>.
/// </summary>
public sealed class CasServiceTicketConfiguration : IEntityTypeConfiguration<CasServiceTicket>
{
    public void Configure(EntityTypeBuilder<CasServiceTicket> builder)
    {
        builder.ToTable("cas_service_tickets");

        builder.HasKey(t => t.Id);
        builder.Property(t => t.TenantId).IsRequired();
        builder.Property(t => t.Ticket).HasMaxLength(512).IsRequired();
        builder.Property(t => t.TicketHash).HasMaxLength(256).IsRequired();
        builder.Property(t => t.UserId).IsRequired();
        builder.Property(t => t.ServiceUrl).HasMaxLength(2048).IsRequired();
        builder.Property(t => t.IsConsumed).IsRequired();
        builder.Property(t => t.IsProxy).IsRequired();
        builder.Property(t => t.CreatedAt).IsRequired();
        builder.Property(t => t.ExpiresAt).IsRequired();

        builder.HasIndex(t => new { t.TenantId, t.TicketHash });
        builder.HasIndex(t => new { t.TenantId, t.UserId, t.IsConsumed });
    }
}
