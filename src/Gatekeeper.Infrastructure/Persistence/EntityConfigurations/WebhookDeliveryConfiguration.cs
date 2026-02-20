using Gatekeeper.Core.Models;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Metadata.Builders;

namespace Gatekeeper.Infrastructure.Persistence.EntityConfigurations;

public sealed class WebhookDeliveryConfiguration : IEntityTypeConfiguration<WebhookDelivery>
{
    public void Configure(EntityTypeBuilder<WebhookDelivery> builder)
    {
        builder.ToTable("webhook_deliveries");

        builder.HasKey(wd => wd.Id);
        builder.Property(wd => wd.EventType).HasConversion<string>().HasMaxLength(64);
        builder.Property(wd => wd.Status).HasConversion<string>().HasMaxLength(32);
        builder.Property(wd => wd.ResponseBody).HasMaxLength(8192);

        builder.HasIndex(wd => wd.WebhookId);
        builder.HasIndex(wd => wd.Status);
        builder.HasIndex(wd => wd.NextRetryAt);

        builder.HasOne(wd => wd.Webhook).WithMany(w => w.Deliveries).HasForeignKey(wd => wd.WebhookId).OnDelete(DeleteBehavior.Cascade);
    }
}
