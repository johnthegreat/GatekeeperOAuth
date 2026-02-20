using Gatekeeper.Core.Constants;
using Gatekeeper.Core.Models;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Metadata.Builders;

namespace Gatekeeper.Infrastructure.Persistence.EntityConfigurations;

public sealed class LoginPageTemplateConfiguration : IEntityTypeConfiguration<LoginPageTemplate>
{
    public void Configure(EntityTypeBuilder<LoginPageTemplate> builder)
    {
        builder.ToTable("login_page_templates");

        builder.HasKey(t => t.Id);
        builder.Property(t => t.Name).HasMaxLength(200).IsRequired();
        builder.Property(t => t.TemplateType)
            .HasConversion<string>()
            .HasMaxLength(50)
            .IsRequired();
        builder.Property(t => t.HtmlTemplate).HasColumnType("text").IsRequired();

        builder.HasIndex(t => t.TenantId);
        builder.HasIndex(t => new { t.TenantId, t.TemplateType });
    }
}
