using System.Text.RegularExpressions;
using Gatekeeper.Core.Constants;
using Gatekeeper.Core.Interfaces;
using Gatekeeper.Core.Models;
using Gatekeeper.Core.Models.Dtos;
using Gatekeeper.Infrastructure.Persistence;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Logging;

namespace Gatekeeper.Infrastructure.Services;

/// <summary>
/// Manages login page templates and renders them with theme variables and context data.
/// </summary>
public sealed class LoginPageService : ILoginPageService
{
    private readonly GatekeeperDbContext _db;
    private readonly ITenantProvider _tenantProvider;
    private readonly IThemeService _themeService;
    private readonly ILogger<LoginPageService> _logger;

    private static readonly Regex MustachePattern = new(@"\{\{(\w+)\}\}", RegexOptions.Compiled);

    public LoginPageService(
        GatekeeperDbContext db,
        ITenantProvider tenantProvider,
        IThemeService themeService,
        ILogger<LoginPageService> logger)
    {
        _db = db;
        _tenantProvider = tenantProvider;
        _themeService = themeService;
        _logger = logger;
    }

    /// <inheritdoc />
    public async Task<IReadOnlyList<LoginPageTemplateDto>> ListTemplatesAsync(CancellationToken ct = default)
    {
        Guid tenantId = _tenantProvider.GetCurrentTenantId() ?? Guid.Empty;

        return await _db.LoginPageTemplates
            .Where(t => t.TenantId == tenantId)
            .OrderByDescending(t => t.CreatedAt)
            .Select(t => new LoginPageTemplateDto(
                t.Id,
                t.Name,
                t.TemplateType.ToString(),
                t.IsActive,
                t.CreatedAt))
            .ToListAsync(ct);
    }

    /// <inheritdoc />
    public async Task<LoginPageTemplateDetailDto?> GetTemplateAsync(Guid templateId, CancellationToken ct = default)
    {
        Guid tenantId = _tenantProvider.GetCurrentTenantId() ?? Guid.Empty;

        LoginPageTemplate? entity = await _db.LoginPageTemplates
            .FirstOrDefaultAsync(t => t.Id == templateId && t.TenantId == tenantId, ct);

        return entity is null ? null : MapToDetailDto(entity);
    }

    /// <inheritdoc />
    public async Task<LoginPageTemplateDetailDto> CreateTemplateAsync(SaveLoginPageTemplateRequest request, CancellationToken ct = default)
    {
        Guid tenantId = _tenantProvider.GetCurrentTenantId() ?? Guid.Empty;

        if (!Enum.TryParse<LoginPageTemplateType>(request.TemplateType, ignoreCase: true, out var templateType))
        {
            throw new ArgumentException($"Invalid template type: {request.TemplateType}");
        }

        var entity = new LoginPageTemplate
        {
            Id = Guid.NewGuid(),
            TenantId = tenantId,
            Name = request.Name,
            TemplateType = templateType,
            HtmlTemplate = request.HtmlTemplate,
            IsActive = request.IsActive,
            CreatedAt = DateTimeOffset.UtcNow,
            UpdatedAt = DateTimeOffset.UtcNow
        };

        _db.LoginPageTemplates.Add(entity);
        await _db.SaveChangesAsync(ct);

        _logger.LogInformation("Created login page template {TemplateId} of type {TemplateType} for tenant {TenantId}",
            entity.Id, entity.TemplateType, tenantId);

        return MapToDetailDto(entity);
    }

    /// <inheritdoc />
    public async Task<LoginPageTemplateDetailDto?> UpdateTemplateAsync(Guid templateId, SaveLoginPageTemplateRequest request, CancellationToken ct = default)
    {
        Guid tenantId = _tenantProvider.GetCurrentTenantId() ?? Guid.Empty;

        LoginPageTemplate? entity = await _db.LoginPageTemplates
            .FirstOrDefaultAsync(t => t.Id == templateId && t.TenantId == tenantId, ct);

        if (entity is null)
            return null;

        if (!Enum.TryParse<LoginPageTemplateType>(request.TemplateType, ignoreCase: true, out var templateType))
        {
            throw new ArgumentException($"Invalid template type: {request.TemplateType}");
        }

        entity.Name = request.Name;
        entity.TemplateType = templateType;
        entity.HtmlTemplate = request.HtmlTemplate;
        entity.IsActive = request.IsActive;
        entity.UpdatedAt = DateTimeOffset.UtcNow;

        await _db.SaveChangesAsync(ct);

        _logger.LogInformation("Updated login page template {TemplateId} for tenant {TenantId}",
            entity.Id, tenantId);

        return MapToDetailDto(entity);
    }

    /// <inheritdoc />
    public async Task<bool> DeleteTemplateAsync(Guid templateId, CancellationToken ct = default)
    {
        Guid tenantId = _tenantProvider.GetCurrentTenantId() ?? Guid.Empty;

        LoginPageTemplate? entity = await _db.LoginPageTemplates
            .FirstOrDefaultAsync(t => t.Id == templateId && t.TenantId == tenantId, ct);

        if (entity is null)
            return false;

        _db.LoginPageTemplates.Remove(entity);
        await _db.SaveChangesAsync(ct);

        _logger.LogInformation("Deleted login page template {TemplateId} for tenant {TenantId}",
            entity.Id, tenantId);

        return true;
    }

    /// <inheritdoc />
    public async Task<string?> RenderPageAsync(string pageType, Dictionary<string, string>? variables = null, CancellationToken ct = default)
    {
        if (!Enum.TryParse<LoginPageTemplateType>(pageType, ignoreCase: true, out var templateType))
            return null;

        Guid tenantId = _tenantProvider.GetCurrentTenantId() ?? Guid.Empty;

        LoginPageTemplate? template = await _db.LoginPageTemplates
            .FirstOrDefaultAsync(t => t.TenantId == tenantId
                && t.TemplateType == templateType
                && t.IsActive, ct);

        if (template is null)
            return null;

        // Build merge dictionary from active theme
        var mergeVars = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);

        ThemeDetailDto? theme = await _themeService.GetActiveThemeAsync(ct);
        if (theme is not null)
        {
            if (theme.PrimaryColor is not null) mergeVars["primaryColor"] = theme.PrimaryColor;
            if (theme.SecondaryColor is not null) mergeVars["secondaryColor"] = theme.SecondaryColor;
            if (theme.AccentColor is not null) mergeVars["accentColor"] = theme.AccentColor;
            if (theme.BackgroundColor is not null) mergeVars["backgroundColor"] = theme.BackgroundColor;
            if (theme.TextColor is not null) mergeVars["textColor"] = theme.TextColor;
            if (theme.ErrorColor is not null) mergeVars["errorColor"] = theme.ErrorColor;
            if (theme.FontFamily is not null) mergeVars["fontFamily"] = theme.FontFamily;
            if (theme.LogoUrl is not null) mergeVars["logoUrl"] = theme.LogoUrl;
            if (theme.FaviconUrl is not null) mergeVars["faviconUrl"] = theme.FaviconUrl;
        }

        // Context variables override theme variables
        if (variables is not null)
        {
            foreach (var kvp in variables)
            {
                mergeVars[kvp.Key] = kvp.Value;
            }
        }

        // Mustache-style template rendering
        string rendered = MustachePattern.Replace(template.HtmlTemplate, match =>
        {
            string varName = match.Groups[1].Value;
            return mergeVars.TryGetValue(varName, out string? value) ? value : string.Empty;
        });

        return rendered;
    }

    private static LoginPageTemplateDetailDto MapToDetailDto(LoginPageTemplate entity) => new(
        entity.Id,
        entity.Name,
        entity.TemplateType.ToString(),
        entity.HtmlTemplate,
        entity.IsActive,
        entity.CreatedAt,
        entity.UpdatedAt);
}
