using System.Text.Json;
using System.Text.RegularExpressions;
using Gatekeeper.Core.Constants;
using Gatekeeper.Core.Interfaces;
using Gatekeeper.Core.Models;
using Gatekeeper.Core.Models.Dtos;
using Gatekeeper.Infrastructure.Persistence;
using Microsoft.EntityFrameworkCore;

namespace Gatekeeper.Infrastructure.Services;

/// <summary>
/// Manages custom form definitions — CRUD, submission validation, and conditional field rendering.
/// </summary>
public sealed class FormBuilderService : IFormBuilderService
{
    private readonly GatekeeperDbContext _db;

    private static readonly JsonSerializerOptions _jsonOptions = new()
    {
        PropertyNameCaseInsensitive = true
    };

    public FormBuilderService(GatekeeperDbContext db)
    {
        _db = db;
    }

    /// <inheritdoc/>
    public async Task<List<CustomFormDto>> ListFormsAsync(Guid tenantId, CancellationToken ct)
    {
        var forms = await _db.CustomForms
            .Where(f => f.TenantId == tenantId)
            .OrderBy(f => f.Name)
            .ToListAsync(ct);

        return forms.Select(f =>
        {
            var fields = DeserializeFields(f.FieldsJson);
            return new CustomFormDto(
                f.Id,
                f.Name,
                f.Description,
                f.FormType.ToString(),
                f.IsActive,
                fields.Count,
                f.CreatedAt,
                f.UpdatedAt);
        }).ToList();
    }

    /// <inheritdoc/>
    public async Task<CustomFormDetailDto?> GetFormAsync(Guid formId, CancellationToken ct)
    {
        var form = await _db.CustomForms.FirstOrDefaultAsync(f => f.Id == formId, ct);
        return form is null ? null : MapToDetailDto(form);
    }

    /// <inheritdoc/>
    public async Task<CustomFormDetailDto?> GetFormByTypeAsync(Guid tenantId, FormType formType, CancellationToken ct)
    {
        var form = await _db.CustomForms
            .Where(f => f.TenantId == tenantId && f.FormType == formType && f.IsActive)
            .OrderByDescending(f => f.UpdatedAt)
            .FirstOrDefaultAsync(ct);

        return form is null ? null : MapToDetailDto(form);
    }

    /// <inheritdoc/>
    public async Task<CustomFormDetailDto> CreateFormAsync(Guid tenantId, SaveCustomFormRequest request, CancellationToken ct)
    {
        if (!Enum.TryParse<FormType>(request.FormType, ignoreCase: true, out var formType))
            formType = FormType.Custom;

        var form = new CustomForm
        {
            Id = Guid.NewGuid(),
            TenantId = tenantId,
            Name = request.Name,
            Description = request.Description,
            FormType = formType,
            IsActive = request.IsActive,
            FieldsJson = JsonSerializer.Serialize(request.Fields, _jsonOptions),
            ValidationRulesJson = JsonSerializer.Serialize(request.ValidationRules, _jsonOptions),
            CreatedAt = DateTimeOffset.UtcNow,
            UpdatedAt = DateTimeOffset.UtcNow
        };

        _db.CustomForms.Add(form);
        await _db.SaveChangesAsync(ct);

        return MapToDetailDto(form);
    }

    /// <inheritdoc/>
    public async Task<CustomFormDetailDto?> UpdateFormAsync(Guid formId, SaveCustomFormRequest request, CancellationToken ct)
    {
        var form = await _db.CustomForms.FirstOrDefaultAsync(f => f.Id == formId, ct);
        if (form is null) return null;

        if (!Enum.TryParse<FormType>(request.FormType, ignoreCase: true, out var formType))
            formType = FormType.Custom;

        form.Name = request.Name;
        form.Description = request.Description;
        form.FormType = formType;
        form.IsActive = request.IsActive;
        form.FieldsJson = JsonSerializer.Serialize(request.Fields, _jsonOptions);
        form.ValidationRulesJson = JsonSerializer.Serialize(request.ValidationRules, _jsonOptions);
        form.UpdatedAt = DateTimeOffset.UtcNow;

        await _db.SaveChangesAsync(ct);

        return MapToDetailDto(form);
    }

    /// <inheritdoc/>
    public async Task<bool> DeleteFormAsync(Guid formId, CancellationToken ct)
    {
        var form = await _db.CustomForms.FirstOrDefaultAsync(f => f.Id == formId, ct);
        if (form is null) return false;

        _db.CustomForms.Remove(form);
        await _db.SaveChangesAsync(ct);
        return true;
    }

    /// <inheritdoc/>
    public async Task<FormSubmissionValidationResult> ValidateSubmissionAsync(
        Guid formId,
        Dictionary<string, string> fieldValues,
        CancellationToken ct)
    {
        var form = await _db.CustomForms.FirstOrDefaultAsync(f => f.Id == formId, ct)
            ?? throw new System.Collections.Generic.KeyNotFoundException($"Form {formId} not found");

        var rules = DeserializeRules(form.ValidationRulesJson);
        var errors = new List<FormFieldError>();

        foreach (var rule in rules)
        {
            fieldValues.TryGetValue(rule.FieldId, out var value);
            value ??= string.Empty;

            switch (rule.RuleType)
            {
                case FormValidationRuleType.Required:
                    if (string.IsNullOrWhiteSpace(value))
                        errors.Add(new FormFieldError(rule.FieldId, rule.ErrorMessage));
                    break;

                case FormValidationRuleType.MinLength:
                    if (int.TryParse(rule.Value, out var min) && value.Length < min)
                        errors.Add(new FormFieldError(rule.FieldId, rule.ErrorMessage));
                    break;

                case FormValidationRuleType.MaxLength:
                    if (int.TryParse(rule.Value, out var max) && value.Length > max)
                        errors.Add(new FormFieldError(rule.FieldId, rule.ErrorMessage));
                    break;

                case FormValidationRuleType.Pattern:
                    if (!string.IsNullOrWhiteSpace(rule.Value) && !Regex.IsMatch(value, rule.Value))
                        errors.Add(new FormFieldError(rule.FieldId, rule.ErrorMessage));
                    break;

                case FormValidationRuleType.Custom:
                    // TODO:HOOK:FORM_CUSTOM_VALIDATION — Phase 10: delegate to expression evaluator
                    break;
            }
        }

        return new FormSubmissionValidationResult(errors.Count == 0, errors);
    }

    /// <inheritdoc/>
    public async Task<FormRenderDto?> RenderFormAsync(Guid formId, Dictionary<string, object>? contextVariables, CancellationToken ct)
    {
        var form = await _db.CustomForms.FirstOrDefaultAsync(f => f.Id == formId, ct);
        if (form is null) return null;

        var allFields = DeserializeFields(form.FieldsJson);

        // Filter fields by visibility condition. If no condition or evaluator unavailable, include the field.
        var visibleFields = allFields
            .Where(field => IsFieldVisible(field, contextVariables))
            .OrderBy(f => f.Order)
            .ToList();

        return new FormRenderDto(
            form.Id,
            form.Name,
            form.FormType.ToString(),
            visibleFields);
    }

    // ── Private helpers ──────────────────────────────────────────────────────

    private static bool IsFieldVisible(FormFieldDefinition field, Dictionary<string, object>? contextVariables)
    {
        // No condition means always visible.
        if (string.IsNullOrWhiteSpace(field.VisibilityCondition))
            return true;

        // Without a context variable matching the condition key, include the field (fail-open for rendering only).
        if (contextVariables is null || contextVariables.Count == 0)
            return true;

        // Simple key=value condition evaluation (e.g. "role=admin").
        // TODO:HOOK:FORM_VISIBILITY_EXPRESSION — Phase 10: delegate to IExpressionEvaluator
        var condition = field.VisibilityCondition.Trim();
        var eqIndex = condition.IndexOf('=');
        if (eqIndex <= 0)
            return true;

        var key = condition[..eqIndex].Trim();
        var expected = condition[(eqIndex + 1)..].Trim();

        if (!contextVariables.TryGetValue(key, out var actual))
            return true;

        return string.Equals(actual?.ToString(), expected, StringComparison.OrdinalIgnoreCase);
    }

    private static CustomFormDetailDto MapToDetailDto(CustomForm form) =>
        new(
            form.Id,
            form.Name,
            form.Description,
            form.FormType.ToString(),
            form.IsActive,
            DeserializeFields(form.FieldsJson),
            DeserializeRules(form.ValidationRulesJson),
            form.CreatedAt,
            form.UpdatedAt);

    private static List<FormFieldDefinition> DeserializeFields(string json)
    {
        try
        {
            return JsonSerializer.Deserialize<List<FormFieldDefinition>>(json, _jsonOptions) ?? [];
        }
        catch (JsonException)
        {
            return [];
        }
    }

    private static List<FormValidationRule> DeserializeRules(string json)
    {
        try
        {
            return JsonSerializer.Deserialize<List<FormValidationRule>>(json, _jsonOptions) ?? [];
        }
        catch (JsonException)
        {
            return [];
        }
    }
}
