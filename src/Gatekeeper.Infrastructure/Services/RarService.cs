using System.Text.Json;
using Gatekeeper.Core.Interfaces;
using Gatekeeper.Core.Models;
using Gatekeeper.Core.Models.Dtos;
using Gatekeeper.Infrastructure.Persistence;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Logging;

namespace Gatekeeper.Infrastructure.Services;

/// <summary>
/// Service for validating, persisting, and retrieving Rich Authorization Request (RAR)
/// authorization detail objects per RFC 9396.
/// </summary>
public sealed class RarService : IRarService
{
    private readonly GatekeeperDbContext _db;
    private readonly IEnumerable<IRarTypeHandler> _typeHandlers;
    private readonly ILogger<RarService> _logger;

    /// <summary>
    /// Initializes a new instance of the <see cref="RarService"/> class.
    /// </summary>
    /// <param name="db">The database context for persisting authorization details.</param>
    /// <param name="typeHandlers">Pluggable type handlers registered via DI.</param>
    /// <param name="logger">The logger instance.</param>
    public RarService(
        GatekeeperDbContext db,
        IEnumerable<IRarTypeHandler> typeHandlers,
        ILogger<RarService> logger)
    {
        _db = db;
        _typeHandlers = typeHandlers;
        _logger = logger;
    }

    /// <inheritdoc />
    public async Task<RarValidationResult> ValidateAsync(
        IReadOnlyList<AuthorizationDetailDto> details, CancellationToken ct)
    {
        List<string> errors = [];
        List<AuthorizationDetailDto> validatedDetails = [];

        // Build a lookup of registered type handlers by type string for O(1) dispatch.
        Dictionary<string, IRarTypeHandler> handlersByType = _typeHandlers
            .ToDictionary(h => h.Type, h => h, StringComparer.Ordinal);

        for (int i = 0; i < details.Count; i++)
        {
            AuthorizationDetailDto detail = details[i];

            if (string.IsNullOrWhiteSpace(detail.Type))
            {
                errors.Add($"authorization_details[{i}]: 'type' field is required.");
                continue;
            }

            if (!handlersByType.TryGetValue(detail.Type, out IRarTypeHandler? handler))
            {
                errors.Add($"authorization_details[{i}]: unsupported_authorization_detail_type '{detail.Type}'.");
                _logger.LogInformation(
                    "RAR validation: no handler registered for type {Type}",
                    detail.Type);
                continue;
            }

            bool isValid = await handler.ValidateAsync(detail, ct);

            if (!isValid)
            {
                errors.Add($"authorization_details[{i}]: type-specific validation failed for type '{detail.Type}'.");
                _logger.LogInformation(
                    "RAR validation: type handler rejected detail at index {Index} for type {Type}",
                    i, detail.Type);
                continue;
            }

            validatedDetails.Add(detail);
        }

        bool allValid = errors.Count == 0;

        if (!allValid)
        {
            _logger.LogInformation(
                "RAR validation completed with {ErrorCount} error(s) across {Total} details",
                errors.Count, details.Count);
        }

        return new RarValidationResult
        {
            IsValid = allValid,
            Errors = errors,
            ValidatedDetails = validatedDetails
        };
    }

    /// <inheritdoc />
    public async Task StoreAsync(
        IReadOnlyList<AuthorizationDetailDto> details,
        Guid? authorizationCodeId,
        string? accessTokenJti,
        CancellationToken ct)
    {
        if (details.Count == 0)
        {
            return;
        }

        DateTimeOffset now = DateTimeOffset.UtcNow;

        List<AuthorizationDetail> entities = new(details.Count);

        foreach (AuthorizationDetailDto detail in details)
        {
            AuthorizationDetail entity = new()
            {
                Id = Guid.NewGuid(),
                AuthorizationCodeId = authorizationCodeId,
                AccessTokenJti = accessTokenJti,
                Type = detail.Type,
                Locations = detail.Locations is not null
                    ? JsonSerializer.Serialize(detail.Locations)
                    : null,
                Actions = detail.Actions is not null
                    ? JsonSerializer.Serialize(detail.Actions)
                    : null,
                DataTypes = detail.DataTypes is not null
                    ? JsonSerializer.Serialize(detail.DataTypes)
                    : null,
                Identifier = detail.Identifier,
                CustomFieldsJson = detail.AdditionalFields is not null
                    ? JsonSerializer.Serialize(detail.AdditionalFields)
                    : null,
                CreatedAt = now
            };

            entities.Add(entity);
        }

        // Batch insert all entities in a single round-trip.
        _db.AuthorizationDetails.AddRange(entities);
        await _db.SaveChangesAsync(ct);

        _logger.LogInformation(
            "Stored {Count} RAR authorization detail(s) for authCodeId={AuthCodeId}, jti={Jti}",
            details.Count, authorizationCodeId, accessTokenJti);
    }

    /// <inheritdoc />
    public async Task<IReadOnlyList<AuthorizationDetailDto>> GetByAuthorizationCodeAsync(
        Guid authorizationCodeId, CancellationToken ct)
    {
        List<AuthorizationDetail> entities = await _db.AuthorizationDetails
            .AsNoTracking()
            .Where(d => d.AuthorizationCodeId == authorizationCodeId)
            .ToListAsync(ct);

        return MapToDto(entities);
    }

    /// <inheritdoc />
    public async Task<IReadOnlyList<AuthorizationDetailDto>> GetByAccessTokenAsync(
        string jti, CancellationToken ct)
    {
        List<AuthorizationDetail> entities = await _db.AuthorizationDetails
            .AsNoTracking()
            .Where(d => d.AccessTokenJti == jti)
            .ToListAsync(ct);

        return MapToDto(entities);
    }

    /// <summary>
    /// Maps a list of <see cref="AuthorizationDetail"/> entities to DTOs.
    /// </summary>
    private static IReadOnlyList<AuthorizationDetailDto> MapToDto(List<AuthorizationDetail> entities)
    {
        List<AuthorizationDetailDto> results = new(entities.Count);

        foreach (AuthorizationDetail entity in entities)
        {
            AuthorizationDetailDto dto = new()
            {
                Type = entity.Type,
                Locations = entity.Locations is not null
                    ? JsonSerializer.Deserialize<List<string>>(entity.Locations)
                    : null,
                Actions = entity.Actions is not null
                    ? JsonSerializer.Deserialize<List<string>>(entity.Actions)
                    : null,
                DataTypes = entity.DataTypes is not null
                    ? JsonSerializer.Deserialize<List<string>>(entity.DataTypes)
                    : null,
                Identifier = entity.Identifier,
                AdditionalFields = entity.CustomFieldsJson is not null
                    ? JsonSerializer.Deserialize<Dictionary<string, object>>(entity.CustomFieldsJson)
                    : null
            };

            results.Add(dto);
        }

        return results;
    }
}
