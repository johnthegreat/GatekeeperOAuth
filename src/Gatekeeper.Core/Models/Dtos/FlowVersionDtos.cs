using System.Text.Json.Serialization;

namespace Gatekeeper.Core.Models.Dtos;

/// <summary>DTO for a flow version summary.</summary>
public sealed record FlowVersionDto(
    Guid Id,
    Guid FlowId,
    int VersionNumber,
    DateTimeOffset CreatedAt,
    string? CreatedBy,
    string? ChangeDescription
);

/// <summary>DTO for a full flow version with snapshots.</summary>
public sealed record FlowVersionDetailDto(
    Guid Id,
    Guid FlowId,
    int VersionNumber,
    string StepsJsonSnapshot,
    string? GraphSnapshot,
    DateTimeOffset CreatedAt,
    string? CreatedBy,
    string? ChangeDescription
);

/// <summary>DTO showing differences between two flow versions.</summary>
public sealed record FlowVersionDiffDto(
    int FromVersion,
    int ToVersion,
    bool StepsChanged,
    bool GraphChanged,
    string FromStepsJson,
    string ToStepsJson
);
