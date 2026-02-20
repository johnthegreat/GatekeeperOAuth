using System.Net;
using System.Net.Http.Json;
using System.Text.Json;
using FluentAssertions;
using Xunit;

namespace Gatekeeper.Server.Tests;

/// <summary>
/// Integration tests for Phase 9 Stream 7: Form Builder (9.07).
/// Covers form CRUD (admin endpoints), field validation (submit endpoint),
/// form rendering (public endpoint), and auth enforcement.
/// </summary>
[Collection("Gatekeeper Integration Tests")]
public sealed class FormBuilderTests
{
    private readonly HttpClient _adminClient;
    private readonly HttpClient _anonClient;

    public FormBuilderTests(GatekeeperWebApplicationFactory factory)
    {
        _adminClient = factory.CreateAdminClient();
        _anonClient = factory.CreateClient();
    }

    // ── Helpers ──────────────────────────────────────────────────────

    /// <summary>
    /// Builds the standard two-field (username + password) login form request object.
    /// </summary>
    private static object BuildLoginFormRequest(string? nameSuffix = null)
    {
        string name = "Login Form " + (nameSuffix ?? Guid.NewGuid().ToString()[..8]);
        return new
        {
            Name = name,
            Description = "Standard login form",
            FormType = "Login",
            IsActive = true,
            Fields = new[]
            {
                new
                {
                    FieldId = "username",
                    FieldType = 0,       // Text
                    Label = "Username",
                    Placeholder = "Enter username",
                    DefaultValue = (string?)null,
                    IsRequired = true,
                    Order = 1,
                    VisibilityCondition = (string?)null,
                    Options = (List<string>?)null,
                    ValidationPattern = (string?)null
                },
                new
                {
                    FieldId = "password",
                    FieldType = 2,       // Password
                    Label = "Password",
                    Placeholder = "Enter password",
                    DefaultValue = (string?)null,
                    IsRequired = true,
                    Order = 2,
                    VisibilityCondition = (string?)null,
                    Options = (List<string>?)null,
                    ValidationPattern = (string?)null
                }
            },
            ValidationRules = new[]
            {
                new
                {
                    FieldId = "username",
                    RuleType = 0,        // Required
                    Value = (string?)null,
                    ErrorMessage = "Username is required"
                },
                new
                {
                    FieldId = "password",
                    RuleType = 0,        // Required
                    Value = (string?)null,
                    ErrorMessage = "Password is required"
                },
                new
                {
                    FieldId = "password",
                    RuleType = 1,        // MinLength
                    Value = "8",
                    ErrorMessage = "Password must be at least 8 characters"
                }
            }
        };
    }

    /// <summary>
    /// Creates a form via the admin API and returns its ID.
    /// </summary>
    private async Task<Guid> CreateFormAsync(object? request = null)
    {
        request ??= BuildLoginFormRequest();

        HttpResponseMessage response = await _adminClient.PostAsJsonAsync(
            "/api/v1/admin/forms", request, TestJsonOptions.SnakeCase);
        response.StatusCode.Should().Be(HttpStatusCode.Created);

        string json = await response.Content.ReadAsStringAsync();
        using JsonDocument doc = JsonDocument.Parse(json);
        return doc.RootElement.GetProperty("id").GetGuid();
    }

    // ══════════════════════════════════════════════════════════════════
    // ── Form CRUD Tests ──────────────────────────────────────────────
    // ══════════════════════════════════════════════════════════════════

    [Fact]
    public async Task Forms_Create_Returns201WithFormDetail()
    {
        var request = BuildLoginFormRequest("create-test");

        HttpResponseMessage response = await _adminClient.PostAsJsonAsync(
            "/api/v1/admin/forms", request, TestJsonOptions.SnakeCase);

        response.StatusCode.Should().Be(HttpStatusCode.Created);

        string json = await response.Content.ReadAsStringAsync();
        using JsonDocument doc = JsonDocument.Parse(json);
        JsonElement root = doc.RootElement;

        root.GetProperty("id").GetGuid().Should().NotBeEmpty();
        root.GetProperty("name").GetString().Should().StartWith("Login Form");
        root.GetProperty("form_type").GetString().Should().Be("Login");
        root.GetProperty("is_active").GetBoolean().Should().BeTrue();
        root.GetProperty("fields").GetArrayLength().Should().Be(2);
        root.GetProperty("validation_rules").GetArrayLength().Should().Be(3);
    }

    [Fact]
    public async Task Forms_List_IncludesCreatedForm()
    {
        string suffix = Guid.NewGuid().ToString()[..8];
        var request = BuildLoginFormRequest(suffix);
        Guid formId = await CreateFormAsync(request);

        HttpResponseMessage response = await _adminClient.GetAsync(
            "/api/v1/admin/forms");
        response.StatusCode.Should().Be(HttpStatusCode.OK);

        string json = await response.Content.ReadAsStringAsync();
        using JsonDocument doc = JsonDocument.Parse(json);
        JsonElement arr = doc.RootElement;

        arr.ValueKind.Should().Be(JsonValueKind.Array);
        bool found = false;
        foreach (JsonElement item in arr.EnumerateArray())
        {
            if (item.GetProperty("id").GetGuid() == formId)
            {
                found = true;
                item.GetProperty("field_count").GetInt32().Should().Be(2);
                break;
            }
        }
        found.Should().BeTrue("the newly created form should appear in the list");
    }

    [Fact]
    public async Task Forms_GetById_ReturnsFullDetailWithFieldsAndRules()
    {
        Guid formId = await CreateFormAsync();

        HttpResponseMessage response = await _adminClient.GetAsync(
            $"/api/v1/admin/forms/{formId}");
        response.StatusCode.Should().Be(HttpStatusCode.OK);

        string json = await response.Content.ReadAsStringAsync();
        using JsonDocument doc = JsonDocument.Parse(json);
        JsonElement root = doc.RootElement;

        root.GetProperty("id").GetGuid().Should().Be(formId);
        root.GetProperty("fields").GetArrayLength().Should().Be(2);
        root.GetProperty("validation_rules").GetArrayLength().Should().Be(3);
    }

    [Fact]
    public async Task Forms_Update_ChangesReflectedOnGet()
    {
        Guid formId = await CreateFormAsync();

        var updateRequest = new
        {
            Name = "Updated Login Form",
            Description = "Updated description",
            FormType = "Login",
            IsActive = false,
            Fields = new[]
            {
                new
                {
                    FieldId = "email",
                    FieldType = 1,       // Email
                    Label = "Email",
                    Placeholder = "Enter email",
                    DefaultValue = (string?)null,
                    IsRequired = true,
                    Order = 1,
                    VisibilityCondition = (string?)null,
                    Options = (List<string>?)null,
                    ValidationPattern = (string?)null
                }
            },
            ValidationRules = new[]
            {
                new
                {
                    FieldId = "email",
                    RuleType = 0,        // Required
                    Value = (string?)null,
                    ErrorMessage = "Email is required"
                }
            }
        };

        HttpResponseMessage putResponse = await _adminClient.PutAsJsonAsync(
            $"/api/v1/admin/forms/{formId}", updateRequest, TestJsonOptions.SnakeCase);
        putResponse.StatusCode.Should().Be(HttpStatusCode.OK);

        HttpResponseMessage getResponse = await _adminClient.GetAsync(
            $"/api/v1/admin/forms/{formId}");
        getResponse.StatusCode.Should().Be(HttpStatusCode.OK);

        string json = await getResponse.Content.ReadAsStringAsync();
        using JsonDocument doc = JsonDocument.Parse(json);
        JsonElement root = doc.RootElement;

        root.GetProperty("name").GetString().Should().Be("Updated Login Form");
        root.GetProperty("is_active").GetBoolean().Should().BeFalse();
        root.GetProperty("fields").GetArrayLength().Should().Be(1);
    }

    [Fact]
    public async Task Forms_Delete_Returns204ThenGetReturns404()
    {
        Guid formId = await CreateFormAsync();

        HttpResponseMessage deleteResponse = await _adminClient.DeleteAsync(
            $"/api/v1/admin/forms/{formId}");
        deleteResponse.StatusCode.Should().Be(HttpStatusCode.NoContent);

        HttpResponseMessage getResponse = await _adminClient.GetAsync(
            $"/api/v1/admin/forms/{formId}");
        getResponse.StatusCode.Should().Be(HttpStatusCode.NotFound);
    }

    [Fact]
    public async Task Forms_GetByType_ReturnsActiveFormOfThatType()
    {
        // Create an active Login form
        string suffix = Guid.NewGuid().ToString()[..8];
        var request = BuildLoginFormRequest(suffix);
        Guid formId = await CreateFormAsync(request);

        HttpResponseMessage response = await _adminClient.GetAsync(
            "/api/v1/admin/forms/by-type/Login");
        response.StatusCode.Should().Be(HttpStatusCode.OK);

        string json = await response.Content.ReadAsStringAsync();
        using JsonDocument doc = JsonDocument.Parse(json);
        JsonElement root = doc.RootElement;

        root.GetProperty("form_type").GetString().Should().Be("Login");
        root.GetProperty("is_active").GetBoolean().Should().BeTrue();
        // The returned form must be the one we created or a later active Login form
        root.GetProperty("id").GetGuid().Should().NotBeEmpty();
    }

    // ══════════════════════════════════════════════════════════════════
    // ── Field Validation (Submit) Tests ─────────────────────────────
    // ══════════════════════════════════════════════════════════════════

    [Fact]
    public async Task Submit_RequiredFieldMissing_ReturnsValidationError()
    {
        Guid formId = await CreateFormAsync();

        // Submit with no fields at all — both Required rules should fire
        var fieldValues = new Dictionary<string, string>();

        HttpResponseMessage response = await _anonClient.PostAsJsonAsync(
            $"/api/v1/forms/{formId}/submit", fieldValues, TestJsonOptions.SnakeCase);
        response.StatusCode.Should().Be(HttpStatusCode.OK);

        string json = await response.Content.ReadAsStringAsync();
        using JsonDocument doc = JsonDocument.Parse(json);
        JsonElement root = doc.RootElement;

        root.GetProperty("is_valid").GetBoolean().Should().BeFalse();
        root.GetProperty("errors").GetArrayLength().Should().BeGreaterThanOrEqualTo(1);
    }

    [Fact]
    public async Task Submit_MinLengthViolated_ReturnsValidationError()
    {
        Guid formId = await CreateFormAsync();

        // Password provided but too short (< 8 chars)
        var fieldValues = new Dictionary<string, string>
        {
            ["username"] = "alice",
            ["password"] = "short"   // 5 chars, MinLength = 8
        };

        HttpResponseMessage response = await _anonClient.PostAsJsonAsync(
            $"/api/v1/forms/{formId}/submit", fieldValues, TestJsonOptions.SnakeCase);
        response.StatusCode.Should().Be(HttpStatusCode.OK);

        string json = await response.Content.ReadAsStringAsync();
        using JsonDocument doc = JsonDocument.Parse(json);
        JsonElement root = doc.RootElement;

        root.GetProperty("is_valid").GetBoolean().Should().BeFalse();

        // At least one error must reference the password field
        bool passwordErrorFound = false;
        foreach (JsonElement err in root.GetProperty("errors").EnumerateArray())
        {
            if (err.GetProperty("field_id").GetString() == "password")
            {
                passwordErrorFound = true;
                break;
            }
        }
        passwordErrorFound.Should().BeTrue("password field should fail MinLength validation");
    }

    [Fact]
    public async Task Submit_MaxLengthViolated_ReturnsValidationError()
    {
        // Create a form with a MaxLength rule
        var request = new
        {
            Name = "MaxLength Test Form " + Guid.NewGuid().ToString()[..8],
            Description = (string?)null,
            FormType = "Custom",
            IsActive = true,
            Fields = new[]
            {
                new
                {
                    FieldId = "nickname",
                    FieldType = 0,       // Text
                    Label = "Nickname",
                    Placeholder = (string?)null,
                    DefaultValue = (string?)null,
                    IsRequired = false,
                    Order = 1,
                    VisibilityCondition = (string?)null,
                    Options = (List<string>?)null,
                    ValidationPattern = (string?)null
                }
            },
            ValidationRules = new[]
            {
                new
                {
                    FieldId = "nickname",
                    RuleType = 2,        // MaxLength
                    Value = "10",
                    ErrorMessage = "Nickname must be at most 10 characters"
                }
            }
        };

        Guid formId = await CreateFormAsync(request);

        var fieldValues = new Dictionary<string, string>
        {
            ["nickname"] = "this-is-way-too-long-for-a-nickname"
        };

        HttpResponseMessage response = await _anonClient.PostAsJsonAsync(
            $"/api/v1/forms/{formId}/submit", fieldValues, TestJsonOptions.SnakeCase);
        response.StatusCode.Should().Be(HttpStatusCode.OK);

        string json = await response.Content.ReadAsStringAsync();
        using JsonDocument doc = JsonDocument.Parse(json);
        JsonElement root = doc.RootElement;

        root.GetProperty("is_valid").GetBoolean().Should().BeFalse();
        root.GetProperty("errors").GetArrayLength().Should().BeGreaterThanOrEqualTo(1);
    }

    [Fact]
    public async Task Submit_PatternViolated_ReturnsValidationError()
    {
        // Create a form with a Pattern rule (digits only)
        var request = new
        {
            Name = "Pattern Test Form " + Guid.NewGuid().ToString()[..8],
            Description = (string?)null,
            FormType = "Custom",
            IsActive = true,
            Fields = new[]
            {
                new
                {
                    FieldId = "postalCode",
                    FieldType = 0,       // Text
                    Label = "Postal Code",
                    Placeholder = (string?)null,
                    DefaultValue = (string?)null,
                    IsRequired = false,
                    Order = 1,
                    VisibilityCondition = (string?)null,
                    Options = (List<string>?)null,
                    ValidationPattern = (string?)null
                }
            },
            ValidationRules = new[]
            {
                new
                {
                    FieldId = "postalCode",
                    RuleType = 3,        // Pattern
                    Value = @"^\d{5}$",  // exactly 5 digits
                    ErrorMessage = "Postal code must be exactly 5 digits"
                }
            }
        };

        Guid formId = await CreateFormAsync(request);

        var fieldValues = new Dictionary<string, string>
        {
            ["postalCode"] = "ABCDE"   // letters, not digits
        };

        HttpResponseMessage response = await _anonClient.PostAsJsonAsync(
            $"/api/v1/forms/{formId}/submit", fieldValues, TestJsonOptions.SnakeCase);
        response.StatusCode.Should().Be(HttpStatusCode.OK);

        string json = await response.Content.ReadAsStringAsync();
        using JsonDocument doc = JsonDocument.Parse(json);
        JsonElement root = doc.RootElement;

        root.GetProperty("is_valid").GetBoolean().Should().BeFalse();
        root.GetProperty("errors").GetArrayLength().Should().BeGreaterThanOrEqualTo(1);
    }

    [Fact]
    public async Task Submit_ValidData_ReturnsIsValidTrue()
    {
        Guid formId = await CreateFormAsync();

        var fieldValues = new Dictionary<string, string>
        {
            ["username"] = "alice",
            ["password"] = "correct-horse-battery-staple"  // well above MinLength 8
        };

        HttpResponseMessage response = await _anonClient.PostAsJsonAsync(
            $"/api/v1/forms/{formId}/submit", fieldValues, TestJsonOptions.SnakeCase);
        response.StatusCode.Should().Be(HttpStatusCode.OK);

        string json = await response.Content.ReadAsStringAsync();
        using JsonDocument doc = JsonDocument.Parse(json);
        JsonElement root = doc.RootElement;

        root.GetProperty("is_valid").GetBoolean().Should().BeTrue();
        root.GetProperty("errors").GetArrayLength().Should().Be(0);
    }

    // ══════════════════════════════════════════════════════════════════
    // ── Form Rendering (Public Endpoint) Tests ───────────────────────
    // ══════════════════════════════════════════════════════════════════

    [Fact]
    public async Task Render_ReturnsFormRenderDtoWithFields()
    {
        Guid formId = await CreateFormAsync();

        HttpResponseMessage response = await _anonClient.GetAsync(
            $"/api/v1/forms/{formId}/render");
        response.StatusCode.Should().Be(HttpStatusCode.OK);

        string json = await response.Content.ReadAsStringAsync();
        using JsonDocument doc = JsonDocument.Parse(json);
        JsonElement root = doc.RootElement;

        root.GetProperty("form_id").GetGuid().Should().Be(formId);
        root.GetProperty("name").GetString().Should().NotBeNullOrEmpty();
        root.GetProperty("form_type").GetString().Should().Be("Login");
        root.GetProperty("fields").GetArrayLength().Should().Be(2);
    }

    [Fact]
    public async Task Render_VisibilityConditionNotMet_FieldExcluded()
    {
        // Create a form with one always-visible field and one admin-only field
        var request = new
        {
            Name = "Conditional Form " + Guid.NewGuid().ToString()[..8],
            Description = (string?)null,
            FormType = "Custom",
            IsActive = true,
            Fields = new[]
            {
                new
                {
                    FieldId = "username",
                    FieldType = 0,       // Text
                    Label = "Username",
                    Placeholder = (string?)null,
                    DefaultValue = (string?)null,
                    IsRequired = true,
                    Order = 1,
                    VisibilityCondition = (string?)null,   // always visible
                    Options = (List<string>?)null,
                    ValidationPattern = (string?)null
                },
                new
                {
                    FieldId = "adminNote",
                    FieldType = 0,       // Text
                    Label = "Admin Note",
                    Placeholder = (string?)null,
                    DefaultValue = (string?)null,
                    IsRequired = false,
                    Order = 2,
                    VisibilityCondition = "role=admin",    // only for admins
                    Options = (List<string>?)null,
                    ValidationPattern = (string?)null
                }
            },
            ValidationRules = Array.Empty<object>()
        };

        Guid formId = await CreateFormAsync(request);

        // Render with role=user — admin field should be excluded
        HttpResponseMessage response = await _anonClient.GetAsync(
            $"/api/v1/forms/{formId}/render?role=user");
        response.StatusCode.Should().Be(HttpStatusCode.OK);

        string json = await response.Content.ReadAsStringAsync();
        using JsonDocument doc = JsonDocument.Parse(json);
        JsonElement fields = doc.RootElement.GetProperty("fields");

        // Only the unconditional "username" field should be present
        fields.GetArrayLength().Should().Be(1);
        fields[0].GetProperty("field_id").GetString().Should().Be("username");
    }

    [Fact]
    public async Task Render_VisibilityConditionMet_FieldIncluded()
    {
        // Create a form with an admin-only conditional field
        var request = new
        {
            Name = "Admin Conditional Form " + Guid.NewGuid().ToString()[..8],
            Description = (string?)null,
            FormType = "Custom",
            IsActive = true,
            Fields = new[]
            {
                new
                {
                    FieldId = "username",
                    FieldType = 0,
                    Label = "Username",
                    Placeholder = (string?)null,
                    DefaultValue = (string?)null,
                    IsRequired = true,
                    Order = 1,
                    VisibilityCondition = (string?)null,
                    Options = (List<string>?)null,
                    ValidationPattern = (string?)null
                },
                new
                {
                    FieldId = "adminNote",
                    FieldType = 0,
                    Label = "Admin Note",
                    Placeholder = (string?)null,
                    DefaultValue = (string?)null,
                    IsRequired = false,
                    Order = 2,
                    VisibilityCondition = "role=admin",
                    Options = (List<string>?)null,
                    ValidationPattern = (string?)null
                }
            },
            ValidationRules = Array.Empty<object>()
        };

        Guid formId = await CreateFormAsync(request);

        // Render with role=admin — both fields should be included
        HttpResponseMessage response = await _anonClient.GetAsync(
            $"/api/v1/forms/{formId}/render?role=admin");
        response.StatusCode.Should().Be(HttpStatusCode.OK);

        string json = await response.Content.ReadAsStringAsync();
        using JsonDocument doc = JsonDocument.Parse(json);
        JsonElement fields = doc.RootElement.GetProperty("fields");

        fields.GetArrayLength().Should().Be(2);
    }

    // ══════════════════════════════════════════════════════════════════
    // ── Auth Enforcement Tests ───────────────────────────────────────
    // ══════════════════════════════════════════════════════════════════

    [Fact]
    public async Task Forms_GetList_WithoutApiKey_Returns401Or403()
    {
        HttpResponseMessage response = await _anonClient.GetAsync(
            "/api/v1/admin/forms");

        response.StatusCode.Should().BeOneOf(
            HttpStatusCode.Unauthorized, HttpStatusCode.Forbidden);
    }

    [Fact]
    public async Task Forms_Put_WithoutApiKey_Returns401Or403()
    {
        Guid fakeId = Guid.NewGuid();
        var body = BuildLoginFormRequest();

        HttpResponseMessage response = await _anonClient.PutAsJsonAsync(
            $"/api/v1/admin/forms/{fakeId}", body, TestJsonOptions.SnakeCase);

        response.StatusCode.Should().BeOneOf(
            HttpStatusCode.Unauthorized, HttpStatusCode.Forbidden);
    }

    [Fact]
    public async Task Forms_Delete_WithoutApiKey_Returns401Or403()
    {
        Guid fakeId = Guid.NewGuid();

        HttpResponseMessage response = await _anonClient.DeleteAsync(
            $"/api/v1/admin/forms/{fakeId}");

        response.StatusCode.Should().BeOneOf(
            HttpStatusCode.Unauthorized, HttpStatusCode.Forbidden);
    }
}
