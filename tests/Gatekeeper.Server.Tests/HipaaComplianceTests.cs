using System.Net;
using System.Net.Http.Json;
using System.Text.Json;
using FluentAssertions;
using Xunit;

namespace Gatekeeper.Server.Tests;

/// <summary>
/// Integration tests for HIPAA compliance features:
/// - HIPAA compliance report generation (all safeguard categories)
/// - BAA CRUD
/// - PHI access policy enforcement
/// - Break-the-glass emergency access audit trail
/// - Minimum necessary validation
/// </summary>
[Collection("Gatekeeper Integration Tests")]
public sealed class HipaaComplianceTests : IAsyncLifetime
{
    private readonly GatekeeperWebApplicationFactory _factory;
    private readonly HttpClient _adminClient;

    public HipaaComplianceTests(GatekeeperWebApplicationFactory factory)
    {
        _factory = factory;
        _adminClient = factory.CreateAdminClient();
    }

    public Task InitializeAsync() => Task.CompletedTask;
    public Task DisposeAsync() => Task.CompletedTask;

    private static readonly JsonSerializerOptions JsonOptions = new() { PropertyNameCaseInsensitive = true };

    // ══════════════════════════════════════════════════════════════════
    // HIPAA Compliance Report Generation
    // ══════════════════════════════════════════════════════════════════

    [Fact]
    public async Task Hipaa_ComplianceReport_Returns200WithSections()
    {
        HttpResponseMessage response = await _adminClient.GetAsync("/api/v1/admin/compliance/Hipaa");
        response.StatusCode.Should().Be(HttpStatusCode.OK);

        string json = await response.Content.ReadAsStringAsync();
        using JsonDocument doc = JsonDocument.Parse(json);
        JsonElement root = doc.RootElement;

        root.GetProperty("framework").GetString().Should().Be("Hipaa");
        root.GetProperty("overall_status").GetString().Should().NotBeNullOrEmpty();
        root.GetProperty("summary").GetString().Should().Contain("HIPAA Security Rule");
        root.GetProperty("sections").GetArrayLength().Should().Be(3);
    }

    [Fact]
    public async Task Hipaa_ComplianceReport_ContainsAdministrativeSafeguards()
    {
        HttpResponseMessage response = await _adminClient.GetAsync("/api/v1/admin/compliance/Hipaa");
        string json = await response.Content.ReadAsStringAsync();
        using JsonDocument doc = JsonDocument.Parse(json);

        JsonElement sections = doc.RootElement.GetProperty("sections");
        JsonElement adminSection = sections.EnumerateArray()
            .First(s => s.GetProperty("id").GetString() == "§164.308");

        adminSection.GetProperty("title").GetString().Should().Be("Administrative Safeguards");
        adminSection.GetProperty("controls").GetArrayLength().Should().BeGreaterThanOrEqualTo(4);

        // Check specific controls exist
        var controlIds = adminSection.GetProperty("controls").EnumerateArray()
            .Select(c => c.GetProperty("control_id").GetString())
            .ToList();

        controlIds.Should().Contain("§164.308(a)(3)");       // Workforce Security
        controlIds.Should().Contain("§164.308(a)(1)(ii)(D)"); // Audit
        controlIds.Should().Contain("§164.308(b)(1)");        // BAA
        controlIds.Should().Contain("§164.308(a)(1)(ii)(A)"); // Risk Analysis
    }

    [Fact]
    public async Task Hipaa_ComplianceReport_ContainsPhysicalSafeguards()
    {
        HttpResponseMessage response = await _adminClient.GetAsync("/api/v1/admin/compliance/Hipaa");
        string json = await response.Content.ReadAsStringAsync();
        using JsonDocument doc = JsonDocument.Parse(json);

        JsonElement sections = doc.RootElement.GetProperty("sections");
        JsonElement physicalSection = sections.EnumerateArray()
            .First(s => s.GetProperty("id").GetString() == "§164.310");

        physicalSection.GetProperty("title").GetString().Should().Be("Physical Safeguards");
        physicalSection.GetProperty("controls").GetArrayLength().Should().BeGreaterThanOrEqualTo(3);

        var controlIds = physicalSection.GetProperty("controls").EnumerateArray()
            .Select(c => c.GetProperty("control_id").GetString())
            .ToList();

        controlIds.Should().Contain("§164.310(a)(1)"); // Facility Access
        controlIds.Should().Contain("§164.310(b)");    // Workstation Use
        controlIds.Should().Contain("§164.310(d)(1)"); // Device & Media Controls
    }

    [Fact]
    public async Task Hipaa_ComplianceReport_ContainsTechnicalSafeguards()
    {
        HttpResponseMessage response = await _adminClient.GetAsync("/api/v1/admin/compliance/Hipaa");
        string json = await response.Content.ReadAsStringAsync();
        using JsonDocument doc = JsonDocument.Parse(json);

        JsonElement sections = doc.RootElement.GetProperty("sections");
        JsonElement techSection = sections.EnumerateArray()
            .First(s => s.GetProperty("id").GetString() == "§164.312");

        techSection.GetProperty("title").GetString().Should().Be("Technical Safeguards");
        techSection.GetProperty("controls").GetArrayLength().Should().BeGreaterThanOrEqualTo(5);

        var controlIds = techSection.GetProperty("controls").EnumerateArray()
            .Select(c => c.GetProperty("control_id").GetString())
            .ToList();

        controlIds.Should().Contain("§164.312(a)(1)");      // Access Control
        controlIds.Should().Contain("§164.312(b)");          // Audit Controls
        controlIds.Should().Contain("§164.312(c)(1)");       // Integrity
        controlIds.Should().Contain("§164.312(e)(1)");       // Transmission Security
        controlIds.Should().Contain("§164.312(d)");          // Person Authentication
        controlIds.Should().Contain("§164.312(a)(2)(ii)");   // Emergency Access
    }

    [Fact]
    public async Task Hipaa_ComplianceReport_SummaryIncludesControlCounts()
    {
        HttpResponseMessage response = await _adminClient.GetAsync("/api/v1/admin/compliance/Hipaa");
        string json = await response.Content.ReadAsStringAsync();
        using JsonDocument doc = JsonDocument.Parse(json);

        string summary = doc.RootElement.GetProperty("summary").GetString()!;
        summary.Should().Contain("of");
        summary.Should().Contain("controls are compliant");
    }

    [Fact]
    public async Task Hipaa_ComplianceReport_HasGapAnalysisWithRecommendations()
    {
        HttpResponseMessage response = await _adminClient.GetAsync("/api/v1/admin/compliance/Hipaa");
        string json = await response.Content.ReadAsStringAsync();
        using JsonDocument doc = JsonDocument.Parse(json);

        // At least some controls should have recommendations (gap analysis)
        var allControls = doc.RootElement.GetProperty("sections").EnumerateArray()
            .SelectMany(s => s.GetProperty("controls").EnumerateArray())
            .ToList();

        // Some controls should be non-compliant in test env (e.g., facility access, contingency)
        allControls.Should().Contain(c =>
            c.GetProperty("status").GetString() == "NonCompliant");

        // Non-compliant controls should have recommendations
        var nonCompliant = allControls.Where(c =>
            c.GetProperty("status").GetString() == "NonCompliant").ToList();

        nonCompliant.Should().AllSatisfy(c =>
        {
            c.GetProperty("recommendation").GetString().Should().NotBeNullOrEmpty();
        });
    }

    [Fact]
    public async Task Hipaa_FrameworksEndpoint_ListsHipaa()
    {
        HttpResponseMessage response = await _adminClient.GetAsync("/api/v1/admin/compliance/frameworks");
        response.StatusCode.Should().Be(HttpStatusCode.OK);

        string json = await response.Content.ReadAsStringAsync();
        json.Should().Contain("Hipaa");
    }

    // ══════════════════════════════════════════════════════════════════
    // BAA CRUD
    // ══════════════════════════════════════════════════════════════════

    [Fact]
    public async Task Baa_Create_Returns201WithBaa()
    {
        var request = new { CounterpartyName = $"TestVendor_{Guid.NewGuid():N}" };
        HttpResponseMessage response = await _adminClient.PostAsJsonAsync("/api/v1/admin/compliance/hipaa/baa", request, TestJsonOptions.SnakeCase);

        response.StatusCode.Should().Be(HttpStatusCode.Created);

        string json = await response.Content.ReadAsStringAsync();
        using JsonDocument doc = JsonDocument.Parse(json);

        doc.RootElement.GetProperty("counterparty_name").GetString().Should().Be(request.CounterpartyName);
        doc.RootElement.GetProperty("status").GetString().Should().Be("Active");
        doc.RootElement.GetProperty("id").GetGuid().Should().NotBeEmpty();
    }

    [Fact]
    public async Task Baa_List_ReturnsCreatedBaas()
    {
        string name = $"ListTestVendor_{Guid.NewGuid():N}";
        await _adminClient.PostAsJsonAsync("/api/v1/admin/compliance/hipaa/baa", new { CounterpartyName = name }, TestJsonOptions.SnakeCase);

        HttpResponseMessage response = await _adminClient.GetAsync("/api/v1/admin/compliance/hipaa/baa");
        response.StatusCode.Should().Be(HttpStatusCode.OK);

        string json = await response.Content.ReadAsStringAsync();
        json.Should().Contain(name);
    }

    [Fact]
    public async Task Baa_GetById_ReturnsCorrectBaa()
    {
        string name = $"GetTestVendor_{Guid.NewGuid():N}";
        HttpResponseMessage createResponse = await _adminClient.PostAsJsonAsync(
            "/api/v1/admin/compliance/hipaa/baa", new { CounterpartyName = name }, TestJsonOptions.SnakeCase);

        string createJson = await createResponse.Content.ReadAsStringAsync();
        using JsonDocument createDoc = JsonDocument.Parse(createJson);
        Guid baaId = createDoc.RootElement.GetProperty("id").GetGuid();

        HttpResponseMessage getResponse = await _adminClient.GetAsync($"/api/v1/admin/compliance/hipaa/baa/{baaId}");
        getResponse.StatusCode.Should().Be(HttpStatusCode.OK);

        string getJson = await getResponse.Content.ReadAsStringAsync();
        using JsonDocument getDoc = JsonDocument.Parse(getJson);
        getDoc.RootElement.GetProperty("counterparty_name").GetString().Should().Be(name);
    }

    [Fact]
    public async Task Baa_Update_ReturnsUpdatedBaa()
    {
        string originalName = $"UpdateOrig_{Guid.NewGuid():N}";
        HttpResponseMessage createResponse = await _adminClient.PostAsJsonAsync(
            "/api/v1/admin/compliance/hipaa/baa", new { CounterpartyName = originalName }, TestJsonOptions.SnakeCase);

        string createJson = await createResponse.Content.ReadAsStringAsync();
        using JsonDocument createDoc = JsonDocument.Parse(createJson);
        Guid baaId = createDoc.RootElement.GetProperty("id").GetGuid();

        string updatedName = $"UpdateNew_{Guid.NewGuid():N}";
        HttpResponseMessage updateResponse = await _adminClient.PutAsJsonAsync(
            $"/api/v1/admin/compliance/hipaa/baa/{baaId}",
            new { CounterpartyName = updatedName, Status = "Renewed" }, TestJsonOptions.SnakeCase);

        updateResponse.StatusCode.Should().Be(HttpStatusCode.OK);

        string updateJson = await updateResponse.Content.ReadAsStringAsync();
        using JsonDocument updateDoc = JsonDocument.Parse(updateJson);
        updateDoc.RootElement.GetProperty("counterparty_name").GetString().Should().Be(updatedName);
        updateDoc.RootElement.GetProperty("status").GetString().Should().Be("Renewed");
    }

    [Fact]
    public async Task Baa_Delete_Returns204()
    {
        HttpResponseMessage createResponse = await _adminClient.PostAsJsonAsync(
            "/api/v1/admin/compliance/hipaa/baa",
            new { CounterpartyName = $"DeleteTest_{Guid.NewGuid():N}" }, TestJsonOptions.SnakeCase);

        string createJson = await createResponse.Content.ReadAsStringAsync();
        using JsonDocument createDoc = JsonDocument.Parse(createJson);
        Guid baaId = createDoc.RootElement.GetProperty("id").GetGuid();

        HttpResponseMessage deleteResponse = await _adminClient.DeleteAsync($"/api/v1/admin/compliance/hipaa/baa/{baaId}");
        deleteResponse.StatusCode.Should().Be(HttpStatusCode.NoContent);

        HttpResponseMessage getResponse = await _adminClient.GetAsync($"/api/v1/admin/compliance/hipaa/baa/{baaId}");
        getResponse.StatusCode.Should().Be(HttpStatusCode.NotFound);
    }

    [Fact]
    public async Task Baa_GetNonExistent_Returns404()
    {
        HttpResponseMessage response = await _adminClient.GetAsync($"/api/v1/admin/compliance/hipaa/baa/{Guid.NewGuid()}");
        response.StatusCode.Should().Be(HttpStatusCode.NotFound);
    }

    [Fact]
    public async Task Baa_CreateWithoutName_Returns400()
    {
        HttpResponseMessage response = await _adminClient.PostAsJsonAsync(
            "/api/v1/admin/compliance/hipaa/baa",
            new { CounterpartyName = "" }, TestJsonOptions.SnakeCase);

        response.StatusCode.Should().Be(HttpStatusCode.BadRequest);
    }

    // ══════════════════════════════════════════════════════════════════
    // PHI Access Policy Enforcement
    // ══════════════════════════════════════════════════════════════════

    [Fact]
    public async Task PhiPolicy_Create_Returns201()
    {
        var request = new
        {
            Name = $"TreatmentAccess_{Guid.NewGuid():N}",
            AllowedPurpose = "Treatment",
            ResourcePattern = "*"
        };

        HttpResponseMessage response = await _adminClient.PostAsJsonAsync(
            "/api/v1/admin/compliance/hipaa/phi-policies", request, TestJsonOptions.SnakeCase);

        response.StatusCode.Should().Be(HttpStatusCode.Created);

        string json = await response.Content.ReadAsStringAsync();
        using JsonDocument doc = JsonDocument.Parse(json);
        doc.RootElement.GetProperty("name").GetString().Should().Be(request.Name);
        doc.RootElement.GetProperty("allowed_purpose").GetString().Should().Be("Treatment");
    }

    [Fact]
    public async Task PhiPolicy_List_ReturnsCreatedPolicies()
    {
        string name = $"ListPolicy_{Guid.NewGuid():N}";
        await _adminClient.PostAsJsonAsync(
            "/api/v1/admin/compliance/hipaa/phi-policies",
            new { Name = name, AllowedPurpose = "Payment" }, TestJsonOptions.SnakeCase);

        HttpResponseMessage response = await _adminClient.GetAsync("/api/v1/admin/compliance/hipaa/phi-policies");
        response.StatusCode.Should().Be(HttpStatusCode.OK);

        string json = await response.Content.ReadAsStringAsync();
        json.Should().Contain(name);
    }

    [Fact]
    public async Task PhiPolicy_Delete_Returns204()
    {
        HttpResponseMessage createResponse = await _adminClient.PostAsJsonAsync(
            "/api/v1/admin/compliance/hipaa/phi-policies",
            new { Name = $"DeletePolicy_{Guid.NewGuid():N}", AllowedPurpose = "Operations" }, TestJsonOptions.SnakeCase);

        string createJson = await createResponse.Content.ReadAsStringAsync();
        using JsonDocument createDoc = JsonDocument.Parse(createJson);
        Guid policyId = createDoc.RootElement.GetProperty("id").GetGuid();

        HttpResponseMessage deleteResponse = await _adminClient.DeleteAsync(
            $"/api/v1/admin/compliance/hipaa/phi-policies/{policyId}");
        deleteResponse.StatusCode.Should().Be(HttpStatusCode.NoContent);
    }

    [Fact]
    public async Task PhiPolicy_CreateWithMissingFields_Returns400()
    {
        HttpResponseMessage response = await _adminClient.PostAsJsonAsync(
            "/api/v1/admin/compliance/hipaa/phi-policies",
            new { Name = "", AllowedPurpose = "" }, TestJsonOptions.SnakeCase);

        response.StatusCode.Should().Be(HttpStatusCode.BadRequest);
    }

    // ══════════════════════════════════════════════════════════════════
    // PHI Access Check (Minimum Necessary)
    // ══════════════════════════════════════════════════════════════════

    [Fact]
    public async Task PhiAccessCheck_WithMatchingPolicy_ReturnsAllowed()
    {
        // Create a policy allowing "Treatment" access
        await _adminClient.PostAsJsonAsync(
            "/api/v1/admin/compliance/hipaa/phi-policies",
            new { Name = $"CheckPolicy_{Guid.NewGuid():N}", AllowedPurpose = "Treatment", ResourcePattern = "*" }, TestJsonOptions.SnakeCase);

        Guid userId = Guid.NewGuid();
        HttpResponseMessage response = await _adminClient.PostAsJsonAsync(
            "/api/v1/admin/compliance/hipaa/phi-access/check",
            new { UserId = userId, ResourceId = "patient-record-123", AccessPurpose = "Treatment" }, TestJsonOptions.SnakeCase);

        response.StatusCode.Should().Be(HttpStatusCode.OK);

        string json = await response.Content.ReadAsStringAsync();
        using JsonDocument doc = JsonDocument.Parse(json);
        doc.RootElement.GetProperty("allowed").GetBoolean().Should().BeTrue();
    }

    [Fact]
    public async Task PhiAccessCheck_WithNonMatchingPurpose_ReturnsDenied()
    {
        Guid userId = Guid.NewGuid();
        HttpResponseMessage response = await _adminClient.PostAsJsonAsync(
            "/api/v1/admin/compliance/hipaa/phi-access/check",
            new { UserId = userId, ResourceId = "patient-record-456", AccessPurpose = $"UnknownPurpose_{Guid.NewGuid():N}" }, TestJsonOptions.SnakeCase);

        response.StatusCode.Should().Be(HttpStatusCode.OK);

        string json = await response.Content.ReadAsStringAsync();
        using JsonDocument doc = JsonDocument.Parse(json);
        doc.RootElement.GetProperty("allowed").GetBoolean().Should().BeFalse();
    }

    [Fact]
    public async Task PhiAccessCheck_MissingFields_Returns400()
    {
        HttpResponseMessage response = await _adminClient.PostAsJsonAsync(
            "/api/v1/admin/compliance/hipaa/phi-access/check",
            new { UserId = Guid.Empty, ResourceId = "", AccessPurpose = "" }, TestJsonOptions.SnakeCase);

        response.StatusCode.Should().Be(HttpStatusCode.BadRequest);
    }

    // ══════════════════════════════════════════════════════════════════
    // Break-the-Glass Emergency Access
    // ══════════════════════════════════════════════════════════════════

    [Fact]
    public async Task BreakTheGlass_WithValidRequest_ReturnsGranted()
    {
        Guid userId = Guid.NewGuid();
        HttpResponseMessage response = await _adminClient.PostAsJsonAsync(
            "/api/v1/admin/compliance/hipaa/phi-access/break-the-glass",
            new { UserId = userId, ResourceId = "critical-patient-789", Reason = "Emergency room life-threatening situation" }, TestJsonOptions.SnakeCase);

        response.StatusCode.Should().Be(HttpStatusCode.OK);

        string json = await response.Content.ReadAsStringAsync();
        using JsonDocument doc = JsonDocument.Parse(json);
        doc.RootElement.GetProperty("granted").GetBoolean().Should().BeTrue();
        doc.RootElement.GetProperty("access_type").GetString().Should().Be("break_the_glass");
    }

    [Fact]
    public async Task BreakTheGlass_WithoutReason_Returns400()
    {
        HttpResponseMessage response = await _adminClient.PostAsJsonAsync(
            "/api/v1/admin/compliance/hipaa/phi-access/break-the-glass",
            new { UserId = Guid.NewGuid(), ResourceId = "some-resource", Reason = "" }, TestJsonOptions.SnakeCase);

        response.StatusCode.Should().Be(HttpStatusCode.BadRequest);
    }

    [Fact]
    public async Task BreakTheGlass_MissingUserId_Returns400()
    {
        HttpResponseMessage response = await _adminClient.PostAsJsonAsync(
            "/api/v1/admin/compliance/hipaa/phi-access/break-the-glass",
            new { UserId = Guid.Empty, ResourceId = "some-resource", Reason = "Emergency" }, TestJsonOptions.SnakeCase);

        response.StatusCode.Should().Be(HttpStatusCode.BadRequest);
    }

    // ══════════════════════════════════════════════════════════════════
    // Compliance Report Completeness
    // ══════════════════════════════════════════════════════════════════

    [Fact]
    public async Task Hipaa_ComplianceReport_AllControlsHaveRequiredFields()
    {
        HttpResponseMessage response = await _adminClient.GetAsync("/api/v1/admin/compliance/Hipaa");
        string json = await response.Content.ReadAsStringAsync();
        using JsonDocument doc = JsonDocument.Parse(json);

        var allControls = doc.RootElement.GetProperty("sections").EnumerateArray()
            .SelectMany(s => s.GetProperty("controls").EnumerateArray())
            .ToList();

        allControls.Should().NotBeEmpty();

        foreach (JsonElement control in allControls)
        {
            control.GetProperty("control_id").GetString().Should().NotBeNullOrEmpty();
            control.GetProperty("description").GetString().Should().NotBeNullOrEmpty();
            control.GetProperty("status").GetString().Should().BeOneOf("Compliant", "NonCompliant", "PartiallyCompliant", "NotApplicable");
        }
    }

    [Fact]
    public async Task Hipaa_ComplianceReport_CompliantControlsHaveEvidence()
    {
        HttpResponseMessage response = await _adminClient.GetAsync("/api/v1/admin/compliance/Hipaa");
        string json = await response.Content.ReadAsStringAsync();
        using JsonDocument doc = JsonDocument.Parse(json);

        var compliantControls = doc.RootElement.GetProperty("sections").EnumerateArray()
            .SelectMany(s => s.GetProperty("controls").EnumerateArray())
            .Where(c => c.GetProperty("status").GetString() == "Compliant")
            .ToList();

        compliantControls.Should().NotBeEmpty("there should be some compliant controls");

        foreach (JsonElement control in compliantControls)
        {
            control.GetProperty("evidence").GetString().Should().NotBeNullOrEmpty(
                $"compliant control {control.GetProperty("control_id").GetString()} should have evidence");
        }
    }

    [Fact]
    public async Task Hipaa_ComplianceReport_HasGeneratedAtTimestamp()
    {
        HttpResponseMessage response = await _adminClient.GetAsync("/api/v1/admin/compliance/Hipaa");
        string json = await response.Content.ReadAsStringAsync();
        using JsonDocument doc = JsonDocument.Parse(json);

        string generatedAt = doc.RootElement.GetProperty("generated_at").GetString()!;
        DateTimeOffset.TryParse(generatedAt, out DateTimeOffset parsed).Should().BeTrue();
        parsed.Should().BeCloseTo(DateTimeOffset.UtcNow, TimeSpan.FromMinutes(5));
    }
}
