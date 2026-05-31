using System.Collections.Concurrent;
using System.Text.Json;
using System.Text.Json.Serialization;
using QRCoder;

var builder = WebApplication.CreateBuilder(args);
builder.Services.AddHttpClient();
var app = builder.Build();

app.UseDefaultFiles();
app.UseStaticFiles();

var cfg = app.Configuration.GetSection("Keycloak");
string baseUrl = cfg["BaseUrl"]!;
string realm = cfg["Realm"]!;
string clientId = cfg["ClientId"]!;
string clientSecret = cfg["ClientSecret"]!;
string scope = cfg["Scope"] ?? "openid";

string deviceUrl = $"{baseUrl}/realms/{realm}/protocol/openid-connect/auth/device";
string tokenUrl = $"{baseUrl}/realms/{realm}/protocol/openid-connect/token";

var sessions = new ConcurrentDictionary<string, DeviceSession>();

app.MapPost("/api/device/start", async (IHttpClientFactory f) =>
{
    var http = f.CreateClient();
    var resp = await http.PostAsync(deviceUrl, new FormUrlEncodedContent(new Dictionary<string, string>
    {
        ["client_id"] = clientId,
        ["client_secret"] = clientSecret,
        ["scope"] = scope
    }));

    if (!resp.IsSuccessStatusCode)
        return Results.Problem("Start Fail" + await resp.Content.ReadAsStringAsync());

    var dr = await resp.Content.ReadFromJsonAsync<DeviceResponse>();
    if (dr is null) return Results.Problem("Invalid Response Form Keycloak");

    var sid = Guid.NewGuid().ToString("N");
    sessions[sid] = new DeviceSession
    {
        DeviceCode = dr.DeviceCode,
        Interval = dr.Interval <= 0 ? 5 : dr.Interval,
        ExpiresAt = DateTime.UtcNow.AddSeconds(dr.ExpiresIn)
    };


    string qrTarget = dr.VerificationUriComplete ?? dr.VerificationUri;
    using var generator = new QRCodeGenerator();
    using var qrData = generator.CreateQrCode(qrTarget, QRCodeGenerator.ECCLevel.Q);
    var png = new PngByteQRCode(qrData).GetGraphic(10);
    string qrBase64 = "data:image/png;base64," + Convert.ToBase64String(png);

    return Results.Ok(new
    {
        sessionId = sid,
        userCode = dr.UserCode,
        verificationUri = dr.VerificationUri,
        interval = dr.Interval,
        qr = qrBase64
    });
});

app.MapPost("/api/device/poll", async (PollRequest req, IHttpClientFactory f) =>
{
    if (!sessions.TryGetValue(req.SessionId, out var s))
        return Results.Ok(new { status = "error", error = "unknown_session" });

    if (s.Token is not null)
        return Results.Ok(new { status = "complete", token = s.Token });

    if (DateTime.UtcNow > s.ExpiresAt)
    {
        sessions.TryRemove(req.SessionId, out _);
        return Results.Ok(new { status = "expired" });
    }

    var http = f.CreateClient();
    var resp = await http.PostAsync(tokenUrl, new FormUrlEncodedContent(new Dictionary<string, string>
    {
        ["client_id"] = clientId,
        ["client_secret"] = clientSecret,
        ["grant_type"] = "urn:ietf:params:oauth:grant-type:device_code",
        ["device_code"] = s.DeviceCode
    }));

    var body = await resp.Content.ReadAsStringAsync();

    if (resp.IsSuccessStatusCode)
    {
        var tr = JsonSerializer.Deserialize<TokenResponse>(body);
        s.Token = tr;
        Console.WriteLine("========================================");
        Console.WriteLine($"{tr}");
        Console.WriteLine("========================================");
        return Results.Ok(new { status = "complete", token = tr });
    }

    var err = JsonSerializer.Deserialize<ErrorResponse>(body);
    return err?.Error switch
    {
        "authorization_pending" => Results.Ok(new { status = "pending", interval = s.Interval }),
        "slow_down" => Results.Ok(new { status = "pending", interval = ++s.Interval }),
        "expired_token" => Results.Ok(new { status = "expired" }),
        _ => Results.Ok(new { status = "error", error = err?.Error ?? "unknown" })
    };
});

app.Run();

record DeviceResponse(
    [property: JsonPropertyName("device_code")] string DeviceCode,
    [property: JsonPropertyName("user_code")] string UserCode,
    [property: JsonPropertyName("verification_uri")] string VerificationUri,
    [property: JsonPropertyName("verification_uri_complete")] string? VerificationUriComplete,
    [property: JsonPropertyName("expires_in")] int ExpiresIn,
    [property: JsonPropertyName("interval")] int Interval);

record TokenResponse(
    [property: JsonPropertyName("access_token")] string AccessToken,
    [property: JsonPropertyName("refresh_token")] string? RefreshToken,
    [property: JsonPropertyName("expires_in")] int ExpiresIn,
    [property: JsonPropertyName("token_type")] string TokenType);

record ErrorResponse([property: JsonPropertyName("error")] string Error);
record PollRequest(string SessionId);

class DeviceSession
{
    public string DeviceCode { get; set; } = "";
    public int Interval { get; set; }
    public DateTime ExpiresAt { get; set; }
    public TokenResponse? Token { get; set; }
}
