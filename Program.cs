using System.Collections.Concurrent;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Threading.Channels;
using Microsoft.AspNetCore.HttpOverrides;
using Microsoft.EntityFrameworkCore;

var builder = WebApplication.CreateBuilder(args);
var cfg = builder.Configuration;
builder.WebHost.UseUrls($"http://+:{Environment.GetEnvironmentVariable("PORT") ?? "8080"}");
builder.Services.Configure<ForwardedHeadersOptions>(o =>
{
    o.ForwardedHeaders = ForwardedHeaders.XForwardedFor | ForwardedHeaders.XForwardedProto;
    o.KnownNetworks.Clear(); o.KnownProxies.Clear();
});
builder.Services.AddDbContext<Db>(o => o.UseNpgsql(ConnStr(cfg["DATABASE_URL"]!)));
builder.Services.AddSingleton(Channel.CreateUnbounded<int>());
builder.Services.AddHttpClient();
builder.Services.AddHostedService<Worker>();

var app = builder.Build();
using (var s = app.Services.CreateScope()) s.ServiceProvider.GetRequiredService<Db>().Database.EnsureCreated();
app.UseForwardedHeaders();
app.UseDefaultFiles();
app.UseStaticFiles();

string Token() => Convert.ToHexString(HMACSHA256.HashData(Encoding.UTF8.GetBytes(cfg["PIN"]!), Encoding.UTF8.GetBytes("lead-inbox-v1")));
bool Authed(HttpContext c) => c.Request.Cookies["auth"] is string v &&
    CryptographicOperations.FixedTimeEquals(Encoding.UTF8.GetBytes(v), Encoding.UTF8.GetBytes(Token()));
var fails = new ConcurrentDictionary<string, (int n, DateTime t)>();
string[] statuses = ["Jauns", "Piezvanīts", "Tikšanās norunāta", "Nav aktuāls"];

app.MapGet("/inbox", () => Results.File(Path.Combine(app.Environment.WebRootPath, "inbox.html"), "text/html"));

app.MapPost("/api/login", (LoginIn b, HttpContext c) =>
{
    var ip = c.Connection.RemoteIpAddress?.ToString() ?? "?";
    fails.TryGetValue(ip, out var f);
    if (f.n >= 5 && DateTime.UtcNow - f.t < TimeSpan.FromMinutes(10)) return Results.StatusCode(429);
    var ok = CryptographicOperations.FixedTimeEquals(Encoding.UTF8.GetBytes(b.Pin ?? ""), Encoding.UTF8.GetBytes(cfg["PIN"]!));
    if (!ok) { fails[ip] = (f.n + 1, DateTime.UtcNow); return Results.Unauthorized(); }
    fails.TryRemove(ip, out _);
    c.Response.Cookies.Append("auth", Token(), new CookieOptions
    { HttpOnly = true, Secure = c.Request.IsHttps, SameSite = SameSiteMode.Lax, MaxAge = TimeSpan.FromDays(30) });
    return Results.Ok();
});

app.MapPost("/api/leads", async (LeadIn b, Db db, Channel<int> ch) =>
{
    if (!string.IsNullOrEmpty(b.Website)) return Results.Ok(); // honeypot
    if (string.IsNullOrWhiteSpace(b.Name) || (b.Phone?.Count(char.IsDigit) ?? 0) < 7 || b.Email is not { } e || !e.Contains('@'))
        return Results.BadRequest(new { error = "Pārbaudi vārdu, tālruni un e-pastu." });
    var l = new Lead
    {
        Name = U.T(b.Name, 100), Phone = U.T(b.Phone, 40), Email = U.T(b.Email, 150),
        Company = U.T(b.Company, 150), Industry = U.T(b.Industry, 100),
        Turnover = U.T(b.Turnover, 60), Goal = U.T(b.Goal, 1500)
    };
    db.Leads.Add(l);
    await db.SaveChangesAsync();
    ch.Writer.TryWrite(l.Id);
    return Results.Ok();
});

app.MapGet("/api/leads", async (HttpContext c, Db db) =>
    !Authed(c) ? Results.Unauthorized()
               : Results.Ok(await db.Leads.OrderByDescending(x => x.CreatedAt).Take(500).ToListAsync()));

app.MapPatch("/api/leads/{id:int}/status", async (int id, StatusIn b, HttpContext c, Db db) =>
{
    if (!Authed(c)) return Results.Unauthorized();
    if (!statuses.Contains(b.Status)) return Results.BadRequest();
    var l = await db.Leads.FindAsync(id);
    if (l is null) return Results.NotFound();
    l.Status = b.Status;
    await db.SaveChangesAsync();
    return Results.Ok();
});

app.Run();

static string ConnStr(string url)
{
    if (!url.StartsWith("postgres")) return url;
    var u = new Uri(url); var ui = u.UserInfo.Split(':', 2);
    return $"Host={u.Host};Port={(u.Port > 0 ? u.Port : 5432)};Database={u.AbsolutePath.TrimStart('/')};" +
           $"Username={Uri.UnescapeDataString(ui[0])};Password={Uri.UnescapeDataString(ui[1])};SSL Mode=Require";
}

record LoginIn(string? Pin);
record StatusIn(string Status);
record LeadIn(string? Name, string? Phone, string? Email, string? Company, string? Industry, string? Turnover, string? Goal, string? Website);

static class U { public static string T(string? s, int n) { s = (s ?? "").Trim(); return s.Length > n ? s[..n] : s; } }

class Lead
{
    public int Id { get; set; }
    public string Name { get; set; } = "";
    public string Phone { get; set; } = "";
    public string Email { get; set; } = "";
    public string Company { get; set; } = "";
    public string Industry { get; set; } = "";
    public string Turnover { get; set; } = "";
    public string Goal { get; set; } = "";
    public string Status { get; set; } = "Jauns";
    public DateTime CreatedAt { get; set; } = DateTime.UtcNow;
    public string? Rating { get; set; }
    public string? Reason { get; set; }
    public string? Opener { get; set; }
}

class Db(DbContextOptions<Db> o) : DbContext(o) { public DbSet<Lead> Leads => Set<Lead>(); }

class Worker(Channel<int> ch, IServiceScopeFactory sf, IHttpClientFactory hf, IConfiguration cfg, ILogger<Worker> log) : BackgroundService
{
    protected override async Task ExecuteAsync(CancellationToken ct)
    {
        await foreach (var id in ch.Reader.ReadAllAsync(ct)) _ = Task.Run(() => Handle(id), ct);
    }

    async Task Handle(int id)
    {
        try
        {
            using var scope = sf.CreateScope();
            var db = scope.ServiceProvider.GetRequiredService<Db>();
            var l = await db.Leads.FindAsync(id);
            if (l is null) return;
            try
            {
                using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(15));
                var (r, why, op) = await Evaluate(l, cts.Token);
                l.Rating = r; l.Reason = why; l.Opener = op;
                await db.SaveChangesAsync();
            }
            catch (Exception ex) { log.LogWarning(ex, "AI evaluation failed for lead {Id}", id); }
            await Notify(l);
        }
        catch (Exception ex) { log.LogError(ex, "Handling lead {Id} failed", id); }
    }

    async Task<(string, string, string)> Evaluate(Lead l, CancellationToken ct)
    {
        const string sys = """
            Tu esi pieredzējis B2B pārdošanas vadītājs. Novērtē ienākošo līdu, lai pārdevējs zina, kuram zvanīt pirmajam.
            Karsts: skaidrs, konkrēts mērķis vai problēma, reāls uzņēmums, pamatots apgrozījums, ticami kontakti - zvanīt uzreiz.
            Silts: zināms potenciāls, bet trūkst konkrētības, mazs apgrozījums vai nepilnīga informācija.
            Auksts: neskaidrs vai tukšs mērķis, testa/surogātdati, nereāli kontakti, nav uzņēmuma vai ļoti zems apgrozījums.
            Atbildi TIKAI ar JSON, bez markdown: {"rating":"Karsts|Silts|Auksts","reason":"viens teikums latviski, kāpēc","opener":"viens teikums latviski, ar ko pārdevējs var sākt zvanu, balstoties uz līda mērķi"}
            """;
        var msg = $"Vārds: {l.Name}\nTālrunis: {l.Phone}\nE-pasts: {l.Email}\nUzņēmums: {l.Company}\nNozare: {l.Industry}\nMēneša apgrozījums: {l.Turnover}\nKo vēlas sasniegt: {l.Goal}";
        var req = new HttpRequestMessage(HttpMethod.Post, "https://api.openai.com/v1/chat/completions")
        {
            Content = new StringContent(JsonSerializer.Serialize(new
            {
                model = cfg["OPENAI_MODEL"] ?? "gpt-4o-mini",
                response_format = new { type = "json_object" },
                messages = new object[] {
                    new { role = "system", content = sys },
                    new { role = "user", content = msg } }
            }), Encoding.UTF8, "application/json")
        };
        req.Headers.Add("Authorization", "Bearer " + cfg["OPENAI_API_KEY"]);
        var res = await hf.CreateClient().SendAsync(req, ct);
        var body = await res.Content.ReadAsStringAsync(ct);
        if (!res.IsSuccessStatusCode) throw new Exception($"OpenAI {(int)res.StatusCode}: {U.T(body, 300)}");
        using var doc = JsonDocument.Parse(body);
        var text = doc.RootElement.GetProperty("choices")[0].GetProperty("message").GetProperty("content").GetString()!;
        text = text[text.IndexOf('{')..(text.LastIndexOf('}') + 1)];
        using var j = JsonDocument.Parse(text);
        var rating = j.RootElement.GetProperty("rating").GetString()!;
        if (rating is not ("Karsts" or "Silts" or "Auksts")) rating = "Silts";
        return (rating, U.T(j.RootElement.GetProperty("reason").GetString(), 400), U.T(j.RootElement.GetProperty("opener").GetString(), 400));
    }

    async Task Notify(Lead l)
    {
        var hook = cfg["DISCORD_WEBHOOK_URL"];
        if (string.IsNullOrEmpty(hook)) return;
        var color = l.Rating switch { "Karsts" => 0xE5484D, "Silts" => 0xF5A524, "Auksts" => 0x4C8DFF, _ => 0x888888 };
        object F(string n, string v) => new { name = n, value = string.IsNullOrWhiteSpace(v) ? "-" : U.T(v, 1000), inline = false };
        var payload = new
        {
            content = l.Rating == "Karsts" ? "@here 🔥 Karsts līds!" : "Jauns līds",
            embeds = new[] { new {
                title = $"{l.Name} ({l.Rating ?? "bez vērtējuma"})",
                url = (cfg["BASE_URL"] ?? "").TrimEnd('/') + "/inbox",
                color,
                fields = new[] {
                    F("Tālrunis", l.Phone), F("E-pasts", l.Email),
                    F("Uzņēmums / nozare", $"{l.Company} / {l.Industry}"),
                    F("Apgrozījums", l.Turnover), F("Mērķis", l.Goal),
                    F("AI vērtējums", l.Reason ?? ""), F("Sākuma teikums", l.Opener ?? "") } } }
        };
        var res = await hf.CreateClient().PostAsync(hook, new StringContent(JsonSerializer.Serialize(payload), Encoding.UTF8, "application/json"));
        if (!res.IsSuccessStatusCode) log.LogWarning("Discord returned {Code}", res.StatusCode);
    }
}
