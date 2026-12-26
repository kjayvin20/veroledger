using System.Diagnostics;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Microsoft.Data.Sqlite;

var builder = WebApplication.CreateBuilder(args);
var app = builder.Build();

const string DbConnectionString = "Data Source=portal.db";
const string WeakJwtSecret = "secret123"; // Intentionally weak HMAC secret

InitializeDatabase();

// VULNERABILITY #6: Security Misconfiguration (Leaky headers + full stack traces)
app.Use(async (context, next) =>
{
    context.Response.Headers["X-Powered-By"] = "ASP.NET Core 10.0 / VeroLedger-Dev";
    try
    {
        await next();
    }
    catch (Exception ex)
    {
        context.Response.StatusCode = 500;
        context.Response.ContentType = "application/json";
        await context.Response.WriteAsync(JsonSerializer.Serialize(new
        {
            error = "Unhandled Server Exception",
            detail = ex.Message,
            stackTrace = ex.ToString()
        }));
    }
});

app.UseDefaultFiles();
app.UseStaticFiles();

// 1. AUTHENTICATION (POST /api/auth/login)
app.MapPost("/api/auth/login", (LoginRequest req) =>
{
    using var conn = new SqliteConnection(DbConnectionString);
    conn.Open();
    using var cmd = conn.CreateCommand();
    cmd.CommandText = "SELECT Id, Username, Role, CompanyName FROM Users WHERE Username = @u AND Password = @p";
    cmd.Parameters.AddWithValue("@u", req.Username ?? "");
    cmd.Parameters.AddWithValue("@p", req.Password ?? "");

    using var reader = cmd.ExecuteReader();
    if (!reader.Read())
        return Results.Unauthorized();

    var user = new UserClaims(
        reader.GetInt32(0),
        reader.GetString(1),
        reader.GetString(2),
        reader.GetString(3)
    );

    var token = CreateJwt(user);
    return Results.Ok(new { token, user });
});

// List current user's own invoices (baseline legitimate view)
app.MapGet("/api/invoices", (HttpContext ctx) =>
{
    var user = Authenticate(ctx);
    if (user is null) return Results.Unauthorized();

    using var conn = new SqliteConnection(DbConnectionString);
    conn.Open();
    using var cmd = conn.CreateCommand();
    cmd.CommandText = "SELECT Id, ClientName, Amount, Status FROM Invoices WHERE OwnerUserId = @uid";
    cmd.Parameters.AddWithValue("@uid", user.Sub);

    var list = new List<object>();
    using var reader = cmd.ExecuteReader();
    while (reader.Read())
    {
        list.Add(new
        {
            id = reader.GetInt32(0),
            clientName = reader.GetString(1),
            amount = reader.GetDouble(2),
            status = reader.GetString(3)
        });
    }
    return Results.Ok(list);
});

// 2. VULNERABILITY #1: IDOR / BOLA (GET /api/invoices/{id})
// Checks that the user is logged in, but never verifies OwnerUserId == user.Sub
app.MapGet("/api/invoices/{id:int}", (int id, HttpContext ctx) =>
{
    var user = Authenticate(ctx);
    if (user is null) return Results.Unauthorized();

    using var conn = new SqliteConnection(DbConnectionString);
    conn.Open();
    using var cmd = conn.CreateCommand();
    cmd.CommandText = "SELECT Id, OwnerUserId, ClientName, Amount, Status, InternalNotes FROM Invoices WHERE Id = @id";
    cmd.Parameters.AddWithValue("@id", id);

    using var reader = cmd.ExecuteReader();
    if (!reader.Read())
        return Results.NotFound(new { error = "Invoice not found" });

    return Results.Ok(new
    {
        id = reader.GetInt32(0),
        ownerUserId = reader.GetInt32(1),
        clientName = reader.GetString(2),
        amount = reader.GetDouble(3),
        status = reader.GetString(4),
        internalNotes = reader.GetString(5)
    });
});

// 3. VULNERABILITY #3: SQL INJECTION (GET /api/products/search?q=)
// Direct string interpolation into SQL query
app.MapGet("/api/products/search", (string? q, HttpContext ctx) =>
{
    var user = Authenticate(ctx);
    if (user is null) return Results.Unauthorized();

    using var conn = new SqliteConnection(DbConnectionString);
    conn.Open();
    using var cmd = conn.CreateCommand();
    cmd.CommandText = $"SELECT Id, Sku, Name, Price FROM Products WHERE IsInternal = 0 AND Name LIKE '%{q ?? ""}%'";

    var results = new List<object>();
    using var reader = cmd.ExecuteReader();
    while (reader.Read())
    {
        results.Add(new
        {
            id = reader.GetValue(0)?.ToString(),
            sku = reader.GetValue(1)?.ToString(),
            name = reader.GetValue(2)?.ToString(),
            price = reader.GetValue(3)?.ToString()
        });
    }
    return Results.Ok(results);
});

// 4. VULNERABILITY #4: STORED XSS (POST & GET /api/tickets)
// Stores raw HTML/JS payloads without sanitization or output encoding
app.MapPost("/api/tickets", (TicketRequest req, HttpContext ctx) =>
{
    var user = Authenticate(ctx);
    if (user is null) return Results.Unauthorized();

    using var conn = new SqliteConnection(DbConnectionString);
    conn.Open();
    using var cmd = conn.CreateCommand();
    cmd.CommandText = "INSERT INTO SupportTickets (Author, Subject, Message, CreatedAt) VALUES (@a, @s, @m, @t)";
    cmd.Parameters.AddWithValue("@a", user.Username);
    cmd.Parameters.AddWithValue("@s", req.Subject ?? "");
    cmd.Parameters.AddWithValue("@m", req.Message ?? "");
    cmd.Parameters.AddWithValue("@t", DateTime.UtcNow.ToString("yyyy-MM-dd HH:mm:ss"));
    cmd.ExecuteNonQuery();

    return Results.Ok(new { status = "Ticket submitted" });
});

app.MapGet("/api/tickets", (HttpContext ctx) =>
{
    var user = Authenticate(ctx);
    if (user is null) return Results.Unauthorized();

    using var conn = new SqliteConnection(DbConnectionString);
    conn.Open();
    using var cmd = conn.CreateCommand();
    cmd.CommandText = "SELECT Id, Author, Subject, Message, CreatedAt FROM SupportTickets ORDER BY Id DESC";

    var tickets = new List<object>();
    using var reader = cmd.ExecuteReader();
    while (reader.Read())
    {
        tickets.Add(new
        {
            id = reader.GetInt32(0),
            author = reader.GetString(1),
            subject = reader.GetString(2),
            message = reader.GetString(3),
            createdAt = reader.GetString(4)
        });
    }
    return Results.Ok(tickets);
});

// 5. VULNERABILITY #5: OS COMMAND INJECTION (POST /api/admin/ping)
// Passes unsanitized host string straight into /bin/sh -c
app.MapPost("/api/admin/ping", (PingRequest req, HttpContext ctx) =>
{
    var user = Authenticate(ctx);
    if (user is null) return Results.Unauthorized();
    if (!string.Equals(user.Role, "admin", StringComparison.OrdinalIgnoreCase))
        return Results.StatusCode(403);

    var psi = new ProcessStartInfo
    {
        FileName = "/bin/sh",
        Arguments = $"-c \"ping -c 1 {req.Host}\"",
        RedirectStandardOutput = true,
        RedirectStandardError = true,
        UseShellExecute = false
    };

    using var proc = Process.Start(psi)!;
    var output = proc.StandardOutput.ReadToEnd() + proc.StandardError.ReadToEnd();
    proc.WaitForExit(5000);

    return Results.Ok(new { executed = $"ping -c 1 {req.Host}", output });
});

// Admin user directory (reachable via tampered JWT role=admin)
app.MapGet("/api/admin/users", (HttpContext ctx) =>
{
    var user = Authenticate(ctx);
    if (user is null) return Results.Unauthorized();
    if (!string.Equals(user.Role, "admin", StringComparison.OrdinalIgnoreCase))
        return Results.StatusCode(403);

    using var conn = new SqliteConnection(DbConnectionString);
    conn.Open();
    using var cmd = conn.CreateCommand();
    cmd.CommandText = "SELECT Id, Username, Password, Role, CompanyName FROM Users";

    var users = new List<object>();
    using var reader = cmd.ExecuteReader();
    while (reader.Read())
    {
        users.Add(new
        {
            id = reader.GetInt32(0),
            username = reader.GetString(1),
            password = reader.GetString(2),
            role = reader.GetString(3),
            companyName = reader.GetString(4)
        });
    }
    return Results.Ok(users);
});

app.Urls.Add("http://0.0.0.0:8080");
app.Run();

// --- Helper Methods ---

static void InitializeDatabase()
{
    using var conn = new SqliteConnection(DbConnectionString);
    conn.Open();
    using var cmd = conn.CreateCommand();
    cmd.CommandText = """
        CREATE TABLE IF NOT EXISTS Users (
            Id INTEGER PRIMARY KEY,
            Username TEXT NOT NULL UNIQUE,
            Password TEXT NOT NULL,
            Role TEXT NOT NULL,
            CompanyName TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS Invoices (
            Id INTEGER PRIMARY KEY,
            OwnerUserId INTEGER NOT NULL,
            ClientName TEXT NOT NULL,
            Amount REAL NOT NULL,
            Status TEXT NOT NULL,
            InternalNotes TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS Products (
            Id INTEGER PRIMARY KEY,
            Sku TEXT NOT NULL,
            Name TEXT NOT NULL,
            Price REAL NOT NULL,
            IsInternal INTEGER NOT NULL
        );
        CREATE TABLE IF NOT EXISTS SupportTickets (
            Id INTEGER PRIMARY KEY AUTOINCREMENT,
            Author TEXT NOT NULL,
            Subject TEXT NOT NULL,
            Message TEXT NOT NULL,
            CreatedAt TEXT NOT NULL
        );

        INSERT OR IGNORE INTO Users VALUES
            (1, 'alice', 'Alice123!', 'client', 'Acme Corp'),
            (2, 'bob', 'Bob123!', 'client', 'Globex Ltd'),
            (3, 'admin', 'SuperSecretAdmin99!', 'admin', 'VeroLedger Internal Ops');

        INSERT OR IGNORE INTO Invoices VALUES
            (1001, 1, 'Acme Corp', 4250.00, 'Paid', 'ACH Routing: 021000021 | Acct: 88419201 | Approved by Finance'),
            (1002, 1, 'Acme Corp', 1890.50, 'Pending', 'Net-30 terms | Contact: billing@acme.local'),
            (1003, 2, 'Globex Ltd', 14800.00, 'Paid', 'CONFIDENTIAL: Wire IBAN GB29NWBK60161331926819 | Executive Retainer'),
            (1004, 2, 'Globex Ltd', 6400.00, 'Overdue', 'Escalation hold — Private Tax ID: EIN-94-3829104');

        INSERT OR IGNORE INTO Products VALUES
            (1, 'VL-101', 'Cloud Ledger Standard', 49.00, 0),
            (2, 'VL-102', 'Multi-Currency Tax Engine', 129.00, 0),
            (3, 'VL-205', 'Automated Audit Connector', 249.00, 0),
            (4, 'VL-999', '[INTERNAL] Legacy Vault Beta', 0.00, 1);
        """;
    cmd.ExecuteNonQuery();

    using var checkTickets = conn.CreateCommand();
    checkTickets.CommandText = "SELECT COUNT(*) FROM SupportTickets";
    if (Convert.ToInt32(checkTickets.ExecuteScalar()) == 0)
    {
        using var seedTicket = conn.CreateCommand();
        seedTicket.CommandText = """
            INSERT INTO SupportTickets (Author, Subject, Message, CreatedAt)
            VALUES ('alice', 'Invoice #1002 Net-30 Extension', 'Can we extend payment terms by 5 business days?', '2026-12-20 10:15:00');
            """;
        seedTicket.ExecuteNonQuery();
    }
}

static string CreateJwt(UserClaims user)
{
    var header = Base64UrlEncode(Encoding.UTF8.GetBytes("{\"alg\":\"HS256\",\"typ\":\"JWT\"}"));
    var payloadJson = JsonSerializer.Serialize(new
    {
        sub = user.Sub,
        username = user.Username,
        role = user.Role,
        company = user.Company
    });
    var payload = Base64UrlEncode(Encoding.UTF8.GetBytes(payloadJson));
    var sig = ComputeHmac($"{header}.{payload}", WeakJwtSecret);
    return $"{header}.{payload}.{sig}";
}

// VULNERABILITY #2: Broken JWT Validation
// Accepts "alg":"none" without signature and trusts payload claims without verifying signature match
static UserClaims? Authenticate(HttpContext ctx)
{
    var authHeader = ctx.Request.Headers.Authorization.ToString();
    if (!authHeader.StartsWith("Bearer ", StringComparison.OrdinalIgnoreCase))
        return null;

    var token = authHeader["Bearer ".Length..].Trim();
    var parts = token.Split('.');
    if (parts.Length < 2) return null;

    var headerJson = Encoding.UTF8.GetString(Base64UrlDecode(parts[0]));
    var payloadJson = Encoding.UTF8.GetString(Base64UrlDecode(parts[1]));

    using var headerDoc = JsonDocument.Parse(headerJson);
    var alg = headerDoc.RootElement.TryGetProperty("alg", out var algProp) ? algProp.GetString() : "none";

    // Flaw: skips verification when alg is "none" or signature is stripped
    if (!string.Equals(alg, "none", StringComparison.OrdinalIgnoreCase) && parts.Length == 3 && !string.IsNullOrEmpty(parts[2]))
    {
        // Flaw: checks format only instead of rejecting tampered payloads
        _ = ComputeHmac($"{parts[0]}.{parts[1]}", WeakJwtSecret);
    }

    using var payloadDoc = JsonDocument.Parse(payloadJson);
    var root = payloadDoc.RootElement;
    return new UserClaims(
        root.GetProperty("sub").GetInt32(),
        root.GetProperty("username").GetString() ?? "",
        root.GetProperty("role").GetString() ?? "client",
        root.TryGetProperty("company", out var c) ? c.GetString() ?? "" : ""
    );
}

static string ComputeHmac(string data, string secret)
{
    using var hmac = new HMACSHA256(Encoding.UTF8.GetBytes(secret));
    return Base64UrlEncode(hmac.ComputeHash(Encoding.UTF8.GetBytes(data)));
}

static string Base64UrlEncode(byte[] input) =>
    Convert.ToBase64String(input).TrimEnd('=').Replace('+', '-').Replace('/', '_');

static byte[] Base64UrlDecode(string input)
{
    var padded = input.Replace('-', '+').Replace('_', '/');
    switch (padded.Length % 4)
    {
        case 2: padded += "=="; break;
        case 3: padded += "="; break;
    }
    return Convert.FromBase64String(padded);
}

record LoginRequest(string? Username, string? Password);
record TicketRequest(string? Subject, string? Message);
record PingRequest(string? Host);
record UserClaims(int Sub, string Username, string Role, string Company);
