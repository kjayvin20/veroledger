using System.Diagnostics;
using System.Net;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using Microsoft.Data.Sqlite;

var builder = WebApplication.CreateBuilder(args);

// PATCH #6: Suppress Kestrel Server banner
builder.WebHost.ConfigureKestrel(options => options.AddServerHeader = false);

var app = builder.Build();

const string DbConnectionString = "Data Source=portal.db";

// PATCH #2: Cryptographically strong 256-bit JWT signing key (env var or runtime CSPRNG)
var jwtSigningKey = Encoding.UTF8.GetBytes(Environment.GetEnvironmentVariable("JWT_SECRET") ?? string.Empty);
if (jwtSigningKey.Length < 32)
{
    jwtSigningKey = RandomNumberGenerator.GetBytes(32);
}

InitializeDatabase();

// PATCH #6: Hardened security headers & sanitized 500 error handling (no stack traces)
app.Use(async (context, next) =>
{
    context.Response.OnStarting(() =>
    {
        context.Response.Headers.Remove("X-Powered-By");
        context.Response.Headers["X-Content-Type-Options"] = "nosniff";
        context.Response.Headers["X-Frame-Options"] = "DENY";
        context.Response.Headers["Referrer-Policy"] = "no-referrer";
        context.Response.Headers["Permissions-Policy"] = "geolocation=(), microphone=(), camera=()";
        context.Response.Headers["Content-Security-Policy"] =
            "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; object-src 'none'; base-uri 'self'; frame-ancestors 'none'";
        return Task.CompletedTask;
    });

    try
    {
        await next();
    }
    catch (Exception ex)
    {
        app.Logger.LogError(ex, "Unhandled exception processing {Path}", context.Request.Path);
        if (!context.Response.HasStarted)
        {
            context.Response.StatusCode = 500;
            context.Response.ContentType = "application/json";
            await context.Response.WriteAsync(JsonSerializer.Serialize(new
            {
                error = "An internal server error occurred."
            }));
        }
    }
});

app.UseDefaultFiles();
app.UseStaticFiles();

// 1. AUTHENTICATION (POST /api/auth/login) with PBKDF2 password verification
app.MapPost("/api/auth/login", (LoginRequest req) =>
{
    if (string.IsNullOrWhiteSpace(req.Username) || string.IsNullOrWhiteSpace(req.Password))
        return Results.Unauthorized();

    using var conn = new SqliteConnection(DbConnectionString);
    conn.Open();
    using var cmd = conn.CreateCommand();
    cmd.CommandText = "SELECT Id, Username, Password, Role, CompanyName FROM Users WHERE Username = @u";
    cmd.Parameters.AddWithValue("@u", req.Username.Trim());

    using var reader = cmd.ExecuteReader();
    if (!reader.Read())
        return Results.Unauthorized();

    var storedPasswordHash = reader.GetString(2);
    if (!VerifyPassword(req.Password, storedPasswordHash))
        return Results.Unauthorized();

    var user = new UserClaims(
        reader.GetInt32(0),
        reader.GetString(1),
        reader.GetString(3),
        reader.GetString(4)
    );

    var token = CreateJwt(user, jwtSigningKey);
    return Results.Ok(new { token, user });
});

// List current user's own invoices
app.MapGet("/api/invoices", (HttpContext ctx) =>
{
    var user = Authenticate(ctx, jwtSigningKey);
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

// 2. PATCH #1: Enforce object-level ownership on GET /api/invoices/{id}
app.MapGet("/api/invoices/{id:int}", (int id, HttpContext ctx) =>
{
    var user = Authenticate(ctx, jwtSigningKey);
    if (user is null) return Results.Unauthorized();

    using var conn = new SqliteConnection(DbConnectionString);
    conn.Open();
    using var cmd = conn.CreateCommand();
    cmd.CommandText = "SELECT Id, OwnerUserId, ClientName, Amount, Status, InternalNotes FROM Invoices WHERE Id = @id";
    cmd.Parameters.AddWithValue("@id", id);

    using var reader = cmd.ExecuteReader();
    if (!reader.Read())
        return Results.NotFound(new { error = "Invoice not found" });

    var ownerId = reader.GetInt32(1);
    var isAdmin = string.Equals(user.Role, "admin", StringComparison.OrdinalIgnoreCase);
    if (ownerId != user.Sub && !isAdmin)
        return Results.StatusCode(403);

    return Results.Ok(new
    {
        id = reader.GetInt32(0),
        ownerUserId = ownerId,
        clientName = reader.GetString(2),
        amount = reader.GetDouble(3),
        status = reader.GetString(4),
        internalNotes = isAdmin ? reader.GetString(5) : "[Restricted to internal finance]"
    });
});

// 3. PATCH #3: Parameterized SQL query with escaped LIKE wildcards
app.MapGet("/api/products/search", (string? q, HttpContext ctx) =>
{
    var user = Authenticate(ctx, jwtSigningKey);
    if (user is null) return Results.Unauthorized();

    var escapedTerm = (q ?? string.Empty)
        .Replace(@"\", @"\\")
        .Replace("%", @"\%")
        .Replace("_", @"\_");

    using var conn = new SqliteConnection(DbConnectionString);
    conn.Open();
    using var cmd = conn.CreateCommand();
    cmd.CommandText = @"SELECT Id, Sku, Name, Price FROM Products WHERE IsInternal = 0 AND Name LIKE @q ESCAPE '\'";
    cmd.Parameters.AddWithValue("@q", $"%{escapedTerm}%");

    var results = new List<object>();
    using var reader = cmd.ExecuteReader();
    while (reader.Read())
    {
        results.Add(new
        {
            id = reader.GetInt32(0),
            sku = reader.GetString(1),
            name = reader.GetString(2),
            price = reader.GetDouble(3)
        });
    }
    return Results.Ok(results);
});

// 4. PATCH #4: Input length validation & HTML encoding for support tickets
app.MapPost("/api/tickets", (TicketRequest req, HttpContext ctx) =>
{
    var user = Authenticate(ctx, jwtSigningKey);
    if (user is null) return Results.Unauthorized();

    var subject = (req.Subject ?? string.Empty).Trim();
    var message = (req.Message ?? string.Empty).Trim();

    if (subject.Length == 0 || message.Length == 0)
        return Results.BadRequest(new { error = "Subject and message are required." });

    if (subject.Length > 120 || message.Length > 2000)
        return Results.BadRequest(new { error = "Subject (max 120) or message (max 2000) exceeds length limits." });

    using var conn = new SqliteConnection(DbConnectionString);
    conn.Open();
    using var cmd = conn.CreateCommand();
    cmd.CommandText = "INSERT INTO SupportTickets (Author, Subject, Message, CreatedAt) VALUES (@a, @s, @m, @t)";
    cmd.Parameters.AddWithValue("@a", WebUtility.HtmlEncode(user.Username));
    cmd.Parameters.AddWithValue("@s", WebUtility.HtmlEncode(subject));
    cmd.Parameters.AddWithValue("@m", WebUtility.HtmlEncode(message));
    cmd.Parameters.AddWithValue("@t", DateTime.UtcNow.ToString("yyyy-MM-dd HH:mm:ss"));
    cmd.ExecuteNonQuery();

    return Results.Ok(new { status = "Ticket submitted" });
});

app.MapGet("/api/tickets", (HttpContext ctx) =>
{
    var user = Authenticate(ctx, jwtSigningKey);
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

// 5. PATCH #5: Strict host allowlist validation + direct ArgumentList execution (no /bin/sh -c)
app.MapPost("/api/admin/ping", (PingRequest req, HttpContext ctx) =>
{
    var user = Authenticate(ctx, jwtSigningKey);
    if (user is null) return Results.Unauthorized();
    if (!string.Equals(user.Role, "admin", StringComparison.OrdinalIgnoreCase))
        return Results.StatusCode(403);

    var host = (req.Host ?? string.Empty).Trim();
    if (!IsValidHostTarget(host))
        return Results.BadRequest(new { error = "Invalid host format. Only valid IPv4/IPv6 addresses or RFC-1123 hostnames are permitted." });

    var psi = new ProcessStartInfo
    {
        FileName = "ping",
        RedirectStandardOutput = true,
        RedirectStandardError = true,
        UseShellExecute = false
    };
    psi.ArgumentList.Add("-c");
    psi.ArgumentList.Add("1");
    psi.ArgumentList.Add(host);

    using var proc = Process.Start(psi)!;
    var output = proc.StandardOutput.ReadToEnd() + proc.StandardError.ReadToEnd();
    proc.WaitForExit(5000);

    return Results.Ok(new { executed = $"ping -c 1 {host}", output });
});

// Admin user directory (no password hashes exposed)
app.MapGet("/api/admin/users", (HttpContext ctx) =>
{
    var user = Authenticate(ctx, jwtSigningKey);
    if (user is null) return Results.Unauthorized();
    if (!string.Equals(user.Role, "admin", StringComparison.OrdinalIgnoreCase))
        return Results.StatusCode(403);

    using var conn = new SqliteConnection(DbConnectionString);
    conn.Open();
    using var cmd = conn.CreateCommand();
    cmd.CommandText = "SELECT Id, Username, Role, CompanyName FROM Users";

    var users = new List<object>();
    using var reader = cmd.ExecuteReader();
    while (reader.Read())
    {
        users.Add(new
        {
            id = reader.GetInt32(0),
            username = reader.GetString(1),
            role = reader.GetString(2),
            companyName = reader.GetString(3)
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

        INSERT OR IGNORE INTO Invoices VALUES
            (1001, 1, 'Acme Corp', 4250.00, 'Paid', 'ACH Routing: 021000021 | Acct: 88419201 | Approved by Finance'),
            (1002, 1, 'Acme Corp', 1890.50, 'Pending', 'Net-30 terms | Contact: billing@acme.local'),
            (1003, 2, 'Globex Ltd', 14800.00, 'Paid', 'CONFIDENTIAL: Wire IBAN GB29NWBK60161331926819 | Executive Retainer'),
            (1004, 2, 'Globex Ltd', 6400.00, 'Overdue', 'Escalation hold - Private Tax ID: EIN-94-3829104');

        INSERT OR IGNORE INTO Products VALUES
            (1, 'VL-101', 'Cloud Ledger Standard', 49.00, 0),
            (2, 'VL-102', 'Multi-Currency Tax Engine', 129.00, 0),
            (3, 'VL-205', 'Automated Audit Connector', 249.00, 0),
            (4, 'VL-999', '[INTERNAL] Legacy Vault Beta', 0.00, 1);
        """;
    cmd.ExecuteNonQuery();

    using var checkUsers = conn.CreateCommand();
    checkUsers.CommandText = "SELECT COUNT(*) FROM Users";
    if (Convert.ToInt32(checkUsers.ExecuteScalar()) == 0)
    {
        var seedUsers = new[]
        {
            (1, "alice", HashPassword("Alice123!"), "client", "Acme Corp"),
            (2, "bob", HashPassword("Bob123!"), "client", "Globex Ltd"),
            (3, "admin", HashPassword("SuperSecretAdmin99!"), "admin", "VeroLedger Internal Ops")
        };

        foreach (var (id, username, pwdHash, role, company) in seedUsers)
        {
            using var insertUser = conn.CreateCommand();
            insertUser.CommandText = "INSERT INTO Users (Id, Username, Password, Role, CompanyName) VALUES (@id, @u, @p, @r, @c)";
            insertUser.Parameters.AddWithValue("@id", id);
            insertUser.Parameters.AddWithValue("@u", username);
            insertUser.Parameters.AddWithValue("@p", pwdHash);
            insertUser.Parameters.AddWithValue("@r", role);
            insertUser.Parameters.AddWithValue("@c", company);
            insertUser.ExecuteNonQuery();
        }
    }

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

static bool IsValidHostTarget(string host)
{
    if (string.IsNullOrWhiteSpace(host) || host.Length > 253)
        return false;

    if (IPAddress.TryParse(host, out _))
        return true;

    return Regex.IsMatch(
        host,
        @"^[a-zA-Z0-9]([a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?(\.[a-zA-Z0-9]([a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?)*$");
}

static string HashPassword(string password)
{
    byte[] salt = RandomNumberGenerator.GetBytes(16);
    byte[] hash = Rfc2898DeriveBytes.Pbkdf2(
        Encoding.UTF8.GetBytes(password),
        salt,
        iterations: 100_000,
        HashAlgorithmName.SHA256,
        outputLength: 32);
    return $"{Convert.ToBase64String(salt)}:{Convert.ToBase64String(hash)}";
}

static bool VerifyPassword(string password, string stored)
{
    var parts = stored.Split(':');
    if (parts.Length != 2) return false;

    try
    {
        byte[] salt = Convert.FromBase64String(parts[0]);
        byte[] expectedHash = Convert.FromBase64String(parts[1]);
        byte[] actualHash = Rfc2898DeriveBytes.Pbkdf2(
            Encoding.UTF8.GetBytes(password),
            salt,
            iterations: 100_000,
            HashAlgorithmName.SHA256,
            outputLength: 32);
        return CryptographicOperations.FixedTimeEquals(actualHash, expectedHash);
    }
    catch
    {
        return false;
    }
}

static string CreateJwt(UserClaims user, byte[] signingKey)
{
    var now = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
    var header = Base64UrlEncode(Encoding.UTF8.GetBytes("{\"alg\":\"HS256\",\"typ\":\"JWT\"}"));
    var payloadJson = JsonSerializer.Serialize(new
    {
        sub = user.Sub,
        username = user.Username,
        role = user.Role,
        company = user.Company,
        iat = now,
        exp = now + 3600
    });
    var payload = Base64UrlEncode(Encoding.UTF8.GetBytes(payloadJson));
    var sig = Base64UrlEncode(ComputeHmacBytes($"{header}.{payload}", signingKey));
    return $"{header}.{payload}.{sig}";
}

// PATCH #2: Strict HS256 enforcement, constant-time signature validation, and expiration check
static UserClaims? Authenticate(HttpContext ctx, byte[] signingKey)
{
    var authHeader = ctx.Request.Headers.Authorization.ToString();
    if (!authHeader.StartsWith("Bearer ", StringComparison.OrdinalIgnoreCase))
        return null;

    var token = authHeader["Bearer ".Length..].Trim();
    var parts = token.Split('.');
    if (parts.Length != 3 || string.IsNullOrEmpty(parts[0]) || string.IsNullOrEmpty(parts[1]) || string.IsNullOrEmpty(parts[2]))
        return null;

    try
    {
        var headerJson = Encoding.UTF8.GetString(Base64UrlDecode(parts[0]));
        using var headerDoc = JsonDocument.Parse(headerJson);

        if (!headerDoc.RootElement.TryGetProperty("alg", out var algProp) ||
            !string.Equals(algProp.GetString(), "HS256", StringComparison.Ordinal))
        {
            return null;
        }

        var expectedSig = ComputeHmacBytes($"{parts[0]}.{parts[1]}", signingKey);
        var actualSig = Base64UrlDecode(parts[2]);

        if (expectedSig.Length != actualSig.Length || !CryptographicOperations.FixedTimeEquals(expectedSig, actualSig))
            return null;

        var payloadJson = Encoding.UTF8.GetString(Base64UrlDecode(parts[1]));
        using var payloadDoc = JsonDocument.Parse(payloadJson);
        var root = payloadDoc.RootElement;

        if (!root.TryGetProperty("exp", out var expProp) ||
            DateTimeOffset.UtcNow.ToUnixTimeSeconds() >= expProp.GetInt64())
        {
            return null;
        }

        return new UserClaims(
            root.GetProperty("sub").GetInt32(),
            root.GetProperty("username").GetString() ?? string.Empty,
            root.GetProperty("role").GetString() ?? "client",
            root.TryGetProperty("company", out var c) ? c.GetString() ?? string.Empty : string.Empty
        );
    }
    catch
    {
        return null;
    }
}

static byte[] ComputeHmacBytes(string data, byte[] key)
{
    using var hmac = new HMACSHA256(key);
    return hmac.ComputeHash(Encoding.UTF8.GetBytes(data));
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
