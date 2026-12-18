using System.Net;
using System.Security.Cryptography;
using System.Text.Json;
using Microsoft.AspNetCore.Hosting.Server;
using Microsoft.AspNetCore.Hosting.Server.Features;

namespace Sillguard;

internal static class Studio
{
    public static async Task Serve(bool demo, bool open = false)
    {
        string token = Convert.ToHexString(RandomNumberGenerator.GetBytes(32));
        var builder = WebApplication.CreateBuilder(new WebApplicationOptions
        {
            ContentRootPath = AppContext.BaseDirectory,
            Args = []
        });
        builder.Logging.ClearProviders();
        builder.Configuration.Sources.Clear();
        builder.WebHost.ConfigureKestrel(s =>
        {
            s.AddServerHeader = false;
            s.Limits.MaxRequestBodySize = 2_000_000;
            s.Listen(IPAddress.Loopback, 0);
        });
        await using var app = builder.Build();
        string origin = "";
        app.Use(async (ctx, next) =>
        {
            var req = ctx.Request;
            ctx.Response.Headers["Content-Security-Policy"] = "default-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'none'";
            ctx.Response.Headers["Referrer-Policy"] = "no-referrer";
            ctx.Response.Headers["X-Content-Type-Options"] = "nosniff";
            ctx.Response.Headers.CacheControl = "no-store";
            if (req.Host.Value != $"127.0.0.1:{ctx.Connection.LocalPort}" ||
                (req.Headers.Origin.Count != 0 && req.Headers.Origin != origin) ||
                (req.Path.StartsWithSegments("/api") && (req.Headers["X-Sillguard"] != token || req.Method != "POST")))
            { ctx.Response.StatusCode = 403; return; }
            try { await next(); }
            catch (OperationCanceledException) when (ctx.RequestAborted.IsCancellationRequested) { }
            catch (Exception ex)
            {
                ctx.Response.StatusCode = 400;
                await ctx.Response.WriteAsJsonAsync(new
                {
                    error = ex is JsonException or InvalidDataException or InvalidOperationException
                    ? ex.Message : "Operation failed. Check the selected process, permissions and file format."
                });
            }
        });
        app.UseDefaultFiles();
        app.UseStaticFiles();
        app.MapPost("/api/info", () => new { demo });
        static async Task<string> Body(HttpRequest r) => await new StreamReader(r.Body).ReadToEndAsync();
        app.MapPost("/api/plan", async (HttpRequest req) =>
        {
            var p = Codec.Parse(await Body(req));
            return Results.Json(new { policy = p, plan = Compiler.Compile(p), windows = Compiler.Compile(p, true) }, Codec.Json);
        });
        app.MapPost("/api/explain", async (HttpRequest req) =>
        {
            var data = Codec.Read<Review>(await Body(req));
            return Results.Json(Compiler.Evaluate(data.Policy, data.Evidence, DateTimeOffset.UtcNow), Codec.Json);
        });
        if (!demo)
        {
            app.MapPost("/api/blocks/{minutes:int}", async (int minutes, HttpRequest req) =>
                Results.Json(WindowsEvents.Read(Codec.Parse(await Body(req)), minutes), Codec.Json));
            app.MapPost("/api/scan", () => Results.Json(Discovery.Scan(), Codec.Json));
            app.MapPost("/api/discover/{pid:int}/{id}", (int pid, string id) =>
            {
                using var process = System.Diagnostics.Process.GetProcessById(pid);
                return Results.Json(Discovery.Discover(id, process.MainModule?.FileName ?? throw new InvalidDataException("Unavailable image.")), Codec.Json);
            });
            app.MapPost("/api/enroll/{pid:int}/{id}", (int pid, string id) =>
            {
                using var process = System.Diagnostics.Process.GetProcessById(pid);
                return Results.Json(Discovery.Enroll(id, process.MainModule?.FileName ?? throw new InvalidDataException("No accessible path.")), Codec.Json);
            });
            app.MapPost("/api/learn/{component}/{pid:int}/{seconds:int}",
                async (string component, int pid, int seconds, HttpRequest req, CancellationToken ct) =>
                {
                    var p = Codec.Parse(await Body(req));
                    var rows = await Task.Run(() => Discovery.Learn(p, component, pid, seconds, ct), ct);
                    return Results.Json(rows, Codec.Json);
                });
        }
        await app.StartAsync();
        origin = app.Services.GetRequiredService<IServer>().Features.Get<IServerAddressesFeature>()!.Addresses.Single();
        Console.WriteLine($"Open this private link in a local browser. Press Ctrl+C to stop.\n{origin}/#{token}");
        if (open)
        {
            try { System.Diagnostics.Process.Start(new System.Diagnostics.ProcessStartInfo($"{origin}/#{token}") { UseShellExecute = true }); }
            catch (System.ComponentModel.Win32Exception) { Console.WriteLine("Copy the link into a local browser."); }
        }
        await app.WaitForShutdownAsync();
    }
    record Review(Policy Policy, Observation[] Evidence);
}
