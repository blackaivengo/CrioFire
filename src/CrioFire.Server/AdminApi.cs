using System.Security.Claims;
using CrioFire.Core;
using CrioFire.Core.Management;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.Cookies;

namespace CrioFire.Server;

/// <summary>A PC as the console shows it.</summary>
/// <param name="Status">ok, attention, offline, new (never checked in) or waiting (for an administrator's approval).</param>
/// <param name="Problems">Plain-language reasons for "attention" or "offline".</param>
/// <param name="PolicyApplied">The PC runs the current version of its policy.</param>
public sealed record DeviceView(
    string Id,
    string Computer,
    string? Address,
    DateTime EnrolledUtc,
    DateTime? LastSeenUtc,
    string Status,
    List<string> Problems,
    CheckinReport? Report,
    string? PolicyId,
    string? PolicyName,
    bool PolicyApplied,
    bool ActivityRequested,
    DateTime? ActivityUploadedUtc);

public sealed record PolicyView(ServerPolicy Policy, int Computers, bool IsDefault);

public sealed record Overview(string Server, int Computers, int Online, int Attention, int Offline, int Policies, int Unmanaged, List<DeviceView> NeedAttention, LicenseView License);

public sealed record SignIn(string Name, string Password, string? Code = null);

public sealed record TwoStepInput(string? Current = null, string? Code = null);

public sealed record PolicyInput(string Name, string? Mode, bool AllowUserRules, bool RequireAdmin, RuleSet Rules);

public sealed record AssignInput(List<string> DeviceIds, string? PolicyId);

public sealed record DevicesInput(List<string> DeviceIds);

public sealed record ActivityInput(string Kind, int Hours, int Limit);

public sealed record TokenInput(int Uses, int Days, string? Note, bool Approval = false);

/// <summary>An enrollment code as the console shows it: without its hash.</summary>
public sealed record TokenView(string Id, DateTime CreatedUtc, DateTime ExpiresUtc, int UsesLeft, string? Note, bool Approval)
{
    public static TokenView Of(EnrollmentToken t) => new(t.Id, t.CreatedUtc, t.ExpiresUtc, t.UsesLeft, t.Note, t.Approval);
}

public sealed record NewAdmin(string Name, string Password);

public sealed record PasswordChange(string Current, string New);

public sealed record LicenseInput(string Key);

/// <summary>
/// The admin console's API (/api/admin/...), used by the web console in wwwroot. Every call but
/// sign-in needs a signed-in administrator; every change also needs the X-CrioFire header, which
/// other sites cannot send (with the SameSite=Strict cookie, this stops cross-site requests).
/// </summary>
internal static class AdminApi
{
    public const string CsrfHeader = "X-CrioFire";

    /// <summary>What each change is called in the audit log, by method and route.</summary>
    private static readonly Dictionary<string, string> AuditWords = new(StringComparer.OrdinalIgnoreCase)
    {
        ["POST /api/admin/setup"] = "Created the first administrator",
        ["POST /api/admin/signin"] = "Signed in",
        ["POST /api/admin/signout"] = "Signed out",
        ["PUT /api/admin/license"] = "Entered a license key",
        ["DELETE /api/admin/license"] = "Removed the license key",
        ["POST /api/admin/devices/assign"] = "Changed the policy of computers",
        ["POST /api/admin/devices/remove"] = "Removed computers",
        ["POST /api/admin/devices/approve"] = "Approved computers",
        ["POST /api/admin/devices/{id}/activity"] = "Asked a computer for its connections",
        ["POST /api/admin/policies"] = "Created a policy",
        ["PUT /api/admin/policies/{id}"] = "Changed a policy",
        ["DELETE /api/admin/policies/{id}"] = "Deleted a policy",
        ["POST /api/admin/policies/{id}/default"] = "Chose the policy for new computers",
        ["POST /api/admin/tokens"] = "Created an enrollment code",
        ["DELETE /api/admin/tokens/{id}"] = "Cancelled an enrollment code",
        ["POST /api/admin/admins"] = "Added an administrator",
        ["DELETE /api/admin/admins/{name}"] = "Removed an administrator",
        ["POST /api/admin/password"] = "Changed their password",
        ["POST /api/admin/twostep/start"] = "Began turning on two-step sign-in",
        ["POST /api/admin/twostep/confirm"] = "Turned on two-step sign-in",
        ["POST /api/admin/twostep/off"] = "Turned off two-step sign-in",
    };

    private const string AuditWho = "audit-who";
    private const string AuditDetail = "audit-detail";

    /// <summary>Notes a change (or a refused one) in the audit log: every request that is not a read.</summary>
    private static void Audit(AuditLog audit, HttpContext http, object? result)
    {
        var route = (http.GetEndpoint() as RouteEndpoint)?.RoutePattern.RawText ?? http.Request.Path.Value ?? string.Empty;
        var key = $"{http.Request.Method} {route}";
        var status = result is IStatusCodeHttpResult { StatusCode: { } code } ? code : StatusCodes.Status200OK;
        var detail = http.Items[AuditDetail] as string
            ?? string.Join(", ", http.Request.RouteValues.Where(v => v.Value is not null).Select(v => v.Value!.ToString()));
        audit.Record(
            DateTime.UtcNow,
            http.User.Identity?.Name ?? http.Items[AuditWho] as string,
            AuditWords.GetValueOrDefault(key, key),
            string.IsNullOrEmpty(detail) ? null : detail,
            http.Connection.RemoteIpAddress?.ToString(),
            status < 400);
    }

    private static string Names(ServerStore store, IEnumerable<string> deviceIds)
    {
        var names = deviceIds.Select(id => store.Devices().FirstOrDefault(d => d.DeviceId == id)?.Computer ?? id).ToList();
        return names.Count <= 8 ? string.Join(", ", names) : string.Join(", ", names.Take(8)) + $" and {names.Count - 8} more";
    }

    public static void Map(WebApplication app, ServerStore store, AdminAccounts admins, ServerLicense license, AuditLog audit, ServerSettings settings, string serverName, string enrollHost, string fingerprint)
    {
        var api = app.MapGroup("/api/admin").AddEndpointFilter(async (context, next) =>
        {
            var http = context.HttpContext;
            if (!HttpMethods.IsGet(http.Request.Method) && http.Request.Headers[CsrfHeader] != "1")
            {
                return Results.Json(new { error = "Missing the console's request header." }, statusCode: StatusCodes.Status400BadRequest);
            }

            object? result;
            try
            {
                result = await next(context).ConfigureAwait(false);
            }
            catch (ArgumentException ex)
            {
                result = Results.Json(new { error = ex.Message }, statusCode: StatusCodes.Status400BadRequest);
            }

            if (!HttpMethods.IsGet(http.Request.Method))
            {
                Audit(audit, http, result);
            }

            return result;
        });

        // Not signed in yet.
        api.MapGet("/state", (HttpContext http) => Results.Json(new
        {
            server = serverName,
            adminsExist = admins.Any(),
            canSetUpHere = ServerSetup.IsLocal(http.Connection.RemoteIpAddress),
            port = settings.Port,
        }));

        // The very first administrator can be created in the browser, but only on the server itself
        // (a browser on another PC gets the command to run instead), so nobody on the network can
        // claim a freshly installed server.
        api.MapPost("/setup", async (HttpContext http, NewAdmin input) =>
        {
            http.Items[AuditWho] = input.Name;
            if (!ServerSetup.IsLocal(http.Connection.RemoteIpAddress))
            {
                return Results.Json(new { error = "Create the first administrator on the server itself." }, statusCode: StatusCodes.Status403Forbidden);
            }

            if (!admins.AddFirst(input.Name, input.Password, DateTime.UtcNow))
            {
                return Results.Json(new { error = "This server already has an administrator. Sign in." }, statusCode: StatusCodes.Status409Conflict);
            }

            await SignInAs(http, admins, input.Name.Trim()).ConfigureAwait(false);
            return Results.Json(new { name = input.Name.Trim() });
        }).RequireRateLimiting(ServerHost.SignInLimit);
        api.MapPost("/signin", async (HttpContext http, SignIn input) =>
        {
            http.Items[AuditWho] = input.Name;
            var account = admins.SignIn(input.Name, input.Password, input.Code, DateTime.UtcNow, out var codeNeeded, out var paused);
            if (account is null)
            {
                await Task.Delay(Random.Shared.Next(200, 600)).ConfigureAwait(false);
                if (codeNeeded)
                {
                    http.Items[AuditDetail] = paused ? "too many wrong codes" : string.IsNullOrWhiteSpace(input.Code) ? "password right, code asked for" : "wrong code";
                    return Results.Json(
                        new { error = paused ? "Too many wrong codes. Try again in 15 minutes." : string.IsNullOrWhiteSpace(input.Code) ? "Enter the code from your authenticator app." : "That code is not right.", twoStep = true },
                        statusCode: StatusCodes.Status401Unauthorized);
                }

                return Results.Json(new { error = "Wrong name or password." }, statusCode: StatusCodes.Status401Unauthorized);
            }

            await SignInAs(http, admins, account.Name).ConfigureAwait(false);
            return Results.Json(new { name = account.Name });
        }).RequireRateLimiting(ServerHost.SignInLimit);

        var signedIn = api.MapGroup(string.Empty).RequireAuthorization();
        signedIn.MapPost("/signout", async (HttpContext http) =>
        {
            await http.SignOutAsync(CookieAuthenticationDefaults.AuthenticationScheme).ConfigureAwait(false);
            return Results.NoContent();
        });
        signedIn.MapGet("/me", (ClaimsPrincipal user) => Results.Json(new { name = user.Identity?.Name }));

        signedIn.MapGet("/overview", () =>
        {
            var devices = Devices(store, settings);
            return Results.Json(new Overview(
                serverName,
                devices.Count,
                devices.Count(d => d.Status is "ok" or "attention"),
                devices.Count(d => d.Status is "attention" or "waiting"),
                devices.Count(d => d.Status is "offline" or "new"),
                store.Policies().Count,
                devices.Count(d => d.PolicyId is null),
                devices.Where(d => d.Status is "waiting" or "attention" or "offline").OrderBy(d => d.Status == "waiting" ? 0 : 1).Take(20).ToList(),
                license.View(devices.Count, DateTime.UtcNow)));
        });

        signedIn.MapGet("/license", () => Results.Json(license.View(store.Devices().Count, DateTime.UtcNow)));
        signedIn.MapPut("/license", (LicenseInput input) =>
        {
            license.Set(input.Key, DateTime.UtcNow);
            return Results.Json(license.View(store.Devices().Count, DateTime.UtcNow));
        });
        signedIn.MapDelete("/license", () =>
        {
            license.Set(null, DateTime.UtcNow);
            return Results.Json(license.View(store.Devices().Count, DateTime.UtcNow));
        });

        signedIn.MapGet("/devices", () => Results.Json(Devices(store, settings)));
        signedIn.MapGet("/audit", () => Results.Json(audit.Latest(500)));
        signedIn.MapPost("/devices/approve", (HttpContext http, DevicesInput input) =>
        {
            http.Items[AuditDetail] = Names(store, input.DeviceIds);
            return Results.Json(new { count = input.DeviceIds.Count(store.Approve) });
        });
        signedIn.MapPost("/devices/assign", (HttpContext http, AssignInput input) =>
        {
            http.Items[AuditDetail] = Names(store, input.DeviceIds);
            foreach (var id in input.DeviceIds)
            {
                store.Assign(id, string.IsNullOrEmpty(input.PolicyId) ? null : input.PolicyId);
            }

            return Results.Json(new { count = input.DeviceIds.Count });
        });
        signedIn.MapPost("/devices/remove", (HttpContext http, DevicesInput input) =>
        {
            http.Items[AuditDetail] = Names(store, input.DeviceIds);
            return Results.Json(new { count = input.DeviceIds.Count(store.RemoveDevice) });
        });
        signedIn.MapPost("/devices/{id}/activity", (string id, ActivityInput input) =>
            Results.Json(store.RequestActivity(id, input.Kind, input.Hours, input.Limit, DateTime.UtcNow)));
        signedIn.MapGet("/devices/{id}/activity", (string id) =>
            Results.Json(new { pending = store.PendingActivity(id), upload = store.Activity(id) }));

        signedIn.MapGet("/policies", () =>
        {
            var counts = store.Devices().GroupBy(d => store.AssignedPolicy(d.DeviceId)?.Id ?? string.Empty).ToDictionary(g => g.Key, g => g.Count());
            var fallback = store.DefaultPolicyId();
            return Results.Json(store.Policies().Select(p => new PolicyView(p, counts.GetValueOrDefault(p.Id), p.Id == fallback)).ToList());
        });
        signedIn.MapPost("/policies", (HttpContext http, PolicyInput input) =>
        {
            http.Items[AuditDetail] = input.Name;
            return Results.Json(store.CreatePolicy(input.Name, input.Rules, Mode(input.Mode), input.AllowUserRules, input.RequireAdmin, DateTime.UtcNow));
        });
        signedIn.MapPut("/policies/{id}", (string id, PolicyInput input) =>
            Results.Json(store.UpdatePolicy(id, p => p with
            {
                Name = input.Name,
                Mode = Mode(input.Mode),
                AllowUserRules = input.AllowUserRules,
                RequireAdmin = input.RequireAdmin,
                Rules = input.Rules,
            }, DateTime.UtcNow)));
        signedIn.MapDelete("/policies/{id}", (string id) =>
            store.DeletePolicy(id) ? Results.NoContent() : Results.NotFound());
        signedIn.MapPost("/policies/{id}/default", (string id) =>
        {
            store.SetDefaultPolicy(id == "none" ? null : id);
            return Results.NoContent();
        });

        // Codes that can still enroll a PC. Their hashes stay on the server.
        signedIn.MapGet("/tokens", () => Results.Json(store.Tokens()
            .Where(t => t.ExpiresUtc > DateTime.UtcNow && t.UsesLeft > 0)
            .Select(TokenView.Of)
            .ToList()));
        signedIn.MapPost("/tokens", (TokenInput input) =>
        {
            if (input.Uses is < 1 or > 100_000 || input.Days is < 1 or > 365)
            {
                throw new ArgumentException("Uses must be 1 to 100000 and days 1 to 365.");
            }

            var (token, record) = store.CreateToken(TimeSpan.FromDays(input.Days), input.Uses, input.Note, DateTime.UtcNow, input.Approval);
            return Results.Json(new
            {
                token,
                record = TokenView.Of(record),
                command = $"criofire enroll {enrollHost}:{settings.Port} {token} --fingerprint {fingerprint}",
            });
        });
        signedIn.MapDelete("/tokens/{id}", (string id) => store.RevokeToken(id) ? Results.NoContent() : Results.NotFound());

        signedIn.MapGet("/admins", () => Results.Json(admins.List().Select(a => new { a.Name, a.CreatedUtc, a.LastSignInUtc, TwoStep = a.TwoStepSecret is not null })));
        signedIn.MapPost("/admins", (HttpContext http, NewAdmin input) =>
        {
            http.Items[AuditDetail] = input.Name;
            admins.Add(input.Name, input.Password, DateTime.UtcNow);
            return Results.NoContent();
        });
        signedIn.MapDelete("/admins/{name}", (string name, ClaimsPrincipal user) =>
        {
            if (string.Equals(name, user.Identity?.Name, StringComparison.OrdinalIgnoreCase))
            {
                throw new ArgumentException("You cannot remove yourself. Ask another administrator.");
            }

            admins.Remove(name);
            return Results.NoContent();
        });
        signedIn.MapPost("/twostep/start", (TwoStepInput input, ClaimsPrincipal user) =>
        {
            var name = user.Identity?.Name ?? string.Empty;
            RequirePassword(admins, name, input.Current);
            var secret = admins.StartTwoStep(name, DateTime.UtcNow);
            return Results.Json(new { secret, link = TwoStep.Link(secret, name, serverName) });
        }).RequireRateLimiting(ServerHost.SignInLimit);
        signedIn.MapPost("/twostep/confirm", async (HttpContext http, TwoStepInput input, ClaimsPrincipal user) =>
        {
            var name = user.Identity?.Name ?? string.Empty;
            admins.ConfirmTwoStep(name, input.Code, DateTime.UtcNow);
            await SignInAs(http, admins, name).ConfigureAwait(false);   // the other sessions end; this one goes on
            return Results.NoContent();
        }).RequireRateLimiting(ServerHost.SignInLimit);
        signedIn.MapPost("/twostep/off", async (HttpContext http, TwoStepInput input, ClaimsPrincipal user) =>
        {
            var name = user.Identity?.Name ?? string.Empty;
            RequirePassword(admins, name, input.Current);
            admins.TurnOffTwoStep(name);
            await SignInAs(http, admins, name).ConfigureAwait(false);
            return Results.NoContent();
        }).RequireRateLimiting(ServerHost.SignInLimit);
        signedIn.MapPost("/password", async (HttpContext http, PasswordChange input, ClaimsPrincipal user) =>
        {
            var name = user.Identity?.Name ?? string.Empty;
            if (admins.Verify(name, input.Current, DateTime.UtcNow) is null)
            {
                throw new ArgumentException("The current password is not right.");
            }

            admins.SetPassword(name, input.New);

            // Every other session of this administrator ends with the old password; this one goes on.
            await SignInAs(http, admins, name).ConfigureAwait(false);
            return Results.NoContent();
        });
    }

    private static void RequirePassword(AdminAccounts admins, string name, string? password)
    {
        if (admins.Verify(name, password, DateTime.UtcNow) is null)
        {
            throw new ArgumentException("The current password is not right.");
        }
    }

    /// <summary>The claim holding <see cref="AdminAccounts.Stamp"/> as it was at sign-in.</summary>
    public const string StampClaim = "criofire-stamp";

    private static Task SignInAs(HttpContext http, AdminAccounts admins, string name)
    {
        var identity = new ClaimsIdentity(
            [new Claim(ClaimTypes.Name, name), new Claim(StampClaim, admins.Stamp(name) ?? string.Empty)],
            CookieAuthenticationDefaults.AuthenticationScheme);
        return http.SignInAsync(CookieAuthenticationDefaults.AuthenticationScheme, new ClaimsPrincipal(identity));
    }

    /// <summary>Every PC with its state judged: online, needing attention (and why), or offline.</summary>
    public static List<DeviceView> Devices(ServerStore store, ServerSettings settings) => Devices(store, settings, DateTime.UtcNow);

    internal static List<DeviceView> Devices(ServerStore store, ServerSettings settings, DateTime now)
    {
        var offlineAfter = TimeSpan.FromSeconds(Math.Max(settings.CheckinSeconds * 3, 180));
        var shared = store.Devices().GroupBy(d => d.Computer, StringComparer.OrdinalIgnoreCase).Where(g => g.Count() > 1).Select(g => g.Key).ToHashSet(StringComparer.OrdinalIgnoreCase);
        return store.Devices().Select(d =>
        {
            var policy = store.AssignedPolicy(d.DeviceId);
            var r = d.LastReport;
            var applied = policy is null ? r?.PolicyId is null : r?.PolicyId == policy.Id && r.PolicyVersion == policy.Version;
            var problems = new List<string>();
            string status;
            if (d.Waiting)
            {
                status = "waiting";
                problems.Add("Waiting for your approval. Until then it gets no rules and no license from this server.");
            }
            else if (d.LastSeenUtc is null || r is null)
            {
                status = "new";
                problems.Add("Has not checked in yet.");
            }
            else if (now - d.LastSeenUtc > offlineAfter)
            {
                status = "offline";
                problems.Add($"Last check-in {Ago(now - d.LastSeenUtc.Value)} ago.");
            }
            else
            {
                if (!r.Installed)
                {
                    problems.Add("CrioFire is not set up on this PC.");
                }

                if (r.Panic != "off")
                {
                    problems.Add(r.Panic == "block" ? "Panic: all network traffic blocked." : "Panic: everything allowed, rules paused.");
                }

                if (r.ChangedPrograms > 0)
                {
                    problems.Add($"{r.ChangedPrograms} allowed program(s) changed since they were allowed.");
                }

                if (r.SeriousIncidents > 0)
                {
                    problems.Add($"{r.SeriousIncidents} time(s) in 24 hours a program tried to reach a known bad address. It was blocked; ask for its activity to see which.");
                }

                if (shared.Contains(d.Computer))
                {
                    problems.Add("Another enrolled PC has the same name. Remove the one that is not yours or no longer exists.");
                }

                if (!applied)
                {
                    problems.Add(policy is null ? "Still removing an old policy." : "Has not applied its policy yet.");
                }

                if (r.License is LicenseStates.Expired or LicenseStates.Invalid)
                {
                    problems.Add($"License {r.License}.");
                }

                status = problems.Count == 0 ? "ok" : "attention";
            }

            return new DeviceView(d.DeviceId, d.Computer, d.Address, d.EnrolledUtc, d.LastSeenUtc, status, problems, r,
                policy?.Id, policy?.Name, applied, store.PendingActivity(d.DeviceId) is not null, d.ActivityUploadedUtc);
        }).ToList();
    }

    private static string? Mode(string? mode) => string.IsNullOrWhiteSpace(mode) || mode == "any" ? null : mode;

    private static string Ago(TimeSpan span) =>
        span.TotalDays >= 2 ? $"{(int)span.TotalDays} days" : span.TotalHours >= 2 ? $"{(int)span.TotalHours} hours" : $"{Math.Max(1, (int)span.TotalMinutes)} minutes";
}
