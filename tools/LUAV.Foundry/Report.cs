using System.Globalization;
using System.Net;
using System.Text;

namespace LUAV.Foundry;

/// <summary>
/// Renders the Foundry dashboard (static HTML, LUAV design language) from cycle records. Every value shown
/// comes from a recorded cycle; there are no decorative indicators. Missing data is shown as "—".
/// </summary>
internal static class Report
{
    public static string Render(IReadOnlyList<CycleRecord> records, LkgEntry? lkg, int unreadable, DateTimeOffset generatedAt)
    {
        var latest = records.Count == 0 ? null : records[^1];
        var latestRuntime = records.LastOrDefault(r => r.Runtime.Status != StepStatus.NotRun);
        var sb = new StringBuilder();
        sb.Append("""
<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>LUAV Foundry</title>
<style>
:root{--bg:#0B0B0D;--surface:#141417;--raised:#1B1B1F;--line:#26262C;--text:#EDEDF0;--muted:#8E8E98;--accent:#C8A9F4;--ok:#7FD1A8;--bad:#F08A8A;--warn:#E8C07A}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--text);font:14px/1.5 "Inter","Segoe UI Variable","Segoe UI",system-ui,sans-serif}
main{max-width:1180px;margin:0 auto;padding:40px 32px 64px}
h1{font-size:24px;font-weight:600;margin:0}h2{font-size:15px;font-weight:600;margin:36px 0 12px;color:var(--text)}
.sub{color:var(--muted);margin:4px 0 0}.accent{color:var(--accent)}
.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(200px,1fr));gap:14px;margin-top:28px}
.card{background:var(--surface);border:1px solid var(--line);border-radius:16px;padding:18px 20px}
.label{color:var(--muted);font-size:12px;letter-spacing:.02em}.value{font-size:20px;font-weight:600;margin-top:6px}.detail{color:var(--muted);font-size:12px;margin-top:4px}
.Passed,.Verified{color:var(--ok)}.Failed{color:var(--bad)}.NotRun,.NoTests,.PassedPartial,.NotProtecting,.NotVerified,.NotImplemented,.UnitTestOnly,.Reported{color:var(--warn)}
table{width:100%;border-collapse:collapse;background:var(--surface);border:1px solid var(--line);border-radius:16px;overflow:hidden}
th,td{text-align:left;padding:9px 12px;border-bottom:1px solid var(--line);font-size:13px;vertical-align:top}th{color:var(--muted);font-weight:500;background:var(--raised)}
tr:last-child td{border-bottom:none}code{font:12px "Cascadia Mono",Consolas,monospace;color:var(--muted)}
ul{margin:0;padding-left:18px}li{margin:2px 0}.spark{background:var(--surface);border:1px solid var(--line);border-radius:16px;padding:16px 20px}
svg text{fill:var(--muted);font-size:11px}
</style></head><body><main>
""");
        sb.Append(CultureInfo.InvariantCulture, $"<h1>LUAV <span class=\"accent\">Foundry</span></h1><p class=\"sub\">Generated {E(generatedAt.ToString("u", CultureInfo.InvariantCulture))} from {records.Count} recorded cycle(s){(unreadable > 0 ? $", {unreadable} unreadable record(s) skipped" : string.Empty)}. Build, tests, runtime health and protection are separate results.</p>");

        sb.Append("<div class=\"grid\">");
        Card(sb, "Latest cycle", latest?.Verdict, latest is null ? "No cycles recorded" : $"{latest.Revision} · {Time(latest.StartedAt)}");
        Card(sb, "Build", latest?.Build.Status.ToString(), latest is null ? null : $"{latest.Build.ErrorCount} errors · {latest.Build.WarningCount} warnings · {latest.Build.Seconds:F1}s");
        Card(sb, "Tests", latest?.Tests.Status.ToString(), latest is null || latest.Tests.Suites.Count == 0 ? "Not run" : $"{latest.Tests.Passed}/{latest.Tests.Total} passed · {latest.Tests.Failed} failed · {latest.Tests.Skipped} skipped");
        Card(sb, "Runtime health", latestRuntime?.Runtime.Status.ToString(), latestRuntime is null ? "Not run" : $"service {latestRuntime.Runtime.OverallHealth ?? "—"} · startup {N(latestRuntime.Runtime.StartupMs)} ms");
        Card(sb, "Last known-good", lkg?.Revision, lkg is null ? "None yet" : $"verified {Time(lkg.VerifiedAt)}");
        sb.Append("</div>");

        if (latest is not null)
        {
            sb.Append("<h2>Capabilities (latest cycle)</h2><table><tr><th>Capability</th><th>Status</th><th>Detail</th></tr>");
            foreach (var c in latest.Capabilities)
            {
                sb.Append(CultureInfo.InvariantCulture, $"<tr><td>{E(c.Name)}</td><td class=\"{E(c.Status)}\">{E(c.Status)}</td><td>{E(c.Detail)}</td></tr>");
            }

            sb.Append("</table>");
        }

        var perf = records.Where(r => r.Runtime.Performance is not null).TakeLast(30).ToList();
        sb.Append("<h2>Performance history</h2>");
        if (perf.Count == 0)
        {
            sb.Append("<p class=\"sub\">No runtime measurements recorded yet.</p>");
        }
        else
        {
            sb.Append("<div class=\"grid\" style=\"margin-top:0\">");
            Spark(sb, "Startup (ms)", perf.Select(r => r.Runtime.StartupMs ?? 0).ToList());
            Spark(sb, "Peak private memory (MB)", perf.Select(r => r.Runtime.Performance!.PeakPrivateMb).ToList());
            Spark(sb, "Average CPU (%)", perf.Select(r => r.Runtime.Performance!.AvgCpuPercent).ToList());
            Spark(sb, "Test time (s)", perf.Select(r => r.Tests.Seconds).ToList());
            sb.Append("</div>");
        }

        var failures = records.Where(r => r.FailedChecks.Count > 0 || r.Regressions.Count > 0).TakeLast(5).Reverse().ToList();
        sb.Append("<h2>Recent failures and regressions</h2>");
        if (failures.Count == 0)
        {
            sb.Append("<p class=\"sub\">None recorded.</p>");
        }
        else
        {
            sb.Append("<table><tr><th>Cycle</th><th>Revision</th><th>Checks</th></tr>");
            foreach (var r in failures)
            {
                sb.Append(CultureInfo.InvariantCulture, $"<tr><td>{E(Time(r.StartedAt))}</td><td><code>{E(r.Revision)}</code></td><td><ul>");
                foreach (var f in r.FailedChecks.Take(12))
                {
                    sb.Append(CultureInfo.InvariantCulture, $"<li>{E(f)}</li>");
                }

                foreach (var g in r.Regressions)
                {
                    sb.Append(CultureInfo.InvariantCulture, $"<li class=\"Failed\">regression: {E(g.Metric)} = {g.Value} (baseline {g.Baseline}, rule {E(g.Rule)})</li>");
                }

                sb.Append("</ul></td></tr>");
            }

            sb.Append("</table>");
        }

        sb.Append("<h2>Verification history</h2><table><tr><th>Started</th><th>Revision</th><th>Verdict</th><th>Changes</th><th>Build</th><th>Tests</th><th>Runtime</th><th>Startup</th><th>CPU avg</th><th>Private</th><th>LKG</th></tr>");
        foreach (var r in records.TakeLast(40).Reverse())
        {
            var p = r.Runtime.Performance;
            var changes = r.Changes.Initial ? "initial" : $"+{r.Changes.Added} ~{r.Changes.Modified} -{r.Changes.Deleted}";
            sb.Append(CultureInfo.InvariantCulture,
                $"<tr><td>{E(Time(r.StartedAt))}</td><td><code>{E(r.Revision)}</code></td><td class=\"{E(r.Verdict)}\">{E(r.Verdict)}</td><td>{E(changes)}</td>" +
                $"<td class=\"{r.Build.Status}\">{r.Build.Status} ({r.Build.Seconds:F1}s)</td>" +
                $"<td class=\"{r.Tests.Status}\">{r.Tests.Status} {(r.Tests.Suites.Count > 0 ? $"{r.Tests.Passed}/{r.Tests.Total}" : string.Empty)}</td>" +
                $"<td class=\"{r.Runtime.Status}\">{r.Runtime.Status}</td><td>{N(r.Runtime.StartupMs)} ms</td><td>{N(p?.AvgCpuPercent)}%</td><td>{N(p?.PeakPrivateMb)} MB</td>" +
                $"<td>{(r.PromotedToLastKnownGood is null ? "—" : "promoted")}</td></tr>");
        }

        sb.Append("</table></main></body></html>");
        return sb.ToString();
    }

    private static void Card(StringBuilder sb, string label, string? value, string? detail) =>
        sb.Append(CultureInfo.InvariantCulture, $"<div class=\"card\"><div class=\"label\">{E(label)}</div><div class=\"value {E(value ?? "NotRun")}\">{E(value ?? "—")}</div><div class=\"detail\">{E(detail ?? string.Empty)}</div></div>");

    private static void Spark(StringBuilder sb, string label, List<double> values)
    {
        const double w = 240, h = 60;
        var max = values.Max();
        var min = values.Min();
        var span = max - min <= 0 ? 1 : max - min;
        var step = values.Count > 1 ? w / (values.Count - 1) : 0;
        var points = string.Join(' ', values.Select((v, i) => string.Create(CultureInfo.InvariantCulture, $"{i * step:F1},{h - ((v - min) / span * (h - 8)) - 4:F1}")));
        sb.Append(CultureInfo.InvariantCulture,
            $"<div class=\"spark\"><div class=\"label\">{E(label)}</div><div class=\"value\">{values[^1]:0.##}</div>" +
            $"<svg width=\"100%\" viewBox=\"0 0 {w} {h}\" preserveAspectRatio=\"none\" role=\"img\" aria-label=\"{E(label)} over {values.Count} cycles\"><polyline fill=\"none\" stroke=\"#C8A9F4\" stroke-width=\"2\" points=\"{points}\"/></svg>" +
            $"<div class=\"detail\">min {min:0.##} · max {max:0.##} · {values.Count} cycles</div></div>");
    }

    private static string E(string s) => WebUtility.HtmlEncode(s);

    private static string N(double? v) => v is null ? "—" : v.Value.ToString("0.##", CultureInfo.InvariantCulture);

    private static string Time(DateTimeOffset t) => t.ToLocalTime().ToString("yyyy-MM-dd HH:mm:ss", CultureInfo.InvariantCulture);
}