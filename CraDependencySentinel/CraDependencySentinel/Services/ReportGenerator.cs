using System.Text;
using CraDependencySentinel.Models;

namespace CraDependencySentinel.Services;

public class ReportGenerator
{
    public void Generate(GrypeReport report, bool compliant)
    {
        Console.WriteLine("[INFO] Generating CRA compliance report...");

        var sb = new StringBuilder();
        sb.AppendLine("# CRA Compliance Report");
        sb.AppendLine($"Generated: {DateTime.UtcNow:yyyy-MM-dd HH:mm} UTC");
        sb.AppendLine();
        sb.AppendLine($"**Compliance Status:** {(compliant ? "PASS" : "FAIL")}");
        sb.AppendLine();
        sb.AppendLine("## Detected Vulnerabilities");
        sb.AppendLine("| CVE | Package | Severity | Fix Available |");
        sb.AppendLine("|-----|---------|----------|---------------|");

        foreach (var v in report.Vulnerabilities)
        {
            sb.AppendLine($"| {v.Id} | {v.Package} | {v.Severity} | {v.FixAvailable} |");
        }

        File.WriteAllText("CRA_Compliance_Report.md", sb.ToString());
    }
}