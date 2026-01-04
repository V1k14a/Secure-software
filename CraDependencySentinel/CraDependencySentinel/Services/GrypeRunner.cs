using System.Diagnostics;
using System.Text.Json;
using CraDependencySentinel.Models;

namespace CraDependencySentinel.Services;

public class GrypeRunner
{
    public GrypeReport Scan(string targetPath)
    {
        Console.WriteLine("[INFO] Running Grype vulnerability scan...");
        

        var process = new Process
        {
            StartInfo = new ProcessStartInfo
            {
                //FileName = "grype",
                FileName = @"C:\Tools\grype.exe",
                Arguments = $"{targetPath} -o json",
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                UseShellExecute = false
            }
        };

        process.Start();
        string output = process.StandardOutput.ReadToEnd();
        process.WaitForExit();

        if (string.IsNullOrWhiteSpace(output))
            throw new Exception("Grype returned no output.");

        return ParseGrypeJson(output);
    }

    private GrypeReport ParseGrypeJson(string json)
    {
        using var doc = JsonDocument.Parse(json);
        var report = new GrypeReport();

        if (!doc.RootElement.TryGetProperty("matches", out var matches))
            return report;

        foreach (var match in matches.EnumerateArray())
        {
            var vuln = match.GetProperty("vulnerability");

            report.Vulnerabilities.Add(new Vulnerability
            {
                Id = vuln.GetProperty("id").GetString() ?? "UNKNOWN",
                Severity = vuln.GetProperty("severity").GetString() ?? "Unknown",
                Package = match.GetProperty("artifact").GetProperty("name").GetString() ?? "Unknown",
                FixAvailable = vuln.TryGetProperty("fix", out _)
            });
        }

        return report;
    }
}