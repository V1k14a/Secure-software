using CraDependencySentinel.Models;

namespace CraDependencySentinel.Services;

public class RiskEvaluator
{
    public bool IsCraCompliant(List<Vulnerability> vulnerabilities)
    {
        Console.WriteLine("[INFO] Evaluating CRA compliance...");

        foreach (var v in vulnerabilities)
        {
            if (v.Severity == "Critical" && v.DaysOpen > 2)
            {
                Console.ForegroundColor = ConsoleColor.Red;
                Console.WriteLine($"[FAIL] {v.Id} ({v.Package}) exceeds 48h CRA patch window.");
                Console.ResetColor();
                return false;
            }
        }

        Console.ForegroundColor = ConsoleColor.Green;
        Console.WriteLine("[PASS] No blocking CRA violations detected.");
        Console.ResetColor();
        return true;
    }
}