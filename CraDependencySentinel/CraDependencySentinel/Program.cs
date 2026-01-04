using CraDependencySentinel.Services;

Console.WriteLine("=== CRA Dependency Sentinel ===");

try
{
    var grype = new GrypeRunner();
    var report = grype.Scan(".");

    var evaluator = new RiskEvaluator();
    bool compliant = evaluator.IsCraCompliant(report.Vulnerabilities);

    var generator = new ReportGenerator();
    generator.Generate(report, compliant);

    Environment.Exit(compliant ? 0 : 1);
}
catch (Exception ex)
{
    Console.ForegroundColor = ConsoleColor.Red;
    Console.WriteLine($"[ERROR] {ex.Message}");
    Environment.Exit(2);
}
