using System;
using System.Collections.Generic;
using System.Linq;
using BenchmarkDotNet.Running;
using Surfus.Shell.Benchmarks;

var summaries = BenchmarkSwitcher.FromAssembly(typeof(Program).Assembly).Run(args).ToArray();
var results = new List<BenchmarkMeasurement>();
var failures = new List<string>();
foreach (var summary in summaries)
{
    if (summary.HasCriticalValidationErrors)
        failures.Add($"Benchmark run '{summary.Title}' reported validation errors.");
    if (summary.Reports.IsDefaultOrEmpty)
        failures.Add($"Benchmark run '{summary.Title}' produced no reports.");

    foreach (var report in summary.Reports)
    {
        var descriptor = report.BenchmarkCase.Descriptor;
        var name = $"{descriptor.Type.FullName}.{descriptor.WorkloadMethod.Name}";
        results.Add(
            new BenchmarkMeasurement(name, report.Success, report.ResultStatistics is { } statistics ? statistics.Mean : double.NaN)
        );
    }
}

var required = Environment
    .GetEnvironmentVariable("SURFUS_REQUIRED_BENCHMARKS")
    ?.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
failures.AddRange(BenchmarkResultValidator.Validate(results, required));
if (failures.Count > 0)
{
    Console.Error.WriteLine("Benchmark validation failed:");
    foreach (var failure in failures)
        Console.Error.WriteLine($"  {failure}");
    return 1;
}

return 0;
