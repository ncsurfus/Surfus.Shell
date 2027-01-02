using System;
using System.Collections.Generic;
using System.Linq;

namespace Surfus.Shell.Benchmarks;

public sealed record BenchmarkMeasurement(string Name, bool Success, double MeanNanoseconds);

public static class BenchmarkResultValidator
{
    public static IReadOnlyList<string> Validate(IEnumerable<BenchmarkMeasurement> results, IEnumerable<string>? requiredBenchmarks = null)
    {
        var measurements = results.ToList();
        var failures = new List<string>();
        if (measurements.Count == 0)
            failures.Add("No benchmark results were produced.");

        foreach (var measurement in measurements)
        {
            if (!measurement.Success)
                failures.Add($"{measurement.Name} did not complete successfully.");
            else if (!double.IsFinite(measurement.MeanNanoseconds) || measurement.MeanNanoseconds <= 0)
                failures.Add($"{measurement.Name} produced no numeric measurement.");
        }

        var names = measurements.Select(measurement => measurement.Name).ToHashSet(StringComparer.Ordinal);
        foreach (var required in requiredBenchmarks ?? Array.Empty<string>())
        {
            if (!names.Contains(required))
                failures.Add($"Required benchmark {required} did not run.");
        }

        return failures;
    }
}
