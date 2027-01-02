using Surfus.Shell.Benchmarks;
using Surfus.Shell.Exceptions;

namespace Surfus.Shell.Tests;

[Collection("Integration")]
public class BenchmarkInfrastructureTests
{
    [Fact]
    public async Task BenchmarkSshServer_PinsAnnouncedHostKeyWithoutAmbientTrustFile()
    {
        using var server = BenchmarkSshServer.Start();
        var knownHosts = await File.ReadAllTextAsync(server.KnownHostsPath);
        var fields = server.HostKeyPublic.Split(' ', StringSplitOptions.RemoveEmptyEntries);
        Assert.Contains($"[127.0.0.1]:{server.Port} {fields[0]} {fields[1]}", knownHosts);
        Assert.NotEqual(KnownHosts.DefaultFilePath, server.KnownHostsPath);

        await using var client = new SshClient("127.0.0.1", (ushort)server.Port) { HostKeyCallback = server.HostKeyVerifier };
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        await client.ConnectAsync(cts.Token);
        await client.AuthenticateAsync("bench", "bench", cts.Token);
        Assert.True(client.IsConnected);
    }

    [Fact]
    public async Task BenchmarkSshServer_RejectsUnexpectedHostKey()
    {
        using var other = BenchmarkSshServer.Start();
        using var target = BenchmarkSshServer.Start();
        var fields = other.HostKeyPublic.Split(' ', StringSplitOptions.RemoveEmptyEntries);
        await File.WriteAllTextAsync(target.KnownHostsPath, $"[127.0.0.1]:{target.Port} {fields[0]} {fields[1]}\n");

        await using var client = new SshClient("127.0.0.1", (ushort)target.Port) { HostKeyCallback = target.HostKeyVerifier };
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        var exception = await Assert.ThrowsAsync<SshException>(() => client.ConnectAsync(cts.Token));
        Assert.Contains("Rejected Host Key", exception.Message);
    }

    [Fact]
    public async Task SshThroughputBenchmarks_ConnectAuthDisconnectTrustsPinnedFixtureKey()
    {
        var benchmark = new SshThroughputBenchmarks();
        benchmark.Setup();
        try
        {
            await benchmark.ConnectAuthDisconnect().WaitAsync(TimeSpan.FromSeconds(15));
        }
        finally
        {
            benchmark.Cleanup();
        }
    }

    [Fact]
    public void BenchmarkResultValidator_AcceptsNumericSuccessfulResults()
    {
        var failures = BenchmarkResultValidator.Validate([
            new BenchmarkMeasurement("SshThroughputBenchmarks.Download_100MB", true, 1000),
            new BenchmarkMeasurement("SshThroughputBenchmarks.Upload_100MB", true, 2000),
            new BenchmarkMeasurement("SshThroughputBenchmarks.ConnectAuthDisconnect", true, 3000),
        ]);

        Assert.Empty(failures);
    }

    [Fact]
    public void BenchmarkResultValidator_RejectsFailedAndNonNumericResults()
    {
        var failures = BenchmarkResultValidator.Validate([
            new BenchmarkMeasurement("SshThroughputBenchmarks.Download_100MB", false, double.NaN),
            new BenchmarkMeasurement("SshThroughputBenchmarks.Upload_100MB", true, double.NaN),
            new BenchmarkMeasurement("SshThroughputBenchmarks.ConnectAuthDisconnect", true, 0),
        ]);

        Assert.Equal(3, failures.Count);
        Assert.Contains(failures, failure => failure.Contains("Download_100MB", StringComparison.Ordinal));
        Assert.Contains(failures, failure => failure.Contains("Upload_100MB", StringComparison.Ordinal));
        Assert.Contains(failures, failure => failure.Contains("ConnectAuthDisconnect", StringComparison.Ordinal));
    }

    [Fact]
    public void BenchmarkResultValidator_RejectsEmptyResultsAndMissingRequiredBenchmarks()
    {
        var emptyFailures = BenchmarkResultValidator.Validate([]);
        Assert.Contains(emptyFailures, failure => failure.Contains("No benchmark results", StringComparison.Ordinal));

        var missingFailures = BenchmarkResultValidator.Validate(
            [new BenchmarkMeasurement("Surfus.Shell.Benchmarks.SshThroughputBenchmarks.Download_100MB", true, 1000)],
            [
                "Surfus.Shell.Benchmarks.SshThroughputBenchmarks.Download_100MB",
                "Surfus.Shell.Benchmarks.SshThroughputBenchmarks.Upload_100MB",
                "Surfus.Shell.Benchmarks.SshThroughputBenchmarks.ConnectAuthDisconnect",
            ]
        );
        Assert.Equal(2, missingFailures.Count);
        Assert.All(missingFailures, failure => Assert.Contains("Required benchmark", failure, StringComparison.Ordinal));
    }
}
