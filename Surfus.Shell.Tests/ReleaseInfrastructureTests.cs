namespace Surfus.Shell.Tests;

public class ReleaseInfrastructureTests
{
    [Fact]
    public void PublishWorkflow_PacksAndPushesCoreNetworkAndYangPackages()
    {
        var publish = File.ReadAllText(Path.Combine(FindRepoRoot(), ".github", "workflows", "publish.yml"));

        Assert.Contains("dotnet pack Surfus.Shell -c Release", publish);
        Assert.Contains("dotnet pack Surfus.Shell.Network -c Release", publish);
        Assert.Contains("dotnet pack Surfus.Shell.Yang -c Release", publish);
        Assert.Contains("dotnet nuget push \"Surfus.Shell/bin/Release/*.nupkg\"", publish);
        Assert.Contains("dotnet nuget push \"Surfus.Shell.Network/bin/Release/*.nupkg\"", publish);
        Assert.Contains("dotnet nuget push \"Surfus.Shell.Yang/bin/Release/*.nupkg\"", publish);
    }

    [Fact]
    public void CiWorkflow_UploadsValidatedBenchmarkArtifactsFromExecutionDirectory()
    {
        var ci = File.ReadAllText(Path.Combine(FindRepoRoot(), ".github", "workflows", "ci.yml"));

        Assert.Contains("path: BenchmarkDotNet.Artifacts/", ci);
        Assert.DoesNotContain("Surfus.Shell.Benchmarks/BenchmarkDotNet.Artifacts", ci);
        Assert.Contains("if-no-files-found: error", ci);
        Assert.Contains(
            "test -s BenchmarkDotNet.Artifacts/results/Surfus.Shell.Benchmarks.SshThroughputBenchmarks-report-full-compressed.json",
            ci
        );
        Assert.Contains("SURFUS_REQUIRED_BENCHMARKS", ci);
        Assert.Contains("SshThroughputBenchmarks.Download_100MB", ci);
        Assert.Contains("SshThroughputBenchmarks.Upload_100MB", ci);
        Assert.Contains("SshThroughputBenchmarks.ConnectAuthDisconnect", ci);
        Assert.Contains("scripts/verify-release-packages.sh", ci);
    }

    [Fact]
    public void DevelopmentGuide_DocumentsAllPackagesAndBenchmarkArtifactDirectory()
    {
        var development = File.ReadAllText(Path.Combine(FindRepoRoot(), "DEVELOPMENT.md"));

        Assert.Contains("dotnet pack Surfus.Shell -c Release", development);
        Assert.Contains("dotnet pack Surfus.Shell.Network -c Release", development);
        Assert.Contains("dotnet pack Surfus.Shell.Yang -c Release", development);
        Assert.Contains("BenchmarkDotNet.Artifacts/", development);
        Assert.DoesNotContain("Surfus.Shell.Benchmarks/BenchmarkDotNet.Artifacts", development);
        Assert.Contains("Surfus.Shell.Network", development);
    }

    [Fact]
    public void NetworkPackage_IncludesReadmeAndLicenseMetadata()
    {
        var project = File.ReadAllText(Path.Combine(FindRepoRoot(), "Surfus.Shell.Network", "Surfus.Shell.Network.csproj"));

        Assert.Contains("<PackageReadmeFile>README.md</PackageReadmeFile>", project);
        Assert.Contains("<PackageLicenseFile>LICENSE</PackageLicenseFile>", project);
        Assert.Contains("Include=\"..\\README.md\"", project);
        Assert.Contains("Include=\"..\\LICENSE\"", project);
    }

    private static string FindRepoRoot()
    {
        foreach (var start in new[] { AppContext.BaseDirectory, Directory.GetCurrentDirectory() })
        {
            var directory = new DirectoryInfo(start);
            while (directory != null)
            {
                if (File.Exists(Path.Combine(directory.FullName, ".github", "workflows", "publish.yml")))
                    return directory.FullName;
                directory = directory.Parent;
            }
        }

        throw new DirectoryNotFoundException("Could not find the repository root.");
    }
}
