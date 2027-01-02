using System.Collections.Immutable;
using Microsoft.CodeAnalysis;
using Microsoft.CodeAnalysis.CSharp;
using Microsoft.CodeAnalysis.Diagnostics;
using Microsoft.CodeAnalysis.Text;
using Surfus.Shell.Yang.Generator;

namespace Surfus.Shell.Yang.Tests;

internal sealed class YangGeneratorRun
{
    public YangGeneratorRun(
        ImmutableArray<Diagnostic> generatorDiagnostics,
        ImmutableArray<Diagnostic> compilationDiagnostics,
        string generatedSource,
        IReadOnlyList<string> hintNames
    )
    {
        GeneratorDiagnostics = generatorDiagnostics;
        CompilationDiagnostics = compilationDiagnostics;
        GeneratedSource = generatedSource;
        HintNames = hintNames;
    }

    public ImmutableArray<Diagnostic> GeneratorDiagnostics { get; }
    public ImmutableArray<Diagnostic> CompilationDiagnostics { get; }
    public string GeneratedSource { get; }
    public IReadOnlyList<string> HintNames { get; }
}

internal static class YangGeneratorTestHost
{
    private static readonly Lazy<ImmutableArray<MetadataReference>> References = new(() =>
    {
        var paths = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var trustedPlatformAssemblies = (string?)AppContext.GetData("TRUSTED_PLATFORM_ASSEMBLIES");
        if (!string.IsNullOrEmpty(trustedPlatformAssemblies))
        {
            foreach (var path in trustedPlatformAssemblies.Split(Path.PathSeparator, StringSplitOptions.RemoveEmptyEntries))
            {
                paths.Add(path);
            }
        }
        paths.Add(typeof(Surfus.Shell.Yang.YangModuleAttribute).Assembly.Location);
        return paths.Select(path => MetadataReference.CreateFromFile(path)).ToImmutableArray<MetadataReference>();
    });

    public static YangGeneratorRun Run(string? rootNamespace = null, params (string Path, string Text)[] files)
    {
        if (string.IsNullOrEmpty(rootNamespace))
        {
            return RunWithOptions(Array.Empty<(string Key, string Value)>(), files);
        }
        return RunWithOptions(new[] { ("build_property.YangRootNamespace", rootNamespace) }, files);
    }

    public static YangGeneratorRun RunWithOptions((string Key, string Value) option, params (string Path, string Text)[] files)
    {
        return RunWithOptions(new[] { option }, files);
    }

    public static YangGeneratorRun RunWithOptions(
        IEnumerable<(string Key, string Value)> options,
        params (string Path, string Text)[] files
    )
    {
        var parseOptions = new CSharpParseOptions(LanguageVersion.Preview);
        var compilation = CSharpCompilation.Create(
            "YangTestAssembly",
            new[] { CSharpSyntaxTree.ParseText("internal static class Marker { }", parseOptions) },
            References.Value,
            new CSharpCompilationOptions(OutputKind.DynamicallyLinkedLibrary, nullableContextOptions: NullableContextOptions.Enable)
        );
        var additionalTexts = files.Select(file => (AdditionalText)new InMemoryAdditionalText(file.Path, file.Text)).ToArray();
        var values = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        foreach (var option in options)
        {
            values[option.Key] = option.Value;
        }
        GeneratorDriver driver = CSharpGeneratorDriver.Create(
            new[] { new YangGenerator().AsSourceGenerator() },
            additionalTexts,
            parseOptions,
            new TestAnalyzerConfigOptionsProvider(values)
        );
        driver = driver.RunGeneratorsAndUpdateCompilation(compilation, out var outputCompilation, out _);
        var result = driver.GetRunResult();
        var generatedSource = string.Join(
            "\n",
            result.Results.SelectMany(generatorResult => generatorResult.GeneratedSources.Select(source => source.SourceText.ToString()))
        );
        var hintNames = result
            .Results.SelectMany(generatorResult => generatorResult.GeneratedSources.Select(source => source.HintName))
            .ToList();
        return new YangGeneratorRun(result.Diagnostics, outputCompilation.GetDiagnostics(), generatedSource, hintNames);
    }

    public static void AssertCompiles(YangGeneratorRun run)
    {
        var errors = run.CompilationDiagnostics.Where(diagnostic => diagnostic.Severity == DiagnosticSeverity.Error).ToList();
        Assert.True(
            errors.Count == 0,
            "Generated code failed to compile:\n"
                + string.Join("\n", errors.Select(error => error.ToString()))
                + "\n\nGenerated source:\n"
                + run.GeneratedSource
        );
    }

    private sealed class InMemoryAdditionalText : AdditionalText
    {
        private readonly SourceText _text;

        public InMemoryAdditionalText(string path, string text)
        {
            Path = path;
            _text = SourceText.From(text);
        }

        public override string Path { get; }

        public override SourceText GetText(CancellationToken cancellationToken = default) => _text;
    }

    private sealed class TestAnalyzerConfigOptions : AnalyzerConfigOptions
    {
        private readonly IReadOnlyDictionary<string, string> _values;

        public TestAnalyzerConfigOptions(IReadOnlyDictionary<string, string> values)
        {
            _values = values;
        }

        public override bool TryGetValue(string key, out string value)
        {
            if (_values.TryGetValue(key, out var found))
            {
                value = found;
                return true;
            }
            value = null!;
            return false;
        }
    }

    private sealed class TestAnalyzerConfigOptionsProvider : AnalyzerConfigOptionsProvider
    {
        private readonly AnalyzerConfigOptions _options;

        public TestAnalyzerConfigOptionsProvider(IReadOnlyDictionary<string, string> values)
        {
            _options = new TestAnalyzerConfigOptions(values);
        }

        public override AnalyzerConfigOptions GlobalOptions => _options;

        public override AnalyzerConfigOptions GetOptions(SyntaxTree tree) => _options;

        public override AnalyzerConfigOptions GetOptions(AdditionalText textFile) => _options;
    }
}
