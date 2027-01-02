using System;
using System.Collections.Generic;
using System.Collections.Immutable;
using System.Text;
using Microsoft.CodeAnalysis;

namespace Surfus.Shell.Yang.Generator
{
    [Generator(LanguageNames.CSharp)]
    public sealed class YangGenerator : IIncrementalGenerator
    {
        public void Initialize(IncrementalGeneratorInitializationContext context)
        {
            var files = context
                .AdditionalTextsProvider.Where(static text => text.Path.EndsWith(".yang", StringComparison.OrdinalIgnoreCase))
                .Select(
                    static (text, cancellationToken) =>
                    {
                        var content = text.GetText(cancellationToken);
                        return new YangFileText(text.Path, content?.ToString() ?? string.Empty);
                    }
                )
                .Collect();

            var rootNamespace = context.AnalyzerConfigOptionsProvider.Select(
                static (provider, _) =>
                {
                    provider.GlobalOptions.TryGetValue("build_property.YangRootNamespace", out var configuredNamespace);
                    if (!string.IsNullOrWhiteSpace(configuredNamespace))
                    {
                        return configuredNamespace;
                    }
                    provider.GlobalOptions.TryGetValue("build_property.RootNamespace", out var projectRootNamespace);
                    return string.IsNullOrWhiteSpace(projectRootNamespace) ? null : projectRootNamespace + ".Yang";
                }
            );

            context.RegisterSourceOutput(
                files.Combine(rootNamespace),
                static (productionContext, source) => Execute(source.Left, source.Right, productionContext)
            );
        }

        private static void Execute(ImmutableArray<YangFileText> files, string? rootNamespace, SourceProductionContext context)
        {
            var diagnostics = new List<Diagnostic>();
            context.CancellationToken.ThrowIfCancellationRequested();
            var builder = new YangModelBuilder(rootNamespace ?? string.Empty);
            var modules = builder.Build(files, diagnostics, context.CancellationToken);
            var hasErrors = false;
            foreach (var diagnostic in diagnostics)
            {
                context.ReportDiagnostic(diagnostic);
                if (diagnostic.Severity == DiagnosticSeverity.Error)
                {
                    hasErrors = true;
                }
            }
            if (hasErrors)
            {
                return;
            }
            var index = 0;
            foreach (var module in modules)
            {
                context.CancellationToken.ThrowIfCancellationRequested();
                var source = YangCodeEmitter.Emit(module);
                context.AddSource(BuildHintName(index, module.Name), source);
                index++;
            }
        }

        private static string BuildHintName(int index, string moduleName)
        {
            var builder = new StringBuilder();
            foreach (var character in moduleName)
            {
                builder.Append(
                    (character >= 'a' && character <= 'z')
                    || (character >= 'A' && character <= 'Z')
                    || (character >= '0' && character <= '9')
                        ? character
                        : '_'
                );
            }
            return index.ToString() + "_" + builder + ".g.cs";
        }
    }
}
