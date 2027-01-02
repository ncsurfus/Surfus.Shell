using System;
using Microsoft.CodeAnalysis;

namespace Surfus.Shell.Yang.Generator
{
    internal static class YangDiagnostics
    {
        private const string Category = "YANG";

        public static readonly DiagnosticDescriptor SyntaxError = Create("YANG001", "Invalid YANG syntax", "{0}", DiagnosticSeverity.Error);

        public static readonly DiagnosticDescriptor InvalidModule = Create(
            "YANG002",
            "Invalid YANG module declaration",
            "{0}",
            DiagnosticSeverity.Error
        );

        public static readonly DiagnosticDescriptor UnsupportedStatement = Create(
            "YANG003",
            "Unsupported YANG statement",
            "YANG statement '{0}' is not supported by the generator in this context. {1}",
            DiagnosticSeverity.Error
        );

        public static readonly DiagnosticDescriptor UnsupportedConstraint = Create(
            "YANG004",
            "YANG constraint is not enforced",
            "YANG statement '{0}' is parsed but is not enforced by the generated model.",
            DiagnosticSeverity.Warning
        );

        public static readonly DiagnosticDescriptor MissingInclude = Create(
            "YANG005",
            "Included submodule is missing",
            "Included submodule '{0}' was not provided as a .yang AdditionalFile.",
            DiagnosticSeverity.Error
        );

        public static readonly DiagnosticDescriptor UnresolvedType = Create(
            "YANG006",
            "Unresolved YANG type",
            "Unable to resolve YANG type '{0}'. {1}",
            DiagnosticSeverity.Error
        );

        public static readonly DiagnosticDescriptor UnresolvedGrouping = Create(
            "YANG007",
            "Unresolved YANG grouping",
            "Unable to resolve YANG grouping '{0}'. {1}",
            DiagnosticSeverity.Error
        );

        public static readonly DiagnosticDescriptor UnresolvedPrefix = Create(
            "YANG008",
            "Unresolved YANG prefix",
            "Prefix '{0}' is not declared by this module. {1}",
            DiagnosticSeverity.Error
        );

        public static readonly DiagnosticDescriptor InvalidKey = Create(
            "YANG009",
            "Invalid YANG list key",
            "{0}",
            DiagnosticSeverity.Error
        );

        public static readonly DiagnosticDescriptor DuplicateDefinition = Create(
            "YANG010",
            "Duplicate YANG definition",
            "Duplicate {0} '{1}'. {2}",
            DiagnosticSeverity.Error
        );

        public static readonly DiagnosticDescriptor UnsupportedType = Create(
            "YANG011",
            "Unsupported YANG type or node",
            "YANG construct '{0}' is not supported by the generator. {1}",
            DiagnosticSeverity.Error
        );

        public static readonly DiagnosticDescriptor MissingRequiredStatement = Create(
            "YANG012",
            "Missing required YANG statement",
            "The '{0}' statement requires '{1}'. {2}",
            DiagnosticSeverity.Error
        );

        public static readonly DiagnosticDescriptor NamingCollision = Create(
            "YANG013",
            "Generated C# name collision",
            "{0}",
            DiagnosticSeverity.Error
        );

        public static readonly DiagnosticDescriptor LeafRefResolution = Create(
            "YANG014",
            "Unresolved YANG leafref",
            "Unable to resolve leafref path '{0}'. {1}",
            DiagnosticSeverity.Error
        );

        public static readonly DiagnosticDescriptor UnresolvedImport = Create(
            "YANG015",
            "Imported YANG module is missing",
            "Imported module '{0}' is required by '{1}' but was not provided as a .yang AdditionalFile.",
            DiagnosticSeverity.Error
        );

        public static readonly DiagnosticDescriptor UnsupportedYangVersion = Create(
            "YANG016",
            "Unsupported YANG version",
            "YANG version '{0}' is not supported. Supported versions are 1, 1.0, and 1.1.",
            DiagnosticSeverity.Error
        );

        public static readonly DiagnosticDescriptor SubmoduleError = Create(
            "YANG017",
            "Invalid YANG submodule usage",
            "{0}",
            DiagnosticSeverity.Error
        );

        public static readonly DiagnosticDescriptor DuplicateGeneratedNamespace = Create(
            "YANG018",
            "Generated C# namespace collision",
            "Modules '{0}' and '{1}' both generate namespace '{2}'. Rename a module or adjust YangRootNamespace.",
            DiagnosticSeverity.Error
        );

        public static readonly DiagnosticDescriptor InvalidIdentifier = Create(
            "YANG019",
            "Invalid YANG identifier or namespace",
            "{0}",
            DiagnosticSeverity.Error
        );

        public static readonly DiagnosticDescriptor UnresolvedIdentity = Create(
            "YANG020",
            "Unresolved YANG identity",
            "Unable to resolve YANG identity '{0}'. {1}",
            DiagnosticSeverity.Error
        );

        public static readonly DiagnosticDescriptor UnresolvedRevision = Create(
            "YANG021",
            "YANG revision is not available",
            "Requested revision '{0}' of {1} '{2}' is not available. {3}",
            DiagnosticSeverity.Error
        );

        public static Diagnostic Create(DiagnosticDescriptor descriptor, Location location, params object[] messageArgs) =>
            Diagnostic.Create(descriptor, location, messageArgs);

        private static DiagnosticDescriptor Create(string id, string title, string messageFormat, DiagnosticSeverity severity) =>
            new DiagnosticDescriptor(
                id,
                title,
                messageFormat,
                Category,
                severity,
                isEnabledByDefault: true,
                description: "See docs/yang-source-generator.md for the supported YANG subset."
            );
    }
}
