using System;
using System.Collections.Generic;
using System.Globalization;
using System.Linq;
using System.Threading;
using Microsoft.CodeAnalysis;

namespace Surfus.Shell.Yang.Generator
{
    internal sealed class YangFileText
    {
        public YangFileText(string path, string text)
        {
            Path = path;
            Text = text;
        }

        public string Path { get; }
        public string Text { get; }
    }

    internal sealed class YangModelBuilder
    {
        private readonly string _rootNamespace;
        private readonly List<Diagnostic> _diagnostics = new();
        private readonly Dictionary<string, YangInputFile> _moduleFiles = new(StringComparer.Ordinal);
        private readonly Dictionary<string, YangInputFile> _submoduleFiles = new(StringComparer.Ordinal);
        private readonly Dictionary<string, YangModule> _modules = new(StringComparer.Ordinal);
        private readonly HashSet<YangInputFile> _includedSubmodules = new();
        private readonly Dictionary<string, string> _submoduleOwners = new(StringComparer.Ordinal);
        private const int MaxDiagnostics = 1000;
        private const int MaxExpandedNodes = 50_000;
        private const int MaxGroupingDepth = 64;
        private const int MaxTypedefDepth = 64;
        private const int MaxDataNodeDepth = 128;
        private const int MaxUnionAlternatives = 128;
        private const int MaxLeafRefDepth = 32;
        private readonly HashSet<YangGrouping> _expandingGroupings = new();
        private readonly HashSet<YangGrouping> _usedGroupings = new();
        private readonly HashSet<YangSchemaNode> _leafRefResolutionStack = new();
        private CancellationToken _cancellationToken;
        private bool _diagnosticLimitReported;
        private int _expandedNodeCount;
        private bool _expansionExceeded;
        private int _typedefResolutionDepth;
        private int _dataNodeDepth;

        public YangModelBuilder(string rootNamespace)
        {
            _rootNamespace = rootNamespace;
        }

        public IReadOnlyList<YangModule> Build(
            IReadOnlyList<YangFileText> files,
            List<Diagnostic> diagnostics,
            CancellationToken cancellationToken = default
        )
        {
            _cancellationToken = cancellationToken;
            var parsed = ParseFiles(files);
            CreateModuleScopes(parsed);
            foreach (var module in _modules.Values.OrderBy(module => module.Name, StringComparer.Ordinal))
            {
                _cancellationToken.ThrowIfCancellationRequested();
                if (_expansionExceeded)
                {
                    break;
                }
                BuildModuleData(module);
            }
            ValidateUnusedGroupings();
            ResolveLeafReferences();
            ValidateGeneratedNames();
            diagnostics.AddRange(_diagnostics);
            return _modules.Values.OrderBy(module => module.Name, StringComparer.Ordinal).ToList();
        }

        private List<YangInputFile> ParseFiles(IReadOnlyList<YangFileText> files)
        {
            var parsed = new List<YangInputFile>();
            foreach (var file in files.OrderBy(file => file.Path, StringComparer.Ordinal))
            {
                _cancellationToken.ThrowIfCancellationRequested();
                var source = new YangSourceFile(file.Path, file.Text);
                var root = YangParser.Parse(source, _diagnostics, _cancellationToken);
                if (root is null)
                {
                    continue;
                }
                if (root.Keyword != "module" && root.Keyword != "submodule")
                {
                    Error(YangDiagnostics.InvalidModule, root.Location, "Expected 'module' or 'submodule' but found '{0}'.", root.Keyword);
                    continue;
                }
                var input = new YangInputFile
                {
                    Source = source,
                    Root = root,
                    IsSubmodule = root.Keyword == "submodule",
                    Name = root.Argument ?? string.Empty,
                };
                if (string.IsNullOrWhiteSpace(input.Name))
                {
                    Error(YangDiagnostics.InvalidModule, root.Location, "The {0} statement requires a name.", root.Keyword);
                    continue;
                }
                if (!ValidateIdentifier(input.Name, root, root.Keyword))
                {
                    continue;
                }

                ParseHeader(input);
                if (input.IsSubmodule)
                {
                    if (_submoduleFiles.ContainsKey(input.Name))
                    {
                        Error(
                            YangDiagnostics.DuplicateDefinition,
                            root.Location,
                            "Duplicate {0} '{1}'.",
                            "submodule",
                            input.Name,
                            "Only one AdditionalFile may declare a given submodule."
                        );
                        continue;
                    }
                    _submoduleFiles[input.Name] = input;
                }
                else
                {
                    if (_moduleFiles.ContainsKey(input.Name))
                    {
                        Error(
                            YangDiagnostics.DuplicateDefinition,
                            root.Location,
                            "Duplicate {0} '{1}'.",
                            "module",
                            input.Name,
                            "Only one AdditionalFile may declare a given module."
                        );
                        continue;
                    }
                    _moduleFiles[input.Name] = input;
                }
                parsed.Add(input);
            }
            return parsed;
        }

        private void ParseHeader(YangInputFile input)
        {
            var sawVersion = false;
            var sawNamespace = false;
            var sawPrefix = false;
            var sawBelongsTo = false;
            foreach (var child in input.Root.Children)
            {
                switch (child.Keyword)
                {
                    case "yang-version":
                        if (sawVersion)
                        {
                            Error(YangDiagnostics.InvalidModule, child.Location, "Duplicate 'yang-version' statement.");
                        }
                        sawVersion = true;
                        var version = child.Argument?.Trim();
                        if (version == "1")
                        {
                            version = "1.0";
                        }
                        if (version != "1.0" && version != "1.1")
                        {
                            Error(YangDiagnostics.UnsupportedYangVersion, child.Location, version ?? string.Empty);
                            input.YangVersion = "1.0";
                        }
                        else
                        {
                            input.YangVersion = version;
                        }
                        break;
                    case "revision":
                        var revision = child.Argument?.Trim();
                        if (string.IsNullOrWhiteSpace(revision))
                        {
                            Error(YangDiagnostics.MissingRequiredStatement, child.Location, "revision", "a date", string.Empty);
                            break;
                        }
                        if (!IsRevisionDate(revision!))
                        {
                            Error(
                                YangDiagnostics.InvalidModule,
                                child.Location,
                                "The 'revision' argument '{0}' is not a valid YYYY-MM-DD date.",
                                revision!
                            );
                            break;
                        }
                        if (input.Revision is null || string.CompareOrdinal(revision, input.Revision) > 0)
                        {
                            input.Revision = revision;
                        }
                        break;
                    case "namespace":
                        if (input.IsSubmodule)
                        {
                            Error(YangDiagnostics.InvalidModule, child.Location, "A submodule cannot declare a namespace.");
                            break;
                        }
                        if (sawNamespace)
                        {
                            Error(YangDiagnostics.InvalidModule, child.Location, "Duplicate 'namespace' statement.");
                        }
                        sawNamespace = true;
                        input.Namespace = RequireArgument(child, "namespace");
                        if (input.Namespace is not null && !Uri.TryCreate(input.Namespace, UriKind.Absolute, out _))
                        {
                            Error(
                                YangDiagnostics.InvalidIdentifier,
                                child.Location,
                                "namespace '{0}' is not an absolute URI.",
                                input.Namespace
                            );
                        }
                        break;
                    case "prefix":
                        if (input.IsSubmodule)
                        {
                            Error(YangDiagnostics.InvalidModule, child.Location, "A submodule cannot declare a module prefix.");
                            break;
                        }
                        if (sawPrefix)
                        {
                            Error(YangDiagnostics.InvalidModule, child.Location, "Duplicate 'prefix' statement.");
                        }
                        sawPrefix = true;
                        input.Prefix = RequireArgument(child, "prefix");
                        if (input.Prefix is not null)
                        {
                            ValidateIdentifier(input.Prefix, child, "prefix");
                        }
                        break;
                    case "belongs-to":
                        if (!input.IsSubmodule)
                        {
                            Error(YangDiagnostics.InvalidModule, child.Location, "A module cannot declare 'belongs-to'.");
                            break;
                        }
                        if (sawBelongsTo)
                        {
                            Error(YangDiagnostics.InvalidModule, child.Location, "Duplicate 'belongs-to' statement.");
                        }
                        sawBelongsTo = true;
                        input.BelongsToModule = child.Argument?.Trim();
                        if (string.IsNullOrWhiteSpace(input.BelongsToModule))
                        {
                            Error(YangDiagnostics.InvalidModule, child.Location, "The 'belongs-to' statement requires a module name.");
                        }
                        else
                        {
                            ValidateIdentifier(input.BelongsToModule!, child, "belongs-to");
                        }
                        var belongsPrefix = child.Child("prefix");
                        if (belongsPrefix is null)
                        {
                            Error(YangDiagnostics.MissingRequiredStatement, child.Location, "belongs-to", "prefix", string.Empty);
                        }
                        else
                        {
                            input.BelongsToPrefix = RequireArgument(belongsPrefix, "prefix");
                            if (input.BelongsToPrefix is not null)
                            {
                                ValidateIdentifier(input.BelongsToPrefix, belongsPrefix, "prefix");
                            }
                        }
                        break;
                    case "import":
                        input.ImportStatements.Add(child);
                        break;
                    case "include":
                        input.IncludeStatements.Add(child);
                        break;
                }
            }

            if (input.IsSubmodule)
            {
                if (!sawBelongsTo || string.IsNullOrWhiteSpace(input.BelongsToModule))
                {
                    Error(YangDiagnostics.InvalidModule, input.Root.Location, "A submodule must declare 'belongs-to'.");
                }
            }
            else
            {
                if (!sawNamespace || string.IsNullOrWhiteSpace(input.Namespace))
                {
                    Error(YangDiagnostics.InvalidModule, input.Root.Location, "A module must declare 'namespace'.");
                }
                if (!sawPrefix || string.IsNullOrWhiteSpace(input.Prefix))
                {
                    Error(YangDiagnostics.InvalidModule, input.Root.Location, "A module must declare 'prefix'.");
                }
            }
        }

        private string? RequireArgument(YangStatement statement, string keyword)
        {
            var value = statement.Argument?.Trim();
            if (string.IsNullOrWhiteSpace(value))
            {
                Error(YangDiagnostics.MissingRequiredStatement, statement.Location, keyword, "an argument", string.Empty);
                return null;
            }
            return value;
        }

        private void CreateModuleScopes(List<YangInputFile> parsed)
        {
            foreach (var moduleFile in _moduleFiles.Values.OrderBy(file => file.Name, StringComparer.Ordinal))
            {
                if (moduleFile.Namespace is null || moduleFile.Prefix is null)
                {
                    continue;
                }
                var module = new YangModule
                {
                    Name = moduleFile.Name,
                    YangVersion = moduleFile.YangVersion,
                    Namespace = moduleFile.Namespace,
                    Prefix = moduleFile.Prefix,
                    FilePath = moduleFile.Source.FilePath,
                    GeneratedNamespace = Naming.GetModuleNamespace(_rootNamespace, moduleFile.Name),
                };
                module.Scope = new YangScope(module);
                _modules[module.Name] = module;
                module.Units.Add(moduleFile);

                var includeStack = new HashSet<YangInputFile>();
                var visitedIncludes = new HashSet<YangInputFile>();
                CollectIncludes(module, moduleFile, includeStack, visitedIncludes);
                foreach (var unit in module.Units)
                {
                    CollectUnitImports(module, unit);
                    CollectUnitDefinitions(module, unit);
                    foreach (var child in unit.Root.Children)
                    {
                        if (child.IsExtension)
                        {
                            module.Extensions.Add(new YangExtensionInstance(child.Keyword, child.Argument));
                        }
                    }
                }
            }

            foreach (var module in _modules.Values)
            {
                var prefixModules = new Dictionary<string, string>(StringComparer.Ordinal);
                var ambiguousPrefixes = new HashSet<string>(StringComparer.Ordinal);
                module.PrefixBindings.Clear();
                if (!string.IsNullOrEmpty(module.Prefix) && !string.IsNullOrEmpty(module.Namespace))
                {
                    prefixModules[module.Prefix] = module.Name;
                }
                foreach (var unit in module.Units)
                {
                    foreach (var pair in unit.Prefixes.OrderBy(pair => pair.Key, StringComparer.Ordinal))
                    {
                        if (prefixModules.TryGetValue(pair.Key, out var existingModule))
                        {
                            if (!string.Equals(existingModule, pair.Value, StringComparison.Ordinal))
                            {
                                ambiguousPrefixes.Add(pair.Key);
                            }
                            continue;
                        }
                        prefixModules[pair.Key] = pair.Value;
                    }
                }
                if (!string.IsNullOrEmpty(module.Prefix) && !string.IsNullOrEmpty(module.Namespace))
                {
                    module.PrefixBindings.Add(new KeyValuePair<string, string>(module.Prefix, module.Namespace));
                }
                foreach (var pair in prefixModules.OrderBy(pair => pair.Key, StringComparer.Ordinal))
                {
                    if (pair.Key == module.Prefix || ambiguousPrefixes.Contains(pair.Key))
                    {
                        continue;
                    }
                    var importedNamespace = GetModuleNamespace(pair.Value);
                    if (importedNamespace is null)
                    {
                        continue;
                    }
                    module.PrefixBindings.Add(new KeyValuePair<string, string>(pair.Key, importedNamespace));
                }
            }

            foreach (var module in _modules.Values)
            {
                foreach (var typedef in module.Scope.Typedefs.Values)
                {
                    ValidateTypedefDeclaration(typedef);
                }
            }
            foreach (var module in _modules.Values.OrderBy(module => module.Name, StringComparer.Ordinal))
            {
                foreach (var typedef in module.Scope.Typedefs.Values)
                {
                    ResolveTypedef(typedef, typedef.Statement);
                }
            }

            foreach (var submoduleFile in _submoduleFiles.Values.OrderBy(file => file.Name, StringComparer.Ordinal))
            {
                if (!_includedSubmodules.Contains(submoduleFile))
                {
                    Error(
                        YangDiagnostics.SubmoduleError,
                        submoduleFile.Root.Location,
                        "Submodule '{0}' is not included by its belonging module '{1}'. Include it with an 'include' statement and provide that module as an AdditionalFile.",
                        submoduleFile.Name,
                        submoduleFile.BelongsToModule ?? "<unknown>"
                    );
                }
            }
        }

        private void CollectIncludes(YangModule module, YangInputFile unit, HashSet<YangInputFile> stack, HashSet<YangInputFile> visited)
        {
            if (stack.Contains(unit))
            {
                Error(YangDiagnostics.SubmoduleError, unit.Root.Location, "Circular include detected for submodule '{0}'.", unit.Name);
                return;
            }
            if (!visited.Add(unit))
            {
                return;
            }
            stack.Add(unit);
            try
            {
                foreach (var includeStatement in unit.IncludeStatements)
                {
                    var submoduleName = includeStatement.Argument?.Trim();
                    if (string.IsNullOrWhiteSpace(submoduleName))
                    {
                        Error(
                            YangDiagnostics.MissingRequiredStatement,
                            includeStatement.Location,
                            "include",
                            "a submodule name",
                            string.Empty
                        );
                        continue;
                    }
                    ValidateIdentifier(submoduleName!, includeStatement, "include");
                    var hasRevision = TryGetRevisionDate(includeStatement, "include", out var requestedRevision);
                    if (!_submoduleFiles.TryGetValue(submoduleName!, out var submoduleFile))
                    {
                        Error(YangDiagnostics.MissingInclude, includeStatement.Location, submoduleName!);
                        continue;
                    }
                    if (hasRevision && requestedRevision is not null && !RevisionMatches(submoduleFile, requestedRevision))
                    {
                        Error(
                            YangDiagnostics.UnresolvedRevision,
                            includeStatement.Location,
                            requestedRevision,
                            "submodule",
                            submoduleName!,
                            DescribeAvailableRevision(submoduleFile)
                        );
                        continue;
                    }
                    if (submoduleFile.BelongsToModule != module.Name)
                    {
                        Error(
                            YangDiagnostics.SubmoduleError,
                            includeStatement.Location,
                            "Submodule '{0}' belongs to module '{1}', not '{2}'.",
                            submoduleName!,
                            submoduleFile.BelongsToModule ?? "<unknown>",
                            module.Name
                        );
                        continue;
                    }
                    if (_submoduleOwners.TryGetValue(submoduleName!, out var owner) && owner != module.Name)
                    {
                        Error(
                            YangDiagnostics.SubmoduleError,
                            includeStatement.Location,
                            "Submodule '{0}' is already included by module '{1}'.",
                            submoduleName!,
                            owner
                        );
                        continue;
                    }
                    _submoduleOwners[submoduleName!] = module.Name;
                    _includedSubmodules.Add(submoduleFile);
                    if (!module.Units.Contains(submoduleFile))
                    {
                        module.Units.Add(submoduleFile);
                    }
                    CollectIncludes(module, submoduleFile, stack, visited);
                }
            }
            finally
            {
                stack.Remove(unit);
            }
        }

        private void CollectUnitImports(YangModule module, YangInputFile unit)
        {
            unit.Prefixes.Clear();
            if (unit.IsSubmodule)
            {
                if (!string.IsNullOrWhiteSpace(unit.BelongsToPrefix))
                {
                    AddUnitPrefix(unit, unit.BelongsToPrefix!, module.Name, unit.Root.Location);
                }
            }
            else
            {
                AddUnitPrefix(unit, module.Prefix, module.Name, unit.Root.Location);
            }
            foreach (var importStatement in unit.ImportStatements)
            {
                var importedName = importStatement.Argument?.Trim();
                if (string.IsNullOrWhiteSpace(importedName))
                {
                    Error(YangDiagnostics.MissingRequiredStatement, importStatement.Location, "import", "a module name", string.Empty);
                    continue;
                }
                ValidateIdentifier(importedName!, importStatement, "import");
                var prefixStatement = importStatement.Child("prefix");
                if (prefixStatement is null)
                {
                    Error(YangDiagnostics.MissingRequiredStatement, importStatement.Location, "import", "prefix", string.Empty);
                }
                else
                {
                    var prefix = prefixStatement.Argument?.Trim();
                    if (string.IsNullOrWhiteSpace(prefix))
                    {
                        Error(
                            YangDiagnostics.MissingRequiredStatement,
                            prefixStatement.Location,
                            "import prefix",
                            "a prefix name",
                            string.Empty
                        );
                    }
                    else
                    {
                        ValidateIdentifier(prefix!, prefixStatement, "prefix");
                        AddUnitPrefix(unit, prefix!, importedName!, importStatement.Location);
                    }
                }
                ValidateImportStatement(importStatement);
                var hasRevision = TryGetRevisionDate(importStatement, "import", out var requestedRevision);
                if (hasRevision && requestedRevision is not null)
                {
                    if (!_moduleFiles.TryGetValue(importedName!, out var importedFile))
                    {
                        Error(
                            YangDiagnostics.UnresolvedRevision,
                            importStatement.Location,
                            requestedRevision,
                            "module",
                            importedName!,
                            "The module was not provided as a .yang AdditionalFile."
                        );
                    }
                    else if (!RevisionMatches(importedFile, requestedRevision))
                    {
                        Error(
                            YangDiagnostics.UnresolvedRevision,
                            importStatement.Location,
                            requestedRevision,
                            "module",
                            importedName!,
                            DescribeAvailableRevision(importedFile)
                        );
                    }
                }
            }
        }

        private bool TryGetRevisionDate(YangStatement statement, string construct, out string? revisionDate)
        {
            revisionDate = null;
            YangStatement? revisionStatement = null;
            foreach (var child in statement.Children)
            {
                if (child.Keyword != "revision-date")
                {
                    continue;
                }
                if (revisionStatement is not null)
                {
                    Error(YangDiagnostics.InvalidModule, child.Location, "Duplicate 'revision-date' statement in {0}.", construct);
                    return false;
                }
                revisionStatement = child;
            }
            if (revisionStatement is null)
            {
                return true;
            }
            var value = revisionStatement.Argument?.Trim();
            if (string.IsNullOrWhiteSpace(value))
            {
                Error(YangDiagnostics.MissingRequiredStatement, revisionStatement.Location, "revision-date", "a date", string.Empty);
                return false;
            }
            if (!IsRevisionDate(value!))
            {
                Error(
                    YangDiagnostics.UnresolvedRevision,
                    revisionStatement.Location,
                    value!,
                    construct,
                    statement.Argument?.Trim() ?? string.Empty,
                    "The revision-date must use the YYYY-MM-DD format."
                );
                return false;
            }
            revisionDate = value;
            return true;
        }

        private static bool RevisionMatches(YangInputFile file, string requestedRevision) =>
            string.Equals(file.Revision, requestedRevision, StringComparison.Ordinal);

        private static string DescribeAvailableRevision(YangInputFile file) =>
            file.Revision is null
                ? "The provided file declares no revision."
                : "The provided file declares revision '" + file.Revision + "'.";

        private static bool IsRevisionDate(string value) =>
            value.Length == 10 && DateTime.TryParseExact(value, "yyyy-MM-dd", CultureInfo.InvariantCulture, DateTimeStyles.None, out _);

        private void ValidateImportStatement(YangStatement importStatement)
        {
            foreach (var child in importStatement.Children)
            {
                if (
                    child.Keyword == "prefix"
                    || child.Keyword == "revision-date"
                    || child.Keyword == "description"
                    || child.Keyword == "reference"
                )
                {
                    continue;
                }
                if (child.IsExtension)
                {
                    continue;
                }
                Error(
                    YangDiagnostics.UnsupportedStatement,
                    child.Location,
                    child.Keyword,
                    "Only prefix, revision-date, description, reference, and extensions are supported in an import statement."
                );
            }
        }

        private void AddUnitPrefix(YangInputFile unit, string prefix, string moduleName, Location location)
        {
            if (unit.Prefixes.TryGetValue(prefix, out var existing))
            {
                if (existing != moduleName)
                {
                    Error(
                        YangDiagnostics.DuplicateDefinition,
                        location,
                        "prefix",
                        prefix,
                        "Prefix '" + prefix + "' is already bound to module '" + existing + "', not '" + moduleName + "'."
                    );
                }
                return;
            }
            unit.Prefixes[prefix] = moduleName;
        }

        private void CollectUnitDefinitions(YangModule module, YangInputFile unit)
        {
            foreach (var child in unit.Root.Children)
            {
                if (child.Keyword == "typedef")
                {
                    var name = child.Argument?.Trim();
                    if (string.IsNullOrWhiteSpace(name))
                    {
                        Error(YangDiagnostics.MissingRequiredStatement, child.Location, "typedef", "a name", string.Empty);
                        continue;
                    }
                    if (!ValidateIdentifier(name!, child, "typedef"))
                    {
                        continue;
                    }
                    if (module.Scope.Typedefs.ContainsKey(name!))
                    {
                        Error(YangDiagnostics.DuplicateDefinition, child.Location, "typedef", name!, string.Empty);
                        continue;
                    }
                    module.Scope.Typedefs[name!] = new YangTypedef(name!, child, module.Scope, unit.Prefixes);
                }
                else if (child.Keyword == "grouping")
                {
                    var name = child.Argument?.Trim();
                    if (string.IsNullOrWhiteSpace(name))
                    {
                        Error(YangDiagnostics.MissingRequiredStatement, child.Location, "grouping", "a name", string.Empty);
                        continue;
                    }
                    if (!ValidateIdentifier(name!, child, "grouping"))
                    {
                        continue;
                    }
                    if (module.Scope.Groupings.ContainsKey(name!))
                    {
                        Error(YangDiagnostics.DuplicateDefinition, child.Location, "grouping", name!, string.Empty);
                        continue;
                    }
                    module.Scope.Groupings[name!] = new YangGrouping(name!, child, module.Scope, unit.Prefixes);
                }
                else if (child.Keyword == "identity")
                {
                    var name = child.Argument?.Trim();
                    if (string.IsNullOrWhiteSpace(name))
                    {
                        Error(YangDiagnostics.MissingRequiredStatement, child.Location, "identity", "a name", string.Empty);
                        continue;
                    }
                    if (!ValidateIdentifier(name!, child, "identity"))
                    {
                        continue;
                    }
                    if (!module.Scope.Identities.Add(name!))
                    {
                        Error(YangDiagnostics.DuplicateDefinition, child.Location, "identity", name!, string.Empty);
                    }
                }
            }
        }

        private bool ValidateIdentifier(string value, YangStatement statement, string construct)
        {
            if (IsValidYangIdentifier(value))
            {
                return true;
            }
            Error(
                YangDiagnostics.InvalidIdentifier,
                statement.Location,
                "the {0} name '{1}' is not a valid YANG identifier.",
                construct,
                value
            );
            return false;
        }

        private static bool IsValidYangIdentifier(string value)
        {
            if (value.Length == 0)
            {
                return false;
            }
            var first = value[0];
            if (!((first >= 'a' && first <= 'z') || (first >= 'A' && first <= 'Z') || first == '_'))
            {
                return false;
            }
            foreach (var character in value)
            {
                if (
                    !(
                        (character >= 'a' && character <= 'z')
                        || (character >= 'A' && character <= 'Z')
                        || (character >= '0' && character <= '9')
                        || character == '_'
                        || character == '-'
                        || character == '.'
                    )
                )
                {
                    return false;
                }
            }
            return true;
        }

        private void ValidateTypedefDeclaration(YangTypedef typedef)
        {
            var hasType = false;
            foreach (var child in typedef.Statement.Children)
            {
                switch (child.Keyword)
                {
                    case "type":
                        hasType = true;
                        break;
                    case "default":
                    case "units":
                    case "status":
                    case "description":
                    case "reference":
                        break;
                    case "if-feature":
                        Error(
                            YangDiagnostics.UnsupportedStatement,
                            child.Location,
                            "if-feature",
                            "Conditional typedefs are not supported."
                        );
                        break;
                    default:
                        if (child.IsExtension)
                        {
                            break;
                        }
                        Error(
                            YangDiagnostics.UnsupportedStatement,
                            child.Location,
                            child.Keyword,
                            "Unsupported statement in a typedef declaration."
                        );
                        break;
                }
            }
            if (!hasType)
            {
                Error(YangDiagnostics.MissingRequiredStatement, typedef.Statement.Location, "typedef", "type", string.Empty);
            }
        }

        private void BuildModuleData(YangModule module)
        {
            foreach (var unit in module.Units)
            {
                _cancellationToken.ThrowIfCancellationRequested();
                if (_expansionExceeded)
                {
                    return;
                }
                foreach (var statement in unit.Root.Children)
                {
                    _cancellationToken.ThrowIfCancellationRequested();
                    if (_expansionExceeded)
                    {
                        return;
                    }
                    switch (statement.Keyword)
                    {
                        case "yang-version":
                        case "namespace":
                        case "prefix":
                        case "belongs-to":
                        case "import":
                        case "include":
                        case "organization":
                        case "contact":
                        case "description":
                        case "reference":
                        case "revision":
                        case "typedef":
                        case "grouping":
                        case "extension":
                        case "feature":
                        case "identity":
                            continue;
                        case "augment":
                        case "deviation":
                            Error(
                                YangDiagnostics.UnsupportedStatement,
                                statement.Location,
                                statement.Keyword,
                                "Schema augmentations and deviations are not supported by the generator."
                            );
                            continue;
                        case "container":
                        case "list":
                        case "leaf":
                        case "leaf-list":
                        case "choice":
                        case "uses":
                        {
                            var context = new ChildrenContext
                            {
                                TargetModule = module,
                                LexicalScope = module.Scope,
                                Prefixes = unit.Prefixes,
                                Parent = null,
                                Children = module.DataNodes,
                                Operations = null,
                                InheritedConfig = true,
                            };
                            ProcessDataStatement(statement, context);
                            continue;
                        }
                        case "rpc":
                        case "notification":
                        {
                            var kind = statement.Keyword == "rpc" ? YangOperationKind.Rpc : YangOperationKind.Notification;
                            var operation = BuildOperation(statement, kind, parent: null, module.Scope, unit.Prefixes, module);
                            if (operation is not null)
                            {
                                module.Operations.Add(operation);
                            }
                            continue;
                        }
                        case "action":
                            Error(
                                YangDiagnostics.UnsupportedStatement,
                                statement.Location,
                                "action",
                                "Actions are supported only inside containers and lists."
                            );
                            continue;
                        case "anyxml":
                        case "anydata":
                            Error(
                                YangDiagnostics.UnsupportedType,
                                statement.Location,
                                statement.Keyword,
                                "Consider representing arbitrary XML with a separate XElement model."
                            );
                            continue;
                        default:
                            if (statement.IsExtension)
                            {
                                continue;
                            }
                            Error(
                                YangDiagnostics.UnsupportedStatement,
                                statement.Location,
                                statement.Keyword,
                                "Unsupported top-level statement."
                            );
                            continue;
                    }
                }
            }
            ResolveListKeys(module.DataNodes);
            foreach (var operation in module.Operations)
            {
                ResolveListKeys(operation.InputChildren);
                ResolveListKeys(operation.OutputChildren);
            }
        }

        private void ResolveListKeys(List<YangSchemaNode> nodes)
        {
            foreach (var node in nodes)
            {
                if (node.Kind == YangNodeKind.List)
                {
                    ApplyListKeys(node);
                }
                ResolveListKeys(node.Children);
                foreach (var operation in node.Operations)
                {
                    ResolveListKeys(operation.InputChildren);
                    ResolveListKeys(operation.OutputChildren);
                }
            }
        }

        private void ApplyListKeys(YangSchemaNode list)
        {
            if (list.KeyStatement is not null)
            {
                var seen = new HashSet<string>(StringComparer.Ordinal);
                foreach (
                    var keyIdentifier in list.KeyStatement.Split(new[] { ' ', '\t', '\r', '\n' }, StringSplitOptions.RemoveEmptyEntries)
                )
                {
                    if (!TryParseKeyIdentifier(keyIdentifier, out var prefix, out var keyName, out var keyError))
                    {
                        Error(
                            YangDiagnostics.InvalidKey,
                            list.KeyLocation,
                            "List '{0}' key '{1}' is invalid. {2}",
                            list.Name,
                            keyIdentifier,
                            keyError
                        );
                        continue;
                    }
                    string? expectedModule = null;
                    if (prefix is not null)
                    {
                        if (list.KeyPrefixes is null || !list.KeyPrefixes.TryGetValue(prefix, out expectedModule))
                        {
                            Error(
                                YangDiagnostics.InvalidKey,
                                list.KeyLocation,
                                "List '{0}' key '{1}' uses undeclared prefix '{2}'.",
                                list.Name,
                                keyIdentifier,
                                prefix
                            );
                            continue;
                        }
                    }
                    YangSchemaNode? keyNode = null;
                    foreach (var child in list.Children)
                    {
                        if (
                            child.Kind == YangNodeKind.Leaf
                            && child.Name == keyName
                            && (expectedModule is null || child.TargetModule.Name == expectedModule)
                        )
                        {
                            keyNode = child;
                            break;
                        }
                    }
                    if (keyNode is null)
                    {
                        Error(
                            YangDiagnostics.InvalidKey,
                            list.KeyLocation,
                            "List '{0}' key '{1}' must reference a direct child leaf.",
                            list.Name,
                            keyIdentifier
                        );
                        continue;
                    }
                    if (!seen.Add(keyNode.Name))
                    {
                        Error(
                            YangDiagnostics.InvalidKey,
                            list.KeyLocation,
                            "List '{0}' declares key '{1}' more than once.",
                            list.Name,
                            keyIdentifier
                        );
                        continue;
                    }
                    if (keyNode.Choice is not null)
                    {
                        Error(
                            YangDiagnostics.InvalidKey,
                            list.KeyLocation,
                            "List '{0}' key '{1}' cannot be a choice case node.",
                            list.Name,
                            keyIdentifier
                        );
                        continue;
                    }
                    if (list.Config && !keyNode.Config)
                    {
                        Error(
                            YangDiagnostics.InvalidKey,
                            list.KeyLocation,
                            "List '{0}' key '{1}' must be configuration data because the list is configuration data.",
                            list.Name,
                            keyIdentifier
                        );
                        continue;
                    }
                    keyNode.Mandatory = true;
                    keyNode.Default = null;
                    list.Keys.Add(keyNode.Name);
                }
            }
            else if (list.Config)
            {
                Error(
                    YangDiagnostics.InvalidKey,
                    list.Location,
                    "List '{0}' has config true and must declare a 'key' statement. Keyless lists are supported only when config is false.",
                    list.Name
                );
            }
        }

        private static bool TryParseKeyIdentifier(string identifier, out string? prefix, out string name, out string error)
        {
            prefix = null;
            name = identifier;
            error = string.Empty;
            var colon = identifier.IndexOf(':');
            if (colon >= 0)
            {
                if (identifier.IndexOf(':', colon + 1) >= 0)
                {
                    error = "A key identifier can contain at most one ':' prefix separator.";
                    return false;
                }
                prefix = identifier.Substring(0, colon);
                name = identifier.Substring(colon + 1);
                if (!IsValidYangIdentifier(prefix))
                {
                    error = "The key prefix '" + prefix + "' is not a valid YANG identifier.";
                    return false;
                }
            }
            if (!IsValidYangIdentifier(name))
            {
                error = "The key name '" + name + "' is not a valid YANG identifier.";
                return false;
            }
            return true;
        }

        private sealed class ChildrenContext
        {
            public YangModule TargetModule { get; set; } = null!;
            public YangScope LexicalScope { get; set; } = null!;
            public Dictionary<string, string> Prefixes { get; set; } = null!;
            public YangSchemaNode? Parent { get; set; }
            public List<YangSchemaNode> Children { get; set; } = null!;
            public List<YangOperationModel>? Operations { get; set; }
            public bool InheritedConfig { get; set; }
            public bool IgnoreConfig { get; set; }
            public string? Choice { get; set; }
            public string? Case { get; set; }
            public bool ChoiceMandatory { get; set; }
            public string? ChoiceDefault { get; set; }
        }

        private void ProcessDataStatement(YangStatement statement, ChildrenContext context)
        {
            _cancellationToken.ThrowIfCancellationRequested();
            if (_expansionExceeded)
            {
                return;
            }
            switch (statement.Keyword)
            {
                case "container":
                case "list":
                case "leaf":
                case "leaf-list":
                {
                    var node = BuildDataNode(statement, context);
                    if (node is not null)
                    {
                        context.Children.Add(node);
                    }
                    return;
                }
                case "choice":
                    ProcessChoice(statement, context);
                    return;
                case "uses":
                    ExpandUses(statement, context);
                    return;
                case "action":
                case "notification":
                    if (context.Parent is null || context.Operations is null)
                    {
                        Error(
                            YangDiagnostics.UnsupportedStatement,
                            statement.Location,
                            statement.Keyword,
                            "Actions and nested notifications are supported only inside containers and lists."
                        );
                        return;
                    }
                    var kind = statement.Keyword == "action" ? YangOperationKind.Action : YangOperationKind.Notification;
                    var operation = BuildOperation(
                        statement,
                        kind,
                        context.Parent,
                        context.LexicalScope,
                        context.Prefixes,
                        context.TargetModule
                    );
                    if (operation is not null)
                    {
                        context.Operations.Add(operation);
                    }
                    return;
                case "typedef":
                case "grouping":
                    Error(
                        YangDiagnostics.UnsupportedStatement,
                        statement.Location,
                        statement.Keyword,
                        "Nested typedef and grouping declarations are not supported; declare them at module level."
                    );
                    return;
                case "augment":
                case "deviation":
                case "refine":
                case "anyxml":
                case "anydata":
                    Error(
                        statement.Keyword == "anyxml" || statement.Keyword == "anydata"
                            ? YangDiagnostics.UnsupportedType
                            : YangDiagnostics.UnsupportedStatement,
                        statement.Location,
                        statement.Keyword,
                        "This construct is not supported by the generator."
                    );
                    return;
                case "config":
                    if (context.IgnoreConfig)
                    {
                        return;
                    }
                    Error(YangDiagnostics.UnsupportedStatement, statement.Location, "config", "Unsupported statement in a data node body.");
                    return;
                case "status":
                case "description":
                case "reference":
                case "when":
                case "if-feature":
                    // Metadata appears on grouping declarations, not as data nodes.
                    if (statement.Keyword == "if-feature")
                    {
                        Error(
                            YangDiagnostics.UnsupportedStatement,
                            statement.Location,
                            "if-feature",
                            "Conditional schema nodes are not supported."
                        );
                    }
                    return;
                default:
                    if (statement.IsExtension)
                    {
                        return;
                    }
                    Error(
                        YangDiagnostics.UnsupportedStatement,
                        statement.Location,
                        statement.Keyword,
                        "Unsupported statement in a data node body."
                    );
                    return;
            }
        }

        private void ExpandUses(YangStatement statement, ChildrenContext context)
        {
            _cancellationToken.ThrowIfCancellationRequested();
            if (_expansionExceeded)
            {
                return;
            }
            if (!ChargeExpansionWork(statement.Location))
            {
                return;
            }
            foreach (var child in statement.Children)
            {
                if (child.IsExtension)
                {
                    continue;
                }
                switch (child.Keyword)
                {
                    case "refine":
                    case "augment":
                    case "if-feature":
                        Error(
                            YangDiagnostics.UnsupportedStatement,
                            child.Location,
                            child.Keyword,
                            "Uses refinements, augmentations, and feature guards are not supported."
                        );
                        break;
                    case "when":
                        Error(YangDiagnostics.UnsupportedConstraint, child.Location, "when");
                        break;
                    case "status":
                    case "description":
                    case "reference":
                        break;
                    default:
                        Error(
                            YangDiagnostics.UnsupportedStatement,
                            child.Location,
                            child.Keyword,
                            "Unsupported statement in a uses statement."
                        );
                        break;
                }
            }

            var groupingName = statement.Argument?.Trim();
            if (string.IsNullOrWhiteSpace(groupingName))
            {
                Error(YangDiagnostics.MissingRequiredStatement, statement.Location, "uses", "a grouping name", string.Empty);
                return;
            }
            var grouping = ResolveGrouping(groupingName!, context.LexicalScope, context.Prefixes, statement.Location);
            if (grouping is null)
            {
                return;
            }
            _usedGroupings.Add(grouping);
            if (!_expandingGroupings.Add(grouping))
            {
                Error(YangDiagnostics.UnresolvedGrouping, statement.Location, groupingName!, "Circular grouping expansion detected.");
                return;
            }
            if (_expandingGroupings.Count > MaxGroupingDepth)
            {
                Error(
                    YangDiagnostics.UnresolvedGrouping,
                    statement.Location,
                    groupingName!,
                    "Grouping expansion depth exceeds the maximum of " + MaxGroupingDepth.ToString(CultureInfo.InvariantCulture) + "."
                );
                _expandingGroupings.Remove(grouping);
                return;
            }
            try
            {
                var body = new List<YangStatement>();
                foreach (var child in grouping.Statement.Children)
                {
                    if (!ChargeExpansionWork(child.Location))
                    {
                        return;
                    }
                    if (child.IsExtension)
                    {
                        continue;
                    }
                    switch (child.Keyword)
                    {
                        case "status":
                        case "description":
                        case "reference":
                            continue;
                        case "if-feature":
                            Error(
                                YangDiagnostics.UnsupportedStatement,
                                child.Location,
                                "if-feature",
                                "Conditional grouping declarations are not supported."
                            );
                            continue;
                        case "when":
                            Error(YangDiagnostics.UnsupportedConstraint, child.Location, "when");
                            continue;
                        case "typedef":
                        case "grouping":
                            Error(
                                YangDiagnostics.UnsupportedStatement,
                                child.Location,
                                child.Keyword,
                                "Nested typedef and grouping declarations are not supported; declare them at module level."
                            );
                            continue;
                        default:
                            body.Add(child);
                            break;
                    }
                }
                var expandedContext = new ChildrenContext
                {
                    TargetModule = context.TargetModule,
                    LexicalScope = grouping.Scope,
                    Prefixes = grouping.Prefixes,
                    Parent = context.Parent,
                    Children = context.Children,
                    Operations = context.Operations,
                    InheritedConfig = context.InheritedConfig,
                    IgnoreConfig = context.IgnoreConfig,
                    Choice = context.Choice,
                    Case = context.Case,
                    ChoiceMandatory = context.ChoiceMandatory,
                    ChoiceDefault = context.ChoiceDefault,
                };
                foreach (var child in body)
                {
                    ProcessDataStatement(child, expandedContext);
                }
            }
            finally
            {
                _expandingGroupings.Remove(grouping);
            }
        }

        private YangGrouping? ResolveGrouping(string reference, YangScope scope, Dictionary<string, string> prefixes, Location location)
        {
            var colon = reference.IndexOf(':');
            if (colon >= 0)
            {
                var prefix = reference.Substring(0, colon);
                var name = reference.Substring(colon + 1);
                var moduleName = ResolvePrefix(prefix, prefixes, location);
                if (moduleName is null)
                {
                    return null;
                }
                if (!_modules.TryGetValue(moduleName, out var importedModule))
                {
                    Error(YangDiagnostics.UnresolvedImport, location, moduleName, reference);
                    return null;
                }
                if (!importedModule.Scope.Groupings.TryGetValue(name, out var grouping))
                {
                    Error(YangDiagnostics.UnresolvedGrouping, location, reference, "The name was not found in the imported module.");
                    return null;
                }
                return grouping;
            }
            if (!scope.Groupings.TryGetValue(reference, out var localGrouping))
            {
                Error(YangDiagnostics.UnresolvedGrouping, location, reference, "The name was not found in this module or its submodules.");
                return null;
            }
            return localGrouping;
        }

        private void ProcessChoice(YangStatement statement, ChildrenContext context)
        {
            if (context.Choice is not null)
            {
                Error(YangDiagnostics.UnsupportedStatement, statement.Location, "choice", "Nested choices are not supported.");
                return;
            }
            var choiceName = statement.Argument?.Trim();
            if (string.IsNullOrWhiteSpace(choiceName))
            {
                Error(YangDiagnostics.MissingRequiredStatement, statement.Location, "choice", "a name", string.Empty);
                return;
            }
            if (!ValidateIdentifier(choiceName!, statement, "choice"))
            {
                return;
            }

            var choiceConfig = context.InheritedConfig;
            var choiceMandatory = false;
            string? choiceDefault = null;
            var caseStatements = new List<YangStatement>();
            foreach (var child in statement.Children)
            {
                if (child.IsExtension)
                {
                    continue;
                }
                switch (child.Keyword)
                {
                    case "config":
                    {
                        if (context.IgnoreConfig)
                        {
                            break;
                        }
                        var parsed = ParseBoolean(child, "config");
                        if (parsed.HasValue)
                        {
                            if (!context.InheritedConfig && parsed.Value)
                            {
                                Error(
                                    YangDiagnostics.InvalidModule,
                                    child.Location,
                                    "A choice cannot set config true when its parent has config false."
                                );
                            }
                            else
                            {
                                choiceConfig = parsed.Value;
                            }
                        }
                        break;
                    }
                    case "mandatory":
                    {
                        var parsed = ParseBoolean(child, "mandatory");
                        if (parsed.HasValue)
                        {
                            choiceMandatory = parsed.Value;
                        }
                        break;
                    }
                    case "default":
                        choiceDefault = child.Argument;
                        break;
                    case "status":
                    case "description":
                    case "reference":
                        break;
                    case "must":
                    case "when":
                        Error(YangDiagnostics.UnsupportedConstraint, child.Location, child.Keyword);
                        break;
                    case "if-feature":
                        Error(
                            YangDiagnostics.UnsupportedStatement,
                            child.Location,
                            "if-feature",
                            "Conditional schema nodes are not supported."
                        );
                        break;
                    case "case":
                    case "container":
                    case "list":
                    case "leaf":
                    case "leaf-list":
                        caseStatements.Add(child);
                        break;
                    case "uses":
                        Error(
                            YangDiagnostics.UnsupportedStatement,
                            child.Location,
                            "uses",
                            "A uses statement inside a choice must be wrapped in a case statement."
                        );
                        break;
                    case "choice":
                        Error(YangDiagnostics.UnsupportedStatement, child.Location, "choice", "Nested choices are not supported.");
                        break;
                    default:
                        Error(YangDiagnostics.UnsupportedStatement, child.Location, child.Keyword, "Unsupported statement in a choice.");
                        break;
                }
            }

            foreach (var caseStatement in caseStatements)
            {
                if (caseStatement.Keyword == "case")
                {
                    var caseName = caseStatement.Argument?.Trim();
                    if (string.IsNullOrWhiteSpace(caseName))
                    {
                        Error(YangDiagnostics.MissingRequiredStatement, caseStatement.Location, "case", "a name", string.Empty);
                        continue;
                    }
                    if (!ValidateIdentifier(caseName!, caseStatement, "case"))
                    {
                        continue;
                    }
                    var caseContext = new ChildrenContext
                    {
                        TargetModule = context.TargetModule,
                        LexicalScope = context.LexicalScope,
                        Prefixes = context.Prefixes,
                        Parent = context.Parent,
                        Children = context.Children,
                        Operations = context.Operations,
                        InheritedConfig = choiceConfig,
                        IgnoreConfig = context.IgnoreConfig,
                        Choice = choiceName,
                        Case = caseName,
                        ChoiceMandatory = choiceMandatory,
                        ChoiceDefault = choiceDefault,
                    };
                    foreach (var child in caseStatement.Children)
                    {
                        if (child.IsExtension)
                        {
                            continue;
                        }
                        switch (child.Keyword)
                        {
                            case "status":
                            case "description":
                            case "reference":
                                break;
                            case "when":
                            case "must":
                                Error(YangDiagnostics.UnsupportedConstraint, child.Location, child.Keyword);
                                break;
                            case "if-feature":
                                Error(
                                    YangDiagnostics.UnsupportedStatement,
                                    child.Location,
                                    "if-feature",
                                    "Conditional schema nodes are not supported."
                                );
                                break;
                            case "container":
                            case "list":
                            case "leaf":
                            case "leaf-list":
                            case "uses":
                                ProcessDataStatement(child, caseContext);
                                break;
                            case "choice":
                                Error(YangDiagnostics.UnsupportedStatement, child.Location, "choice", "Nested choices are not supported.");
                                break;
                            default:
                                Error(
                                    YangDiagnostics.UnsupportedStatement,
                                    child.Location,
                                    child.Keyword,
                                    "Unsupported statement in a case."
                                );
                                break;
                        }
                    }
                }
                else
                {
                    var shorthandCase = caseStatement.Argument?.Trim() ?? string.Empty;
                    var caseContext = new ChildrenContext
                    {
                        TargetModule = context.TargetModule,
                        LexicalScope = context.LexicalScope,
                        Prefixes = context.Prefixes,
                        Parent = context.Parent,
                        Children = context.Children,
                        Operations = context.Operations,
                        InheritedConfig = choiceConfig,
                        IgnoreConfig = context.IgnoreConfig,
                        Choice = choiceName,
                        Case = shorthandCase,
                        ChoiceMandatory = choiceMandatory,
                        ChoiceDefault = choiceDefault,
                    };
                    ProcessDataStatement(caseStatement, caseContext);
                }
            }
        }

        private YangSchemaNode? BuildDataNode(YangStatement statement, ChildrenContext context)
        {
            _cancellationToken.ThrowIfCancellationRequested();
            if (_expansionExceeded)
            {
                return null;
            }
            var name = statement.Argument?.Trim();
            if (string.IsNullOrWhiteSpace(name))
            {
                Error(YangDiagnostics.MissingRequiredStatement, statement.Location, statement.Keyword, "a name", string.Empty);
                return null;
            }
            if (!ValidateIdentifier(name!, statement, statement.Keyword))
            {
                return null;
            }
            if (_dataNodeDepth >= MaxDataNodeDepth)
            {
                Error(
                    YangDiagnostics.UnsupportedStatement,
                    statement.Location,
                    statement.Keyword,
                    "Data node nesting exceeds the maximum depth of " + MaxDataNodeDepth.ToString(CultureInfo.InvariantCulture) + "."
                );
                return null;
            }
            if (!ChargeExpansionWork(statement.Location))
            {
                return null;
            }
            _dataNodeDepth++;
            try
            {
                return BuildDataNodeCore(statement, name!, context);
            }
            finally
            {
                _dataNodeDepth--;
            }
        }

        private bool ChargeExpansionWork(Location location)
        {
            _expandedNodeCount++;
            if (_expandedNodeCount > MaxExpandedNodes)
            {
                ReportExpansionLimit(location);
                return false;
            }
            return true;
        }

        private void PopulateNodePrefixBindings(YangSchemaNode node, Dictionary<string, string> prefixes)
        {
            node.PrefixBindings.Clear();
            var usedPrefixes = new HashSet<string>(StringComparer.Ordinal);
            var mappedNamespaces = new HashSet<string>(StringComparer.Ordinal);
            foreach (var pair in prefixes.OrderBy(pair => pair.Key, StringComparer.Ordinal))
            {
                var importedNamespace = GetModuleNamespace(pair.Value);
                if (importedNamespace is null || IsReservedXmlPrefix(pair.Key) || !usedPrefixes.Add(pair.Key))
                {
                    continue;
                }
                node.PrefixBindings.Add(new KeyValuePair<string, string>(pair.Key, importedNamespace));
                mappedNamespaces.Add(importedNamespace);
            }
            if (
                node.TargetModule is not null
                && !string.IsNullOrEmpty(node.TargetModule.Namespace)
                && !mappedNamespaces.Contains(node.TargetModule.Namespace)
            )
            {
                var candidate = node.TargetModule.Prefix;
                if (string.IsNullOrEmpty(candidate) || IsReservedXmlPrefix(candidate) || !usedPrefixes.Add(candidate))
                {
                    candidate = node.TargetModule.Name;
                    if (string.IsNullOrEmpty(candidate) || IsReservedXmlPrefix(candidate) || !usedPrefixes.Add(candidate))
                    {
                        var suffix = 1;
                        do
                        {
                            candidate = "p" + suffix.ToString(CultureInfo.InvariantCulture);
                            suffix++;
                        } while (!usedPrefixes.Add(candidate));
                    }
                }
                node.PrefixBindings.Add(new KeyValuePair<string, string>(candidate, node.TargetModule.Namespace));
            }
        }

        private string? GetModuleNamespace(string moduleName)
        {
            return _modules.TryGetValue(moduleName, out var module) ? module.Namespace : null;
        }

        private static bool IsReservedXmlPrefix(string prefix)
        {
            return string.Equals(prefix, "xml", StringComparison.OrdinalIgnoreCase)
                || string.Equals(prefix, "xmlns", StringComparison.OrdinalIgnoreCase);
        }

        private void ReportExpansionLimit(Location location)
        {
            if (_expansionExceeded)
            {
                return;
            }
            _expansionExceeded = true;
            Error(
                YangDiagnostics.UnsupportedStatement,
                location,
                "schema",
                "Expanded schema size exceeds the maximum of " + MaxExpandedNodes.ToString(CultureInfo.InvariantCulture) + " nodes."
            );
        }

        private YangSchemaNode? BuildDataNodeCore(YangStatement statement, string name, ChildrenContext context)
        {
            YangNodeKind kind;
            switch (statement.Keyword)
            {
                case "container":
                    kind = YangNodeKind.Container;
                    break;
                case "list":
                    kind = YangNodeKind.List;
                    break;
                case "leaf":
                    kind = YangNodeKind.Leaf;
                    break;
                case "leaf-list":
                    kind = YangNodeKind.LeafList;
                    break;
                default:
                    return null;
            }

            var node = new YangSchemaNode
            {
                Name = name!,
                CSharpName = Naming.ToPropertyName(name!),
                Kind = kind,
                TargetModule = context.TargetModule,
                Parent = context.Parent,
                Config = context.InheritedConfig,
                Choice = context.Choice,
                Case = context.Case,
                ChoiceMandatory = context.ChoiceMandatory,
                ChoiceDefault = context.ChoiceDefault,
                Location = statement.Location,
            };
            PopulateNodePrefixBindings(node, context.Prefixes);

            var childStatements = new List<YangStatement>();
            foreach (var child in statement.Children)
            {
                if (child.IsExtension)
                {
                    node.Extensions.Add(new YangExtensionInstance(child.Keyword, child.Argument));
                    continue;
                }
                switch (child.Keyword)
                {
                    case "config":
                    {
                        if (context.IgnoreConfig)
                        {
                            break;
                        }
                        var parsed = ParseBoolean(child, "config");
                        if (parsed.HasValue)
                        {
                            if (!context.InheritedConfig && parsed.Value)
                            {
                                Error(
                                    YangDiagnostics.InvalidModule,
                                    child.Location,
                                    "Node '{0}' cannot set config true when its parent has config false.",
                                    node.Name
                                );
                            }
                            else
                            {
                                node.Config = parsed.Value;
                            }
                        }
                        break;
                    }
                    case "status":
                        node.Status = ParseStatus(child);
                        break;
                    case "description":
                        node.Description = child.Argument;
                        break;
                    case "reference":
                        node.Reference = child.Argument;
                        break;
                    case "must":
                    case "when":
                        Error(YangDiagnostics.UnsupportedConstraint, child.Location, child.Keyword);
                        break;
                    case "if-feature":
                        Error(
                            YangDiagnostics.UnsupportedStatement,
                            child.Location,
                            "if-feature",
                            "Conditional schema nodes are not supported."
                        );
                        break;
                    case "presence":
                        if (kind != YangNodeKind.Container)
                        {
                            Error(
                                YangDiagnostics.UnsupportedStatement,
                                child.Location,
                                "presence",
                                "Presence is valid only on containers."
                            );
                        }
                        else
                        {
                            node.Presence = true;
                        }
                        break;
                    case "key":
                        if (kind != YangNodeKind.List)
                        {
                            Error(YangDiagnostics.UnsupportedStatement, child.Location, "key", "Key is valid only on lists.");
                        }
                        else if (node.KeyStatement is not null)
                        {
                            Error(YangDiagnostics.DuplicateDefinition, child.Location, "key", node.Name, string.Empty);
                        }
                        else
                        {
                            var keyArgument = child.Argument?.Trim();
                            if (string.IsNullOrWhiteSpace(keyArgument))
                            {
                                Error(
                                    YangDiagnostics.MissingRequiredStatement,
                                    child.Location,
                                    "key",
                                    "a space-separated leaf name list",
                                    string.Empty
                                );
                            }
                            else
                            {
                                node.KeyStatement = keyArgument;
                                node.KeyPrefixes = context.Prefixes;
                                node.KeyLocation = child.Location;
                            }
                        }
                        break;
                    case "mandatory":
                        if (kind == YangNodeKind.Leaf)
                        {
                            var parsed = ParseBoolean(child, "mandatory");
                            if (parsed.HasValue)
                            {
                                node.Mandatory = parsed.Value;
                            }
                        }
                        else
                        {
                            Error(
                                YangDiagnostics.UnsupportedStatement,
                                child.Location,
                                "mandatory",
                                "The mandatory statement is valid only on leaves and choices."
                            );
                        }
                        break;
                    case "default":
                        if (kind == YangNodeKind.Leaf || kind == YangNodeKind.LeafList)
                        {
                            if (node.Default is not null)
                            {
                                Error(
                                    YangDiagnostics.UnsupportedStatement,
                                    child.Location,
                                    "default",
                                    kind == YangNodeKind.LeafList
                                        ? "Multiple default statements on a leaf-list are not supported."
                                        : "Duplicate default statements are not supported."
                                );
                            }
                            else
                            {
                                node.Default = child.Argument;
                            }
                        }
                        else
                        {
                            Error(
                                YangDiagnostics.UnsupportedStatement,
                                child.Location,
                                "default",
                                "Default is not supported on this node kind."
                            );
                        }
                        break;
                    case "units":
                        if (kind == YangNodeKind.Leaf || kind == YangNodeKind.LeafList)
                        {
                            node.Units = child.Argument;
                        }
                        else
                        {
                            Error(
                                YangDiagnostics.UnsupportedStatement,
                                child.Location,
                                "units",
                                "Units is valid only on leaves and leaf-lists."
                            );
                        }
                        break;
                    case "type":
                        if (kind == YangNodeKind.Leaf || kind == YangNodeKind.LeafList)
                        {
                            childStatements.Add(child);
                        }
                        else
                        {
                            Error(
                                YangDiagnostics.UnsupportedStatement,
                                child.Location,
                                "type",
                                "Type is valid only on leaves and leaf-lists."
                            );
                        }
                        break;
                    case "min-elements":
                    case "max-elements":
                    case "ordered-by":
                    case "unique":
                        if (kind == YangNodeKind.List || kind == YangNodeKind.LeafList)
                        {
                            Error(YangDiagnostics.UnsupportedConstraint, child.Location, child.Keyword);
                        }
                        else
                        {
                            Error(
                                YangDiagnostics.UnsupportedStatement,
                                child.Location,
                                child.Keyword,
                                "Unsupported statement for this node kind."
                            );
                        }
                        break;
                    case "typedef":
                    case "grouping":
                        Error(
                            YangDiagnostics.UnsupportedStatement,
                            child.Location,
                            child.Keyword,
                            "Nested typedef and grouping declarations are not supported; declare them at module level."
                        );
                        break;
                    case "container":
                    case "list":
                    case "leaf":
                    case "leaf-list":
                    case "choice":
                    case "uses":
                    case "action":
                    case "notification":
                        if (kind == YangNodeKind.Container || kind == YangNodeKind.List)
                        {
                            childStatements.Add(child);
                        }
                        else
                        {
                            Error(
                                YangDiagnostics.UnsupportedStatement,
                                child.Location,
                                child.Keyword,
                                "Data nodes are not valid inside a leaf or leaf-list."
                            );
                        }
                        break;
                    case "case":
                        Error(
                            YangDiagnostics.UnsupportedStatement,
                            child.Location,
                            "case",
                            "Case statements are valid only inside choices."
                        );
                        break;
                    case "rpc":
                        Error(
                            YangDiagnostics.UnsupportedStatement,
                            child.Location,
                            "rpc",
                            "RPC statements must be declared at module top level."
                        );
                        break;
                    case "augment":
                    case "deviation":
                    case "refine":
                        Error(
                            YangDiagnostics.UnsupportedStatement,
                            child.Location,
                            child.Keyword,
                            "Schema augmentations, deviations, and refinements are not supported."
                        );
                        break;
                    case "anyxml":
                    case "anydata":
                        Error(
                            YangDiagnostics.UnsupportedType,
                            child.Location,
                            child.Keyword,
                            "Consider representing arbitrary XML with a separate XElement model."
                        );
                        break;
                    default:
                        Error(
                            YangDiagnostics.UnsupportedStatement,
                            child.Location,
                            child.Keyword,
                            "Unsupported statement in a data node declaration."
                        );
                        break;
                }
            }

            if (kind == YangNodeKind.Leaf || kind == YangNodeKind.LeafList)
            {
                var typeStatements = childStatements;
                if (typeStatements.Count == 0)
                {
                    Error(
                        YangDiagnostics.MissingRequiredStatement,
                        statement.Location,
                        kind == YangNodeKind.Leaf ? "leaf" : "leaf-list",
                        "type",
                        string.Empty
                    );
                    node.Type = CreateFallbackStringType("string");
                }
                else
                {
                    if (typeStatements.Count > 1)
                    {
                        Error(
                            YangDiagnostics.DuplicateDefinition,
                            typeStatements[1].Location,
                            "type",
                            node.Name,
                            "Only the first type statement is used."
                        );
                    }
                    node.Type = ParseType(
                        typeStatements[0],
                        context.LexicalScope,
                        context.Prefixes,
                        node.CSharpName,
                        moduleLevel: false,
                        targetModule: context.TargetModule
                    );
                }
                if (node.Type is not null)
                {
                    if (node.Type.IsLeafRefPending)
                    {
                        node.LeafRefPath = node.Type.LeafRefPath;
                        node.LeafRefPrefixes = node.Type.LeafRefPrefixes;
                        node.LeafRefLocation = typeStatements.Count > 0 ? typeStatements[0].Location : statement.Location;
                    }
                    node.IdentityBase = node.Type.IdentityBase;
                    foreach (var extension in node.Type.Extensions)
                    {
                        node.Extensions.Add(extension);
                    }
                    if (node.Mandatory && node.Default is not null)
                    {
                        Error(
                            YangDiagnostics.MissingRequiredStatement,
                            statement.Location,
                            "mandatory",
                            "no default",
                            "A mandatory leaf cannot declare a default value."
                        );
                    }
                    else if (node.Default is null && !node.Mandatory)
                    {
                        node.Default = node.Type.Default;
                    }
                    if (kind == YangNodeKind.LeafList && node.Type.ValueKind == YangValueKind.Empty)
                    {
                        Error(YangDiagnostics.UnsupportedType, statement.Location, "empty", "Leaf-lists of type empty are not supported.");
                    }
                }
            }
            else
            {
                var childContext = new ChildrenContext
                {
                    TargetModule = context.TargetModule,
                    LexicalScope = context.LexicalScope,
                    Prefixes = context.Prefixes,
                    Parent = node,
                    Children = node.Children,
                    Operations = node.Operations,
                    InheritedConfig = node.Config,
                    IgnoreConfig = context.IgnoreConfig,
                };
                foreach (var childStatement in childStatements)
                {
                    ProcessDataStatement(childStatement, childContext);
                }
            }
            return node;
        }

        private static YangTypeInfo CreateFallbackStringType(string typeName)
        {
            return new YangTypeInfo
            {
                ValueKind = YangValueKind.String,
                ScalarCSharpType = "string",
                TypeName = typeName,
            };
        }

        private bool? ParseBoolean(YangStatement statement, string name)
        {
            var argument = statement.Argument?.Trim();
            if (argument == "true")
            {
                return true;
            }
            if (argument == "false")
            {
                return false;
            }
            Error(
                YangDiagnostics.InvalidModule,
                statement.Location,
                "The '{0}' statement requires 'true' or 'false' but found '{1}'.",
                name,
                argument ?? string.Empty
            );
            return null;
        }

        private YangStatus ParseStatus(YangStatement statement)
        {
            var argument = statement.Argument?.Trim();
            switch (argument)
            {
                case "current":
                    return YangStatus.Current;
                case "deprecated":
                    return YangStatus.Deprecated;
                case "obsolete":
                    return YangStatus.Obsolete;
                default:
                    Error(
                        YangDiagnostics.InvalidModule,
                        statement.Location,
                        "The 'status' statement requires current, deprecated, or obsolete but found '{0}'.",
                        argument ?? string.Empty
                    );
                    return YangStatus.Current;
            }
        }

        private YangOperationModel? BuildOperation(
            YangStatement statement,
            YangOperationKind kind,
            YangSchemaNode? parent,
            YangScope lexicalScope,
            Dictionary<string, string> prefixes,
            YangModule targetModule
        )
        {
            _cancellationToken.ThrowIfCancellationRequested();
            if (_expansionExceeded)
            {
                return null;
            }
            var name = statement.Argument?.Trim();
            if (string.IsNullOrWhiteSpace(name))
            {
                Error(YangDiagnostics.MissingRequiredStatement, statement.Location, statement.Keyword, "a name", string.Empty);
                return null;
            }
            if (!ValidateIdentifier(name!, statement, statement.Keyword))
            {
                return null;
            }
            if (kind == YangOperationKind.Action && targetModule.YangVersion != "1.1")
            {
                Error(YangDiagnostics.UnsupportedStatement, statement.Location, "action", "YANG 1.1 is required for actions.");
                return null;
            }
            if (kind == YangOperationKind.Notification && parent is not null && targetModule.YangVersion != "1.1")
            {
                Error(
                    YangDiagnostics.UnsupportedStatement,
                    statement.Location,
                    "notification",
                    "YANG 1.1 is required for nested notifications."
                );
                return null;
            }

            var operation = new YangOperationModel
            {
                Name = name!,
                Kind = kind,
                TargetModule = targetModule,
                Parent = parent,
                Location = statement.Location,
            };
            var suffix =
                kind == YangOperationKind.Rpc ? "Rpc"
                : kind == YangOperationKind.Action ? "Action"
                : "Notification";
            operation.CSharpName = Naming.ToPascalCase(name!) + suffix;

            var notificationBody = new List<YangStatement>();
            var sawInput = false;
            var sawOutput = false;
            foreach (var child in statement.Children)
            {
                if (child.IsExtension)
                {
                    operation.Extensions.Add(new YangExtensionInstance(child.Keyword, child.Argument));
                    continue;
                }
                switch (child.Keyword)
                {
                    case "status":
                        operation.Status = ParseStatus(child);
                        break;
                    case "description":
                        operation.Description = child.Argument;
                        break;
                    case "reference":
                        operation.Reference = child.Argument;
                        break;
                    case "when":
                        Error(YangDiagnostics.UnsupportedConstraint, child.Location, "when");
                        break;
                    case "must":
                        Error(YangDiagnostics.UnsupportedConstraint, child.Location, "must");
                        break;
                    case "if-feature":
                        Error(
                            YangDiagnostics.UnsupportedStatement,
                            child.Location,
                            "if-feature",
                            "Conditional operations and notifications are not supported."
                        );
                        break;
                    case "typedef":
                    case "grouping":
                        Error(
                            YangDiagnostics.UnsupportedStatement,
                            child.Location,
                            child.Keyword,
                            "Nested typedef and grouping declarations are not supported."
                        );
                        break;
                    case "input":
                        if (kind == YangOperationKind.Notification)
                        {
                            Error(
                                YangDiagnostics.UnsupportedStatement,
                                child.Location,
                                "input",
                                "Notifications do not have input or output blocks."
                            );
                        }
                        else if (sawInput)
                        {
                            Error(YangDiagnostics.DuplicateDefinition, child.Location, "input", operation.Name, string.Empty);
                        }
                        else
                        {
                            sawInput = true;
                            operation.InputOwner = BuildOperationOwner(
                                operation,
                                child,
                                lexicalScope,
                                prefixes,
                                targetModule,
                                isOutput: false
                            );
                            CopyChildren(operation.InputOwner.Children, operation.InputChildren);
                        }
                        break;
                    case "output":
                        if (kind == YangOperationKind.Notification)
                        {
                            Error(
                                YangDiagnostics.UnsupportedStatement,
                                child.Location,
                                "output",
                                "Notifications do not have input or output blocks."
                            );
                        }
                        else if (sawOutput)
                        {
                            Error(YangDiagnostics.DuplicateDefinition, child.Location, "output", operation.Name, string.Empty);
                        }
                        else
                        {
                            sawOutput = true;
                            operation.OutputOwner = BuildOperationOwner(
                                operation,
                                child,
                                lexicalScope,
                                prefixes,
                                targetModule,
                                isOutput: true
                            );
                            CopyChildren(operation.OutputOwner.Children, operation.OutputChildren);
                        }
                        break;
                    default:
                        if (kind == YangOperationKind.Notification)
                        {
                            notificationBody.Add(child);
                        }
                        else
                        {
                            Error(
                                YangDiagnostics.UnsupportedStatement,
                                child.Location,
                                child.Keyword,
                                "RPC and action data nodes must be declared inside input or output blocks."
                            );
                        }
                        break;
                }
            }

            if (sawOutput)
            {
                operation.OutputCSharpName = operation.CSharpName + "Output";
            }

            if (kind == YangOperationKind.Notification)
            {
                var owner = new YangSchemaNode
                {
                    Name = operation.Name,
                    Kind = YangNodeKind.Container,
                    TargetModule = targetModule,
                    Parent = parent,
                    Config = false,
                    Operation = operation,
                    Location = statement.Location,
                };
                var context = new ChildrenContext
                {
                    TargetModule = targetModule,
                    LexicalScope = lexicalScope,
                    Prefixes = prefixes,
                    Parent = owner,
                    Children = owner.Children,
                    Operations = null,
                    InheritedConfig = false,
                    IgnoreConfig = true,
                };
                foreach (var child in notificationBody)
                {
                    ProcessDataStatement(child, context);
                }
                CopyChildren(owner.Children, operation.InputChildren);
            }
            else if (operation.InputOwner is null)
            {
                var owner = new YangSchemaNode
                {
                    Name = operation.Name,
                    Kind = YangNodeKind.Container,
                    TargetModule = targetModule,
                    Parent = parent,
                    Config = false,
                    Operation = operation,
                    Location = statement.Location,
                };
                operation.InputOwner = owner;
            }

            return operation;
        }

        private static void CopyChildren(List<YangSchemaNode> source, List<YangSchemaNode> destination)
        {
            destination.AddRange(source);
        }

        private YangSchemaNode BuildOperationOwner(
            YangOperationModel operation,
            YangStatement blockStatement,
            YangScope lexicalScope,
            Dictionary<string, string> prefixes,
            YangModule targetModule,
            bool isOutput
        )
        {
            if (!string.IsNullOrWhiteSpace(blockStatement.Argument))
            {
                Error(
                    YangDiagnostics.InvalidModule,
                    blockStatement.Location,
                    "The '{0}' statement does not take an argument.",
                    blockStatement.Keyword
                );
            }
            var owner = new YangSchemaNode
            {
                Name = operation.Name + (isOutput ? "_output" : "_input"),
                Kind = YangNodeKind.Container,
                TargetModule = targetModule,
                Parent = operation.Parent,
                Config = false,
                Operation = operation,
                Location = blockStatement.Location,
            };
            var body = new List<YangStatement>();
            foreach (var child in blockStatement.Children)
            {
                if (child.IsExtension)
                {
                    continue;
                }
                switch (child.Keyword)
                {
                    case "config":
                        break;
                    case "must":
                    case "when":
                        Error(YangDiagnostics.UnsupportedConstraint, child.Location, child.Keyword);
                        break;
                    case "if-feature":
                        Error(
                            YangDiagnostics.UnsupportedStatement,
                            child.Location,
                            "if-feature",
                            "Conditional schema nodes are not supported."
                        );
                        break;
                    case "typedef":
                    case "grouping":
                        Error(
                            YangDiagnostics.UnsupportedStatement,
                            child.Location,
                            child.Keyword,
                            "Nested typedef and grouping declarations are not supported."
                        );
                        break;
                    default:
                        body.Add(child);
                        break;
                }
            }
            var context = new ChildrenContext
            {
                TargetModule = targetModule,
                LexicalScope = lexicalScope,
                Prefixes = prefixes,
                Parent = owner,
                Children = owner.Children,
                Operations = null,
                InheritedConfig = false,
                IgnoreConfig = true,
            };
            foreach (var child in body)
            {
                ProcessDataStatement(child, context);
            }
            return owner;
        }

        private string? ResolvePrefix(string prefix, Dictionary<string, string> prefixes, Location location)
        {
            if (prefixes.TryGetValue(prefix, out var moduleName))
            {
                return moduleName;
            }
            Error(YangDiagnostics.UnresolvedPrefix, location, prefix, "Declare the prefix with an import or use the module's own prefix.");
            return null;
        }

        private string? TryGetPrefixModuleName(string prefix, Dictionary<string, string> prefixes, out string? error)
        {
            if (prefixes.TryGetValue(prefix, out var moduleName))
            {
                error = null;
                return moduleName;
            }
            error = "Prefix '" + prefix + "' is not declared by this module.";
            return null;
        }

        private YangTypeInfo ParseType(
            YangStatement typeStatement,
            YangScope scope,
            Dictionary<string, string> prefixes,
            string namingRoot,
            bool moduleLevel,
            YangModule targetModule
        )
        {
            var argument = typeStatement.Argument?.Trim();
            if (string.IsNullOrWhiteSpace(argument))
            {
                Error(YangDiagnostics.MissingRequiredStatement, typeStatement.Location, "type", "a type name", string.Empty);
                return CreateFallbackStringType("string");
            }

            var colon = argument!.IndexOf(':');
            if (colon >= 0)
            {
                var prefix = argument.Substring(0, colon);
                var localName = argument.Substring(colon + 1);
                var moduleName = ResolvePrefix(prefix, prefixes, typeStatement.Location);
                if (moduleName is null)
                {
                    return CreateFallbackStringType(argument);
                }
                if (!_modules.TryGetValue(moduleName, out var importedModule))
                {
                    Error(YangDiagnostics.UnresolvedImport, typeStatement.Location, moduleName, argument);
                    return CreateFallbackStringType(argument);
                }
                if (!importedModule.Scope.Typedefs.TryGetValue(localName, out var importedTypedef))
                {
                    Error(
                        YangDiagnostics.UnresolvedType,
                        typeStatement.Location,
                        argument,
                        "The name was not found in the imported module."
                    );
                    return CreateFallbackStringType(argument);
                }
                var resolved = ResolveTypedef(importedTypedef, typeStatement);
                var clone = CloneTypeInfo(resolved, argument);
                ValidateDerivedTypeRestrictions(typeStatement, clone);
                return clone;
            }

            if (TryParseBuiltInType(typeStatement, argument!, scope, prefixes, namingRoot, moduleLevel, targetModule, out var builtIn))
            {
                return builtIn;
            }

            if (scope.Typedefs.TryGetValue(argument!, out var typedef))
            {
                var resolved = ResolveTypedef(typedef, typeStatement);
                var clone = CloneTypeInfo(resolved, argument);
                ValidateDerivedTypeRestrictions(typeStatement, clone);
                return clone;
            }

            Error(
                YangDiagnostics.UnresolvedType,
                typeStatement.Location,
                argument,
                "The type is neither a YANG built-in type nor a typedef in this module."
            );
            return CreateFallbackStringType(argument);
        }

        private static YangTypeInfo CloneTypeInfo(YangTypeInfo source, string typeName)
        {
            var clone = new YangTypeInfo
            {
                ValueKind = source.ValueKind,
                ScalarCSharpType = source.ScalarCSharpType,
                Enum = source.Enum,
                Union = source.Union,
                IsLeafRefPending = source.IsLeafRefPending,
                LeafRefPath = source.LeafRefPath,
                LeafRefPrefixes = source.LeafRefPrefixes,
                TypeName = typeName,
                Default = source.Default,
                FractionDigits = source.FractionDigits,
                IdentityBase = source.IdentityBase,
                IdentityBases = source.IdentityBases,
            };
            foreach (var extension in source.Extensions)
            {
                clone.Extensions.Add(extension);
            }
            return clone;
        }

        private YangTypeInfo ResolveTypedef(YangTypedef typedef, YangStatement referenceStatement)
        {
            _cancellationToken.ThrowIfCancellationRequested();
            if (typedef.Resolved is not null)
            {
                return typedef.Resolved;
            }
            if (typedef.IsResolving)
            {
                Error(
                    YangDiagnostics.UnresolvedType,
                    referenceStatement.Location,
                    typedef.Name,
                    "A circular typedef reference was detected."
                );
                return CreateFallbackStringType(typedef.Name);
            }
            if (_typedefResolutionDepth >= MaxTypedefDepth)
            {
                Error(
                    YangDiagnostics.UnresolvedType,
                    referenceStatement.Location,
                    typedef.Name,
                    "Typedef resolution depth exceeds the maximum of " + MaxTypedefDepth.ToString(CultureInfo.InvariantCulture) + "."
                );
                return CreateFallbackStringType(typedef.Name);
            }
            var typeStatement = typedef.Statement.Child("type");
            if (typeStatement is null)
            {
                var fallback = CreateFallbackStringType(typedef.Name);
                typedef.Resolved = fallback;
                return fallback;
            }
            typedef.IsResolving = true;
            _typedefResolutionDepth++;
            try
            {
                var resolved = ParseType(
                    typeStatement,
                    typedef.Scope,
                    typedef.Prefixes,
                    Naming.ToPascalCase(typedef.Name),
                    moduleLevel: true,
                    targetModule: typedef.Scope.Module
                );
                var defaultStatement = typedef.Statement.Child("default");
                if (defaultStatement?.Argument is not null)
                {
                    resolved.Default = defaultStatement.Argument;
                }
                typedef.Resolved = resolved;
                return resolved;
            }
            finally
            {
                _typedefResolutionDepth--;
                typedef.IsResolving = false;
            }
        }

        private bool TryParseBuiltInType(
            YangStatement typeStatement,
            string typeName,
            YangScope scope,
            Dictionary<string, string> prefixes,
            string namingRoot,
            bool moduleLevel,
            YangModule targetModule,
            out YangTypeInfo typeInfo
        )
        {
            switch (typeName)
            {
                case "string":
                    typeInfo = CreateScalarType(typeName, YangValueKind.String, "string");
                    ValidateSimpleTypeRestrictions(typeStatement, typeInfo, false, true, true, false);
                    return true;
                case "boolean":
                    typeInfo = CreateScalarType(typeName, YangValueKind.Boolean, "bool");
                    ValidateSimpleTypeRestrictions(typeStatement, typeInfo, false, false, false, false);
                    return true;
                case "int8":
                    typeInfo = CreateScalarType(typeName, YangValueKind.Integer, "sbyte");
                    ValidateSimpleTypeRestrictions(typeStatement, typeInfo, true, false, false, false);
                    return true;
                case "int16":
                    typeInfo = CreateScalarType(typeName, YangValueKind.Integer, "short");
                    ValidateSimpleTypeRestrictions(typeStatement, typeInfo, true, false, false, false);
                    return true;
                case "int32":
                    typeInfo = CreateScalarType(typeName, YangValueKind.Integer, "int");
                    ValidateSimpleTypeRestrictions(typeStatement, typeInfo, true, false, false, false);
                    return true;
                case "int64":
                    typeInfo = CreateScalarType(typeName, YangValueKind.Integer, "long");
                    ValidateSimpleTypeRestrictions(typeStatement, typeInfo, true, false, false, false);
                    return true;
                case "uint8":
                    typeInfo = CreateScalarType(typeName, YangValueKind.Integer, "byte");
                    ValidateSimpleTypeRestrictions(typeStatement, typeInfo, true, false, false, false);
                    return true;
                case "uint16":
                    typeInfo = CreateScalarType(typeName, YangValueKind.Integer, "ushort");
                    ValidateSimpleTypeRestrictions(typeStatement, typeInfo, true, false, false, false);
                    return true;
                case "uint32":
                    typeInfo = CreateScalarType(typeName, YangValueKind.Integer, "uint");
                    ValidateSimpleTypeRestrictions(typeStatement, typeInfo, true, false, false, false);
                    return true;
                case "uint64":
                    typeInfo = CreateScalarType(typeName, YangValueKind.Integer, "ulong");
                    ValidateSimpleTypeRestrictions(typeStatement, typeInfo, true, false, false, false);
                    return true;
                case "decimal64":
                    typeInfo = CreateScalarType(typeName, YangValueKind.Decimal, "decimal");
                    ValidateDecimal64Restrictions(typeStatement, typeInfo);
                    return true;
                case "binary":
                    typeInfo = CreateScalarType(typeName, YangValueKind.Binary, "byte[]");
                    ValidateSimpleTypeRestrictions(typeStatement, typeInfo, false, true, false, false);
                    return true;
                case "empty":
                    typeInfo = CreateScalarType(typeName, YangValueKind.Empty, "bool");
                    ValidateSimpleTypeRestrictions(typeStatement, typeInfo, false, false, false, false);
                    return true;
                case "instance-identifier":
                    typeInfo = CreateScalarType(typeName, YangValueKind.InstanceIdentifier, "string");
                    ValidateSimpleTypeRestrictions(typeStatement, typeInfo, false, false, false, true);
                    return true;
                case "enumeration":
                    typeInfo = ParseEnumeration(typeStatement, typeName, namingRoot, moduleLevel, scope.Module, targetModule);
                    return true;
                case "union":
                    typeInfo = ParseUnion(typeStatement, typeName, namingRoot, moduleLevel, scope, prefixes, targetModule);
                    return true;
                case "leafref":
                    typeInfo = ParseLeafRef(typeStatement, typeName, prefixes);
                    return true;
                case "identityref":
                    typeInfo = ParseIdentityRef(typeStatement, typeName, scope, prefixes);
                    return true;
                case "bits":
                    Error(
                        YangDiagnostics.UnsupportedType,
                        typeStatement.Location,
                        "bits",
                        "Use a string or add a custom extension model for bits values."
                    );
                    typeInfo = CreateScalarType(typeName, YangValueKind.String, "string");
                    ValidateSimpleTypeRestrictions(typeStatement, typeInfo, false, false, false, false);
                    return true;
                default:
                    typeInfo = null!;
                    return false;
            }
        }

        private static YangTypeInfo CreateScalarType(string typeName, YangValueKind kind, string csharpType)
        {
            return new YangTypeInfo
            {
                ValueKind = kind,
                ScalarCSharpType = csharpType,
                TypeName = typeName,
            };
        }

        private void ValidateSimpleTypeRestrictions(
            YangStatement typeStatement,
            YangTypeInfo typeInfo,
            bool allowRange,
            bool allowLength,
            bool allowPattern,
            bool allowRequireInstance
        )
        {
            foreach (var child in typeStatement.Children)
            {
                if (child.IsExtension)
                {
                    typeInfo.Extensions.Add(new YangExtensionInstance(child.Keyword, child.Argument));
                    continue;
                }
                switch (child.Keyword)
                {
                    case "range":
                        if (!allowRange)
                        {
                            Error(
                                YangDiagnostics.UnsupportedStatement,
                                child.Location,
                                "range",
                                "The range restriction is not valid for this type."
                            );
                        }
                        break;
                    case "length":
                        if (!allowLength)
                        {
                            Error(
                                YangDiagnostics.UnsupportedStatement,
                                child.Location,
                                "length",
                                "The length restriction is not valid for this type."
                            );
                        }
                        break;
                    case "pattern":
                    case "modifier":
                        if (!allowPattern)
                        {
                            Error(
                                YangDiagnostics.UnsupportedStatement,
                                child.Location,
                                child.Keyword,
                                "The pattern restriction is not valid for this type."
                            );
                        }
                        break;
                    case "require-instance":
                        if (!allowRequireInstance)
                        {
                            Error(
                                YangDiagnostics.UnsupportedStatement,
                                child.Location,
                                "require-instance",
                                "The require-instance restriction is not valid for this type."
                            );
                        }
                        break;
                    case "error-app-tag":
                    case "error-message":
                        break;
                    case "fraction-digits":
                        Error(
                            YangDiagnostics.UnsupportedStatement,
                            child.Location,
                            "fraction-digits",
                            "fraction-digits is valid only for decimal64."
                        );
                        break;
                    case "if-feature":
                        Error(
                            YangDiagnostics.UnsupportedStatement,
                            child.Location,
                            "if-feature",
                            "Conditional type restrictions are not supported."
                        );
                        break;
                    default:
                        Error(
                            YangDiagnostics.UnsupportedStatement,
                            child.Location,
                            child.Keyword,
                            "Unsupported substatement in a type declaration."
                        );
                        break;
                }
            }
        }

        private void ValidateDecimal64Restrictions(YangStatement typeStatement, YangTypeInfo typeInfo)
        {
            var sawFractionDigits = false;
            foreach (var child in typeStatement.Children)
            {
                if (child.IsExtension)
                {
                    typeInfo.Extensions.Add(new YangExtensionInstance(child.Keyword, child.Argument));
                    continue;
                }
                switch (child.Keyword)
                {
                    case "fraction-digits":
                    {
                        sawFractionDigits = true;
                        var argument = child.Argument?.Trim();
                        if (
                            !int.TryParse(argument, NumberStyles.Integer, CultureInfo.InvariantCulture, out var digits)
                            || digits < 1
                            || digits > 18
                        )
                        {
                            Error(
                                YangDiagnostics.InvalidModule,
                                child.Location,
                                "The fraction-digits statement requires an integer from 1 to 18 but found '{0}'.",
                                argument ?? string.Empty
                            );
                        }
                        else
                        {
                            typeInfo.FractionDigits = digits;
                        }
                        break;
                    }
                    case "range":
                    case "error-app-tag":
                    case "error-message":
                        break;
                    case "if-feature":
                        Error(
                            YangDiagnostics.UnsupportedStatement,
                            child.Location,
                            "if-feature",
                            "Conditional type restrictions are not supported."
                        );
                        break;
                    default:
                        Error(
                            YangDiagnostics.UnsupportedStatement,
                            child.Location,
                            child.Keyword,
                            "Unsupported substatement in a decimal64 declaration."
                        );
                        break;
                }
            }
            if (!sawFractionDigits)
            {
                Error(YangDiagnostics.MissingRequiredStatement, typeStatement.Location, "decimal64", "fraction-digits", string.Empty);
            }
        }

        private void ValidateDerivedTypeRestrictions(YangStatement typeStatement, YangTypeInfo typeInfo)
        {
            foreach (var child in typeStatement.Children)
            {
                if (child.IsExtension)
                {
                    typeInfo.Extensions.Add(new YangExtensionInstance(child.Keyword, child.Argument));
                    continue;
                }
                switch (child.Keyword)
                {
                    case "range":
                    case "length":
                    case "pattern":
                    case "modifier":
                    case "fraction-digits":
                    case "path":
                    case "require-instance":
                    case "base":
                    case "error-app-tag":
                    case "error-message":
                        break;
                    case "if-feature":
                        Error(
                            YangDiagnostics.UnsupportedStatement,
                            child.Location,
                            "if-feature",
                            "Conditional type restrictions are not supported."
                        );
                        break;
                    default:
                        Error(
                            YangDiagnostics.UnsupportedStatement,
                            child.Location,
                            child.Keyword,
                            "Unsupported substatement on a derived type reference."
                        );
                        break;
                }
            }
        }

        private YangTypeInfo ParseEnumeration(
            YangStatement typeStatement,
            string typeName,
            string namingRoot,
            bool moduleLevel,
            YangModule definitionModule,
            YangModule targetModule
        )
        {
            var enumDefinition = new YangEnumDefinition(
                namingRoot + "Enum",
                isInline: !moduleLevel,
                moduleLevel ? definitionModule : targetModule,
                typeStatement.Location
            );
            var extensions = new List<YangExtensionInstance>();
            var usedXmlNames = new HashSet<string>(StringComparer.Ordinal);
            var usedCSharpNames = new HashSet<string>(StringComparer.Ordinal);
            var usedValues = new HashSet<int>();
            int? highestValue = null;
            foreach (var child in typeStatement.Children)
            {
                if (child.IsExtension)
                {
                    extensions.Add(new YangExtensionInstance(child.Keyword, child.Argument));
                    continue;
                }
                if (child.Keyword != "enum")
                {
                    if (child.Keyword == "status" || child.Keyword == "description" || child.Keyword == "reference")
                    {
                        continue;
                    }
                    if (child.Keyword == "if-feature")
                    {
                        Error(
                            YangDiagnostics.UnsupportedStatement,
                            child.Location,
                            "if-feature",
                            "Conditional enum values are not supported."
                        );
                        continue;
                    }
                    Error(
                        YangDiagnostics.UnsupportedStatement,
                        child.Location,
                        child.Keyword,
                        "Unsupported substatement in an enumeration type."
                    );
                    continue;
                }
                var enumName = child.Argument?.Trim();
                if (string.IsNullOrWhiteSpace(enumName))
                {
                    Error(YangDiagnostics.MissingRequiredStatement, child.Location, "enum", "a name", string.Empty);
                    continue;
                }
                if (!usedXmlNames.Add(enumName!))
                {
                    Error(YangDiagnostics.DuplicateDefinition, child.Location, "enum", enumName!, string.Empty);
                    continue;
                }
                int? explicitValue = null;
                foreach (var enumChild in child.Children)
                {
                    if (enumChild.IsExtension)
                    {
                        continue;
                    }
                    switch (enumChild.Keyword)
                    {
                        case "value":
                            var valueText = enumChild.Argument?.Trim();
                            if (!int.TryParse(valueText, NumberStyles.AllowLeadingSign, CultureInfo.InvariantCulture, out var parsedValue))
                            {
                                Error(
                                    YangDiagnostics.InvalidModule,
                                    enumChild.Location,
                                    "The enum value statement requires an integer but found '{0}'.",
                                    valueText ?? string.Empty
                                );
                            }
                            else
                            {
                                explicitValue = parsedValue;
                            }
                            break;
                        case "status":
                        case "description":
                        case "reference":
                            break;
                        case "if-feature":
                            Error(
                                YangDiagnostics.UnsupportedStatement,
                                enumChild.Location,
                                "if-feature",
                                "Conditional enum values are not supported."
                            );
                            break;
                        default:
                            Error(
                                YangDiagnostics.UnsupportedStatement,
                                enumChild.Location,
                                enumChild.Keyword,
                                "Unsupported substatement in an enum declaration."
                            );
                            break;
                    }
                }
                int value;
                if (explicitValue.HasValue)
                {
                    value = explicitValue.Value;
                }
                else if (!highestValue.HasValue)
                {
                    value = 0;
                }
                else if (highestValue.Value == int.MaxValue)
                {
                    Error(
                        YangDiagnostics.InvalidModule,
                        child.Location,
                        "Enum '{0}' cannot receive an automatic value after 2147483647; declare an explicit value.",
                        enumName!
                    );
                    value = highestValue.Value;
                }
                else
                {
                    value = highestValue.Value + 1;
                }
                if (!usedValues.Add(value))
                {
                    Error(
                        YangDiagnostics.DuplicateDefinition,
                        child.Location,
                        "enum value",
                        value.ToString(CultureInfo.InvariantCulture),
                        "Enum values must be unique within an enumeration."
                    );
                }
                highestValue = !highestValue.HasValue ? value : Math.Max(highestValue.Value, value);
                var csharpName = Naming.ToEnumMemberName(enumName!, enumDefinition.Name, usedCSharpNames);
                enumDefinition.Members.Add(new YangEnumMember(enumName!, csharpName, value));
            }
            if (enumDefinition.Members.Count == 0)
            {
                Error(
                    YangDiagnostics.MissingRequiredStatement,
                    typeStatement.Location,
                    "enumeration",
                    "at least one enum statement",
                    string.Empty
                );
            }
            if (moduleLevel)
            {
                definitionModule.EnumDefinitions.Add(enumDefinition);
            }
            var typeInfo = new YangTypeInfo
            {
                ValueKind = YangValueKind.Enum,
                Enum = enumDefinition,
                TypeName = typeName,
            };
            typeInfo.Extensions.AddRange(extensions);
            return typeInfo;
        }

        private YangTypeInfo ParseUnion(
            YangStatement typeStatement,
            string typeName,
            string namingRoot,
            bool moduleLevel,
            YangScope scope,
            Dictionary<string, string> prefixes,
            YangModule targetModule
        )
        {
            var unionDefinition = new YangUnionDefinition(
                namingRoot + "Union",
                isInline: !moduleLevel,
                moduleLevel ? scope.Module : targetModule,
                typeStatement.Location
            );
            var extensions = new List<YangExtensionInstance>();
            foreach (var child in typeStatement.Children)
            {
                if (child.IsExtension)
                {
                    extensions.Add(new YangExtensionInstance(child.Keyword, child.Argument));
                    continue;
                }
                if (child.Keyword == "type")
                {
                    continue;
                }
                if (child.Keyword == "status" || child.Keyword == "description" || child.Keyword == "reference")
                {
                    continue;
                }
                if (child.Keyword == "if-feature")
                {
                    Error(
                        YangDiagnostics.UnsupportedStatement,
                        child.Location,
                        "if-feature",
                        "Conditional union members are not supported."
                    );
                    continue;
                }
                Error(YangDiagnostics.UnsupportedStatement, child.Location, child.Keyword, "Unsupported substatement in a union type.");
            }

            var alternativeIndex = 0;
            ParseUnionMembers(
                typeStatement.ChildrenNamed("type").ToList(),
                unionDefinition,
                scope,
                prefixes,
                namingRoot,
                moduleLevel,
                targetModule,
                ref alternativeIndex
            );
            if (unionDefinition.Alternatives.Count == 0)
            {
                Error(
                    YangDiagnostics.MissingRequiredStatement,
                    typeStatement.Location,
                    "union",
                    "at least one type statement",
                    string.Empty
                );
            }
            if (moduleLevel)
            {
                scope.Module.UnionDefinitions.Add(unionDefinition);
            }
            var typeInfo = new YangTypeInfo
            {
                ValueKind = YangValueKind.Union,
                Union = unionDefinition,
                TypeName = typeName,
            };
            typeInfo.Extensions.AddRange(extensions);
            return typeInfo;
        }

        private bool ParseUnionMembers(
            List<YangStatement> memberStatements,
            YangUnionDefinition unionDefinition,
            YangScope scope,
            Dictionary<string, string> prefixes,
            string namingRoot,
            bool moduleLevel,
            YangModule targetModule,
            ref int alternativeIndex
        )
        {
            foreach (var memberStatement in memberStatements)
            {
                if (ReportUnionLimitIfReached(unionDefinition, memberStatement.Location))
                {
                    return false;
                }
                var memberArgument = memberStatement.Argument?.Trim();
                if (string.IsNullOrWhiteSpace(memberArgument))
                {
                    Error(
                        YangDiagnostics.MissingRequiredStatement,
                        memberStatement.Location,
                        "type",
                        "a union member type name",
                        string.Empty
                    );
                    continue;
                }
                if (memberArgument == "union" && memberStatement.Argument!.IndexOf(':') < 0)
                {
                    // Inline nested union: flatten its members into the same union.
                    foreach (var child in memberStatement.Children)
                    {
                        if (child.IsExtension)
                        {
                            continue;
                        }
                        if (child.Keyword == "type")
                        {
                            continue;
                        }
                        if (child.Keyword == "status" || child.Keyword == "description" || child.Keyword == "reference")
                        {
                            continue;
                        }
                        Error(
                            YangDiagnostics.UnsupportedStatement,
                            child.Location,
                            child.Keyword,
                            "Unsupported substatement in a nested union type."
                        );
                    }
                    var nestedMembers = memberStatement.ChildrenNamed("type").ToList();
                    if (nestedMembers.Count == 0)
                    {
                        Error(
                            YangDiagnostics.MissingRequiredStatement,
                            memberStatement.Location,
                            "union",
                            "at least one type statement",
                            string.Empty
                        );
                        continue;
                    }
                    if (
                        !ParseUnionMembers(
                            nestedMembers,
                            unionDefinition,
                            scope,
                            prefixes,
                            namingRoot,
                            moduleLevel,
                            targetModule,
                            ref alternativeIndex
                        )
                    )
                    {
                        return false;
                    }
                    continue;
                }

                alternativeIndex++;
                var memberType = ParseType(
                    memberStatement,
                    scope,
                    prefixes,
                    namingRoot + "Alt" + alternativeIndex.ToString(CultureInfo.InvariantCulture),
                    moduleLevel,
                    targetModule
                );
                if (memberType.IsLeafRefPending)
                {
                    Error(
                        YangDiagnostics.UnsupportedType,
                        memberStatement.Location,
                        "leafref",
                        "A leafref inside a union is not supported; declare the target type directly."
                    );
                    continue;
                }
                if (memberType.ValueKind == YangValueKind.Union && memberType.Union is not null)
                {
                    foreach (var nestedAlternative in memberType.Union.Alternatives)
                    {
                        if (!TryAddUnionAlternative(unionDefinition, nestedAlternative, moduleLevel, memberStatement.Location))
                        {
                            return false;
                        }
                    }
                    continue;
                }
                if (memberType.ValueKind == YangValueKind.Empty)
                {
                    Error(YangDiagnostics.UnsupportedType, memberStatement.Location, "empty", "A union cannot contain the empty type.");
                    continue;
                }
                if (memberType.ValueKind == YangValueKind.Decimal)
                {
                    Error(
                        YangDiagnostics.UnsupportedType,
                        memberStatement.Location,
                        "decimal64",
                        "A union cannot contain a decimal64 alternative because per-type precision metadata would be lost; declare the target type directly."
                    );
                    continue;
                }
                if (memberType.ValueKind == YangValueKind.IdentityRef)
                {
                    Error(
                        YangDiagnostics.UnsupportedType,
                        memberStatement.Location,
                        "identityref",
                        "A union cannot contain an identityref alternative because namespace bindings would be lost; declare the target type directly."
                    );
                    continue;
                }
                if (memberType.ValueKind == YangValueKind.InstanceIdentifier)
                {
                    Error(
                        YangDiagnostics.UnsupportedType,
                        memberStatement.Location,
                        "instance-identifier",
                        "A union cannot contain an instance-identifier alternative because namespace bindings would be lost; declare the target type directly."
                    );
                    continue;
                }
                if (!TryAddUnionAlternative(unionDefinition, memberType, moduleLevel, memberStatement.Location))
                {
                    return false;
                }
            }
            return true;
        }

        private bool ReportUnionLimitIfReached(YangUnionDefinition unionDefinition, Location location)
        {
            if (unionDefinition.Alternatives.Count < MaxUnionAlternatives)
            {
                return false;
            }
            Error(
                YangDiagnostics.UnsupportedType,
                location,
                "union",
                "A union may contain at most " + MaxUnionAlternatives.ToString(CultureInfo.InvariantCulture) + " alternatives."
            );
            return true;
        }

        private bool TryAddUnionAlternative(
            YangUnionDefinition unionDefinition,
            YangTypeInfo alternative,
            bool moduleLevel,
            Location location
        )
        {
            if (ReportUnionLimitIfReached(unionDefinition, location))
            {
                return false;
            }
            unionDefinition.Alternatives.Add(alternative);
            if (
                !moduleLevel
                && alternative.Enum is not null
                && alternative.Enum.IsInline
                && !unionDefinition.InlineEnums.Contains(alternative.Enum)
            )
            {
                unionDefinition.InlineEnums.Add(alternative.Enum);
            }
            return true;
        }

        private YangTypeInfo ParseLeafRef(YangStatement typeStatement, string typeName, Dictionary<string, string> prefixes)
        {
            var pathStatement = typeStatement.Child("path");
            string? path = null;
            if (pathStatement is null)
            {
                Error(YangDiagnostics.MissingRequiredStatement, typeStatement.Location, "leafref", "path", string.Empty);
            }
            else
            {
                path = pathStatement.Argument?.Trim();
                if (string.IsNullOrWhiteSpace(path))
                {
                    Error(YangDiagnostics.MissingRequiredStatement, pathStatement.Location, "path", "a path expression", string.Empty);
                    path = null;
                }
            }
            var extensions = new List<YangExtensionInstance>();
            foreach (var child in typeStatement.Children)
            {
                if (child.IsExtension)
                {
                    extensions.Add(new YangExtensionInstance(child.Keyword, child.Argument));
                    continue;
                }
                if (child.Keyword == "path" || child.Keyword == "require-instance")
                {
                    continue;
                }
                if (child.Keyword == "if-feature")
                {
                    Error(
                        YangDiagnostics.UnsupportedStatement,
                        child.Location,
                        "if-feature",
                        "Conditional type restrictions are not supported."
                    );
                    continue;
                }
                Error(YangDiagnostics.UnsupportedStatement, child.Location, child.Keyword, "Unsupported substatement in a leafref type.");
            }
            var typeInfo = new YangTypeInfo
            {
                ValueKind = YangValueKind.String,
                ScalarCSharpType = "string",
                IsLeafRefPending = path is not null,
                LeafRefPath = path,
                LeafRefPrefixes = prefixes,
                TypeName = typeName,
            };
            typeInfo.Extensions.AddRange(extensions);
            return typeInfo;
        }

        private YangTypeInfo ParseIdentityRef(
            YangStatement typeStatement,
            string typeName,
            YangScope scope,
            Dictionary<string, string> prefixes
        )
        {
            var baseNames = new List<string>();
            var extensions = new List<YangExtensionInstance>();
            foreach (var child in typeStatement.Children)
            {
                if (child.IsExtension)
                {
                    extensions.Add(new YangExtensionInstance(child.Keyword, child.Argument));
                    continue;
                }
                if (child.Keyword == "base")
                {
                    var baseName = child.Argument?.Trim();
                    if (string.IsNullOrWhiteSpace(baseName))
                    {
                        Error(YangDiagnostics.MissingRequiredStatement, child.Location, "base", "an identity name", string.Empty);
                    }
                    else
                    {
                        baseNames.Add(baseName!);
                        ValidateIdentityBase(baseName!, scope, prefixes, child.Location);
                    }
                    continue;
                }
                if (child.Keyword == "status" || child.Keyword == "description" || child.Keyword == "reference")
                {
                    continue;
                }
                if (child.Keyword == "if-feature")
                {
                    Error(
                        YangDiagnostics.UnsupportedStatement,
                        child.Location,
                        "if-feature",
                        "Conditional type restrictions are not supported."
                    );
                    continue;
                }
                Error(
                    YangDiagnostics.UnsupportedStatement,
                    child.Location,
                    child.Keyword,
                    "Unsupported substatement in an identityref type."
                );
            }
            if (baseNames.Count == 0)
            {
                Error(YangDiagnostics.MissingRequiredStatement, typeStatement.Location, "identityref", "base", string.Empty);
            }
            var typeInfo = new YangTypeInfo
            {
                ValueKind = YangValueKind.IdentityRef,
                ScalarCSharpType = "string",
                IdentityBase = baseNames.Count > 0 ? baseNames[0] : null,
                IdentityBases = baseNames.Count > 0 ? baseNames : null,
                TypeName = typeName,
            };
            typeInfo.Extensions.AddRange(extensions);
            return typeInfo;
        }

        private void ValidateIdentityBase(string baseName, YangScope scope, Dictionary<string, string> prefixes, Location location)
        {
            var colon = baseName.IndexOf(':');
            YangModule? targetModule;
            string localName;
            if (colon >= 0)
            {
                var prefix = baseName.Substring(0, colon);
                localName = baseName.Substring(colon + 1);
                var moduleName = TryGetPrefixModuleName(prefix, prefixes, out var prefixError);
                if (moduleName is null)
                {
                    Error(YangDiagnostics.UnresolvedPrefix, location, prefix, prefixError ?? "Declare the prefix with an import.");
                    return;
                }
                if (!_modules.TryGetValue(moduleName, out targetModule))
                {
                    Error(YangDiagnostics.UnresolvedImport, location, moduleName, baseName);
                    return;
                }
            }
            else
            {
                localName = baseName;
                targetModule = scope.Module;
            }
            if (!targetModule.Scope.Identities.Contains(localName))
            {
                Error(
                    YangDiagnostics.UnresolvedIdentity,
                    location,
                    baseName,
                    "The identity was not declared by the target module or one of its submodules."
                );
            }
        }

        private void ValidateUnusedGroupings()
        {
            foreach (var module in _modules.Values.OrderBy(module => module.Name, StringComparer.Ordinal))
            {
                foreach (var grouping in module.Scope.Groupings.Values)
                {
                    if (_usedGroupings.Contains(grouping))
                    {
                        continue;
                    }
                    _cancellationToken.ThrowIfCancellationRequested();
                    var owner = new YangSchemaNode
                    {
                        Name = grouping.Name,
                        Kind = YangNodeKind.Container,
                        TargetModule = module,
                        Config = true,
                        Location = grouping.Statement.Location,
                    };
                    var context = new ChildrenContext
                    {
                        TargetModule = module,
                        LexicalScope = grouping.Scope,
                        Prefixes = grouping.Prefixes,
                        Parent = owner,
                        Children = owner.Children,
                        Operations = owner.Operations,
                        InheritedConfig = true,
                    };
                    foreach (var child in grouping.Statement.Children)
                    {
                        if (child.IsExtension)
                        {
                            continue;
                        }
                        if (child.Keyword == "status" || child.Keyword == "description" || child.Keyword == "reference")
                        {
                            continue;
                        }
                        ProcessDataStatement(child, context);
                    }
                }
            }
        }

        private void ResolveLeafReferences()
        {
            foreach (var module in _modules.Values.OrderBy(module => module.Name, StringComparer.Ordinal))
            {
                _cancellationToken.ThrowIfCancellationRequested();
                foreach (var node in EnumerateDataNodes(module.DataNodes))
                {
                    if (node.LeafRefPath is not null && !node.LeafRefResolved)
                    {
                        ResolveLeafRef(node);
                    }
                }
                foreach (var operation in module.Operations)
                {
                    foreach (var node in EnumerateDataNodes(operation.InputChildren))
                    {
                        if (node.LeafRefPath is not null && !node.LeafRefResolved)
                        {
                            ResolveLeafRef(node);
                        }
                    }
                    foreach (var node in EnumerateDataNodes(operation.OutputChildren))
                    {
                        if (node.LeafRefPath is not null && !node.LeafRefResolved)
                        {
                            ResolveLeafRef(node);
                        }
                    }
                }
            }
        }

        private static IEnumerable<YangSchemaNode> EnumerateDataNodes(IEnumerable<YangSchemaNode> nodes)
        {
            foreach (var node in nodes)
            {
                yield return node;
                foreach (var child in EnumerateDataNodes(node.Children))
                {
                    yield return child;
                }
                foreach (var operation in node.Operations)
                {
                    foreach (var child in EnumerateDataNodes(operation.InputChildren))
                    {
                        yield return child;
                    }
                    foreach (var child in EnumerateDataNodes(operation.OutputChildren))
                    {
                        yield return child;
                    }
                }
            }
        }

        private void ResolveLeafRef(YangSchemaNode node)
        {
            if (node.LeafRefResolved)
            {
                return;
            }
            node.LeafRefResolved = true;
            if (_leafRefResolutionStack.Count >= MaxLeafRefDepth)
            {
                Error(
                    YangDiagnostics.LeafRefResolution,
                    node.LeafRefLocation,
                    node.LeafRefPath ?? string.Empty,
                    "Leafref resolution depth exceeds the maximum of " + MaxLeafRefDepth.ToString(CultureInfo.InvariantCulture) + "."
                );
                node.Type = CreateFallbackStringType(node.Type?.TypeName ?? "string");
                return;
            }
            if (!_leafRefResolutionStack.Add(node))
            {
                Error(
                    YangDiagnostics.LeafRefResolution,
                    node.LeafRefLocation,
                    node.LeafRefPath ?? string.Empty,
                    "A circular leafref chain was detected."
                );
                node.Type = CreateFallbackStringType(node.Type?.TypeName ?? "string");
                return;
            }
            try
            {
                var path = node.LeafRefPath ?? string.Empty;
                if (!TryResolveLeafRefTarget(node, path, out var target, out var error))
                {
                    Error(YangDiagnostics.LeafRefResolution, node.LeafRefLocation, path, error);
                    node.Type = CreateFallbackStringType(node.Type?.TypeName ?? "string");
                    return;
                }
                if (target is null || (target.Kind != YangNodeKind.Leaf && target.Kind != YangNodeKind.LeafList))
                {
                    Error(
                        YangDiagnostics.LeafRefResolution,
                        node.LeafRefLocation,
                        path,
                        "The leafref path does not identify a leaf or leaf-list."
                    );
                    node.Type = CreateFallbackStringType(node.Type?.TypeName ?? "string");
                    return;
                }
                if (target.LeafRefPath is not null && !target.LeafRefResolved)
                {
                    ResolveLeafRef(target);
                }
                if (target.LeafRefPath is not null && _leafRefResolutionStack.Contains(target))
                {
                    Error(YangDiagnostics.LeafRefResolution, node.LeafRefLocation, path, "A circular leafref chain was detected.");
                    node.Type = CreateFallbackStringType(node.Type?.TypeName ?? "string");
                    return;
                }
                if (
                    target.Type is not null
                    && (
                        (target.Type.Enum is not null && target.Type.Enum.IsInline)
                        || (target.Type.Union is not null && target.Type.Union.IsInline)
                    )
                )
                {
                    Error(
                        YangDiagnostics.UnsupportedType,
                        node.LeafRefLocation,
                        "leafref",
                        "A leafref cannot target an inline enumeration or union; declare the target type with a module-level typedef."
                    );
                    node.Type = CreateFallbackStringType(node.Type?.TypeName ?? "string");
                    return;
                }
                node.Type = target.Type is not null
                    ? CloneTypeInfo(target.Type, target.Type.TypeName ?? "string")
                    : CreateFallbackStringType("string");
                node.IdentityBase = node.Type.IdentityBase;
                foreach (var extension in node.Type.Extensions)
                {
                    node.Extensions.Add(extension);
                }
                if (node.Default is null && !node.Mandatory)
                {
                    node.Default = node.Type.Default;
                }
            }
            finally
            {
                _leafRefResolutionStack.Remove(node);
            }
        }

        private bool TryResolveLeafRefTarget(YangSchemaNode leafNode, string path, out YangSchemaNode? target, out string error)
        {
            target = null;
            var cleaned = new System.Text.StringBuilder();
            var bracketDepth = 0;
            foreach (var character in path)
            {
                if (character == '[')
                {
                    bracketDepth++;
                    continue;
                }
                if (character == ']')
                {
                    if (bracketDepth > 0)
                    {
                        bracketDepth--;
                    }
                    continue;
                }
                if (bracketDepth == 0)
                {
                    cleaned.Append(character);
                }
            }
            var pathText = cleaned.ToString().Trim();
            if (pathText.Length == 0)
            {
                error = "The leafref path is empty.";
                return false;
            }
            var rawSegments = pathText.Split(new[] { '/' }, StringSplitOptions.RemoveEmptyEntries);
            if (rawSegments.Length == 0)
            {
                error = "The leafref path is empty.";
                return false;
            }
            var prefixes =
                leafNode.LeafRefPrefixes
                ?? (leafNode.TargetModule.Units.Count > 0 ? leafNode.TargetModule.Units[0].Prefixes : new Dictionary<string, string>());
            if (pathText.StartsWith("/", StringComparison.Ordinal))
            {
                YangSchemaNode? current = null;
                var first = true;
                foreach (var rawSegment in rawSegments)
                {
                    var segment = rawSegment.Trim();
                    if (segment == "." || segment.Length == 0)
                    {
                        continue;
                    }
                    if (!TryParsePathSegment(segment, out var prefix, out var localName, out var segmentError))
                    {
                        error = segmentError;
                        return false;
                    }
                    if (first)
                    {
                        string? moduleName;
                        if (prefix is null)
                        {
                            moduleName = leafNode.TargetModule.Name;
                        }
                        else
                        {
                            moduleName = TryGetPrefixModuleName(prefix, prefixes, out var prefixError);
                            if (moduleName is null)
                            {
                                error = prefixError ?? "Prefix could not be resolved.";
                                return false;
                            }
                        }
                        if (moduleName is null || !_modules.TryGetValue(moduleName, out var module))
                        {
                            error = "Module '" + (moduleName ?? string.Empty) + "' was not provided as a .yang AdditionalFile.";
                            return false;
                        }
                        current = FindTopLevelReferenceTarget(leafNode, module, localName);
                        if (current is null)
                        {
                            error = "Top-level node '" + localName + "' was not found in module '" + module.Name + "'.";
                            return false;
                        }
                        first = false;
                    }
                    else
                    {
                        if (current is null || (current.Kind != YangNodeKind.Container && current.Kind != YangNodeKind.List))
                        {
                            error = "Segment '" + localName + "' cannot be resolved because the previous node has no children.";
                            return false;
                        }
                        current = FindChildNode(current, localName, prefix, prefixes, leafNode, out var childError);
                        if (current is null)
                        {
                            error = childError ?? ("Node '" + localName + "' was not found.");
                            return false;
                        }
                    }
                }
                if (current is null)
                {
                    error = "The leafref path did not resolve to a node.";
                    return false;
                }
                target = current;
                error = string.Empty;
                return true;
            }

            if (!pathText.StartsWith("..", StringComparison.Ordinal))
            {
                error = "A relative leafref path must start with '../'.";
                return false;
            }
            var currentRelative = leafNode;
            var atModuleRoot = false;
            var segmentIndex = 0;
            var movedUp = false;
            while (segmentIndex < rawSegments.Length)
            {
                var segment = rawSegments[segmentIndex].Trim();
                if (segment == "..")
                {
                    if (currentRelative is not null && currentRelative.Parent is not null)
                    {
                        currentRelative = currentRelative.Parent;
                    }
                    else if (!atModuleRoot)
                    {
                        currentRelative = null;
                        atModuleRoot = true;
                    }
                    else
                    {
                        error = "The relative leafref path goes above the module root.";
                        return false;
                    }
                    movedUp = true;
                    segmentIndex++;
                    continue;
                }
                if (segment == ".")
                {
                    segmentIndex++;
                    continue;
                }
                break;
            }
            if (!movedUp)
            {
                error = "A relative leafref path must start with '../'.";
                return false;
            }
            for (; segmentIndex < rawSegments.Length; segmentIndex++)
            {
                var segment = rawSegments[segmentIndex].Trim();
                if (segment == ".")
                {
                    continue;
                }
                if (segment == "..")
                {
                    if (currentRelative is not null && currentRelative.Parent is not null)
                    {
                        currentRelative = currentRelative.Parent;
                    }
                    else if (!atModuleRoot)
                    {
                        currentRelative = null;
                        atModuleRoot = true;
                    }
                    else
                    {
                        error = "The relative leafref path goes above the module root.";
                        return false;
                    }
                    continue;
                }
                if (!TryParsePathSegment(segment, out var prefix, out var localName, out var segmentError))
                {
                    error = segmentError;
                    return false;
                }
                if (atModuleRoot)
                {
                    var module = leafNode.TargetModule;
                    if (prefix is not null)
                    {
                        var prefixModule = TryGetPrefixModuleName(prefix, prefixes, out var prefixError);
                        if (prefixModule is null)
                        {
                            error = prefixError ?? "Prefix could not be resolved.";
                            return false;
                        }
                        if (!_modules.TryGetValue(prefixModule, out module))
                        {
                            error = "Module '" + prefixModule + "' was not provided as a .yang AdditionalFile.";
                            return false;
                        }
                    }
                    currentRelative = FindTopLevelReferenceTarget(leafNode, module, localName);
                    if (currentRelative is null)
                    {
                        error = "Top-level node '" + localName + "' was not found in module '" + module.Name + "'.";
                        return false;
                    }
                    atModuleRoot = false;
                    continue;
                }
                if (
                    currentRelative is null
                    || (currentRelative.Kind != YangNodeKind.Container && currentRelative.Kind != YangNodeKind.List)
                )
                {
                    error = "Segment '" + localName + "' cannot be resolved because the previous node has no children.";
                    return false;
                }
                currentRelative = FindChildNode(currentRelative, localName, prefix, prefixes, leafNode, out var childError);
                if (currentRelative is null)
                {
                    error = childError ?? ("Node '" + localName + "' was not found.");
                    return false;
                }
            }
            target = currentRelative;
            error = string.Empty;
            return target is not null;
        }

        private static bool TryParsePathSegment(string segment, out string? prefix, out string localName, out string error)
        {
            prefix = null;
            error = string.Empty;
            var colon = segment.IndexOf(':');
            if (colon >= 0)
            {
                prefix = segment.Substring(0, colon);
                localName = segment.Substring(colon + 1);
            }
            else
            {
                localName = segment;
            }
            if (localName.Length == 0)
            {
                error = "Invalid empty leafref path segment.";
                return false;
            }
            return true;
        }

        private static YangSchemaNode? FindTopLevelNode(YangModule module, string name)
        {
            foreach (var node in module.DataNodes)
            {
                if (node.Name == name)
                {
                    return node;
                }
            }
            return null;
        }

        private static YangSchemaNode? FindOperationOwner(YangSchemaNode node)
        {
            for (var current = node; current is not null; current = current.Parent)
            {
                if (current.Operation is not null)
                {
                    return current;
                }
            }
            return null;
        }

        private static YangSchemaNode? FindTopLevelReferenceTarget(YangSchemaNode leafNode, YangModule module, string name)
        {
            var dataNode = FindTopLevelNode(module, name);
            if (dataNode is not null)
            {
                return dataNode;
            }
            var owner = FindOperationOwner(leafNode);
            if (owner?.Operation is not { } operation || operation.Parent is not null)
            {
                return null;
            }
            if (operation.Name != name || operation.TargetModule.Name != module.Name)
            {
                return null;
            }
            return owner;
        }

        private YangSchemaNode? FindChildNode(
            YangSchemaNode parent,
            string name,
            string? prefix,
            Dictionary<string, string> prefixes,
            YangSchemaNode leafNode,
            out string? error
        )
        {
            error = null;
            string? expectedModule = null;
            if (prefix is not null)
            {
                expectedModule = TryGetPrefixModuleName(prefix, prefixes, out var prefixError);
                if (expectedModule is null)
                {
                    error = prefixError;
                    return null;
                }
            }
            foreach (var child in parent.Children)
            {
                if (child.Name != name)
                {
                    continue;
                }
                if (expectedModule is not null && child.TargetModule.Name != expectedModule)
                {
                    continue;
                }
                return child;
            }
            var owner = FindOperationOwner(leafNode);
            if (
                owner?.Operation is { } operation
                && operation.Parent == parent
                && operation.Name == name
                && (expectedModule is null || operation.TargetModule.Name == expectedModule)
            )
            {
                return owner;
            }
            return null;
        }

        private void ValidateGeneratedNames()
        {
            var namespaces = new Dictionary<string, YangModule>(StringComparer.Ordinal);
            foreach (var module in _modules.Values.OrderBy(module => module.Name, StringComparer.Ordinal))
            {
                _cancellationToken.ThrowIfCancellationRequested();
                var rootLocation = module.Units[0].Root.Location;
                if (namespaces.TryGetValue(module.GeneratedNamespace, out var other))
                {
                    Error(YangDiagnostics.DuplicateGeneratedNamespace, rootLocation, other.Name, module.Name, module.GeneratedNamespace);
                }
                else
                {
                    namespaces[module.GeneratedNamespace] = module;
                }

                var namespaceNames = new Dictionary<string, Location>(StringComparer.Ordinal);
                AddGeneratedTypeName(namespaceNames, Naming.ToPascalCase(module.Name) + "Data", rootLocation, "module data type");
                var rootClassName = Naming.ToPascalCase(module.Name) + "Data";
                ValidateClassMembers(module.DataNodes, null, rootLocation, "module data type", isRoot: true, ownerTypeName: rootClassName);
                foreach (var node in module.DataNodes)
                {
                    if (node.Kind == YangNodeKind.Container || node.Kind == YangNodeKind.List)
                    {
                        AddGeneratedTypeName(namespaceNames, node.CSharpTypeName, node.Location, "data node type");
                    }
                    ValidateClassTree(node);
                }
                foreach (var definition in module.EnumDefinitions)
                {
                    AddGeneratedTypeName(namespaceNames, definition.Name, definition.Location, "enum type");
                }
                foreach (var definition in module.UnionDefinitions)
                {
                    AddGeneratedTypeName(namespaceNames, definition.Name, definition.Location, "union type");
                }
                foreach (var operation in module.Operations)
                {
                    AddGeneratedTypeName(namespaceNames, operation.CSharpName, operation.Location, "operation type");
                    if (operation.OutputCSharpName is not null)
                    {
                        AddGeneratedTypeName(namespaceNames, operation.OutputCSharpName, operation.Location, "operation output type");
                    }
                    ValidateOperationClass(operation);
                }
            }
        }

        private void ValidateClassTree(YangSchemaNode node)
        {
            if (node.Kind != YangNodeKind.Container && node.Kind != YangNodeKind.List)
            {
                return;
            }
            ValidateClassMembers(
                node.Children,
                node.Operations,
                node.Location,
                "node '" + node.Name + "'",
                isRoot: false,
                ownerTypeName: node.CSharpTypeName
            );
            foreach (var operation in node.Operations)
            {
                ValidateOperationClass(operation);
            }
            foreach (var child in node.Children)
            {
                ValidateClassTree(child);
            }
        }

        private void ValidateOperationClass(YangOperationModel operation)
        {
            ValidateClassMembers(
                operation.InputChildren,
                null,
                operation.Location,
                "operation '" + operation.Name + "'",
                isRoot: false,
                ownerTypeName: operation.CSharpName
            );
            foreach (var child in operation.InputChildren)
            {
                ValidateClassTree(child);
            }
            if (operation.OutputCSharpName is not null)
            {
                ValidateClassMembers(
                    operation.OutputChildren,
                    null,
                    operation.Location,
                    "operation '" + operation.Name + "' output",
                    isRoot: false,
                    ownerTypeName: operation.OutputCSharpName
                );
                foreach (var child in operation.OutputChildren)
                {
                    ValidateClassTree(child);
                }
            }
        }

        private void ValidateClassMembers(
            List<YangSchemaNode> properties,
            List<YangOperationModel>? operations,
            Location ownerLocation,
            string ownerDescription,
            bool isRoot,
            string ownerTypeName
        )
        {
            var members = new Dictionary<string, Location>(StringComparer.Ordinal);
            AddMember(members, ownerTypeName, ownerLocation);
            AddMember(members, "ToXml", ownerLocation);
            AddMember(members, "FromXml", ownerLocation);
            if (isRoot)
            {
                AddMember(members, "ToXmlElements", ownerLocation);
                AddMember(members, "ToSubtreeFilter", ownerLocation);
            }
            foreach (var property in properties)
            {
                AddMember(members, property.CSharpName, property.Location);
                if (!isRoot && (property.Kind == YangNodeKind.Container || property.Kind == YangNodeKind.List))
                {
                    AddMember(members, property.CSharpTypeName, property.Location);
                }
                CollectInlineDefinitions(property.Type, members, property.Location);
            }
            if (operations is not null)
            {
                foreach (var operation in operations)
                {
                    AddMember(members, operation.CSharpName, operation.Location);
                    if (operation.OutputCSharpName is not null)
                    {
                        AddMember(members, operation.OutputCSharpName, operation.Location);
                    }
                }
            }
        }

        private void CollectInlineDefinitions(YangTypeInfo? type, Dictionary<string, Location> members, Location location)
        {
            if (type is null)
            {
                return;
            }
            if (type.Enum is not null && type.Enum.IsInline)
            {
                AddMember(members, type.Enum.Name, location);
            }
            if (type.Union is not null && type.Union.IsInline)
            {
                AddMember(members, type.Union.Name, location);
                foreach (var inlineEnum in type.Union.InlineEnums)
                {
                    AddMember(members, inlineEnum.Name, location);
                }
            }
        }

        private void AddGeneratedTypeName(Dictionary<string, Location> names, string name, Location location, string kind)
        {
            if (names.ContainsKey(name))
            {
                Error(
                    YangDiagnostics.NamingCollision,
                    location,
                    "Generated " + kind + " name '" + name + "' collides with another generated type in the same namespace."
                );
                return;
            }
            names[name] = location;
        }

        private void AddMember(Dictionary<string, Location> members, string name, Location location)
        {
            if (members.ContainsKey(name))
            {
                Error(
                    YangDiagnostics.NamingCollision,
                    location,
                    "Generated member name '" + name + "' collides with another member or nested type in the same class."
                );
                return;
            }
            members[name] = location;
        }

        private void Error(DiagnosticDescriptor descriptor, Location location, params object[] args)
        {
            if (_diagnostics.Count >= MaxDiagnostics)
            {
                if (!_diagnosticLimitReported)
                {
                    _diagnosticLimitReported = true;
                    _diagnostics.Add(
                        YangDiagnostics.Create(
                            YangDiagnostics.SyntaxError,
                            location,
                            "Too many YANG diagnostics; reporting stopped after "
                                + MaxDiagnostics.ToString(CultureInfo.InvariantCulture)
                                + "."
                        )
                    );
                }
                return;
            }
            if (args.Length > 0 && descriptor.MessageFormat.ToString() == "{0}" && args[0] is string message)
            {
                if (args.Length > 1)
                {
                    var formatArgs = new object[args.Length - 1];
                    Array.Copy(args, 1, formatArgs, 0, formatArgs.Length);
                    message = string.Format(CultureInfo.InvariantCulture, message, formatArgs);
                }
                _diagnostics.Add(YangDiagnostics.Create(descriptor, location, message));
                return;
            }
            _diagnostics.Add(YangDiagnostics.Create(descriptor, location, args));
        }
    }
}
