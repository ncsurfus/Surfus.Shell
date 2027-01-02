using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using Surfus.Shell.Exceptions;

namespace Surfus.Shell
{
    /// <summary>
    /// Resolves a narrow, explicitly bounded subset of OpenSSH configuration: HostName, Port,
    /// User, and IdentityFile. It never reads default user or system configuration, private keys,
    /// agent sockets, known_hosts, or certificates, and never executes configuration commands.
    /// </summary>
    public static class OpenSshConfig
    {
        /// <summary>
        /// Default SSH port used when no code or configuration value supplies one.
        /// </summary>
        public const int DefaultPort = 22;

        /// <summary>
        /// Maximum nesting depth for Include directives. The explicit root file is depth zero.
        /// </summary>
        public const int MaxIncludeDepth = 16;

        /// <summary>
        /// Maximum number of configuration files read, including the explicit root file.
        /// </summary>
        public const int MaxConfigFiles = 64;

        /// <summary>
        /// Maximum bytes read from any single configuration file.
        /// </summary>
        public const int MaxConfigFileBytes = 1024 * 1024;

        /// <summary>
        /// Maximum combined bytes read from the root file and all included files.
        /// </summary>
        public const int MaxTotalConfigBytes = 4 * 1024 * 1024;

        /// <summary>
        /// Maximum number of resolved IdentityFile entries.
        /// </summary>
        public const int MaxIdentityFiles = 64;

        /// <summary>
        /// Resolves host settings from configuration text without any file or network access.
        /// Active Include directives are rejected; use <see cref="ResolveFileAsync"/> for includes.
        /// </summary>
        public static OpenSshHostSettings Resolve(string alias, string configText, OpenSshHostOverrides? overrides = null)
        {
            ArgumentException.ThrowIfNullOrWhiteSpace(alias);
            ArgumentNullException.ThrowIfNull(configText);
            var validated = ValidateOverrides(overrides);
            var resolver = new Resolver(alias, null, allowIncludes: false, validated);
            resolver.ProcessTextAsync(configText, "(text)", 0, CancellationToken.None).GetAwaiter().GetResult();
            return resolver.BuildResult();
        }

        /// <summary>
        /// Resolves host settings from an explicit root configuration file and its applicable
        /// Include files. Relative includes are rooted at the root file's directory.
        /// </summary>
        public static async Task<OpenSshHostSettings> ResolveFileAsync(
            string alias,
            string rootConfigPath,
            OpenSshHostOverrides? overrides = null,
            CancellationToken cancellationToken = default
        )
        {
            ArgumentException.ThrowIfNullOrWhiteSpace(alias);
            ArgumentException.ThrowIfNullOrWhiteSpace(rootConfigPath);
            var validated = ValidateOverrides(overrides);
            cancellationToken.ThrowIfCancellationRequested();

            var fullPath = Path.GetFullPath(rootConfigPath);
            if (!File.Exists(fullPath))
            {
                throw new FileNotFoundException($"OpenSSH configuration file not found: {fullPath}", fullPath);
            }
            var rootDirectory = Path.GetDirectoryName(fullPath);
            if (string.IsNullOrEmpty(rootDirectory))
            {
                rootDirectory = Path.GetPathRoot(fullPath) ?? "/";
            }

            var resolver = new Resolver(alias, rootDirectory, allowIncludes: true, validated);
            await resolver
                .LoadFileAsync(fullPath, depth: 0, includeSource: null, includeLine: null, cancellationToken)
                .ConfigureAwait(false);
            return resolver.BuildResult();
        }

        private static ValidatedOverrides ValidateOverrides(OpenSshHostOverrides? overrides)
        {
            if (overrides == null)
            {
                return new ValidatedOverrides(null, null, null, null);
            }

            string? hostName = null;
            if (overrides.HostName != null)
            {
                if (string.IsNullOrWhiteSpace(overrides.HostName))
                {
                    throw new ArgumentException("HostName override must not be empty or whitespace.", nameof(overrides.HostName));
                }
                hostName = overrides.HostName;
            }

            int? port = null;
            if (overrides.Port.HasValue)
            {
                if (overrides.Port is < 1 or > 65535)
                {
                    throw new ArgumentOutOfRangeException(
                        nameof(overrides.Port),
                        overrides.Port,
                        "Port override must be between 1 and 65535."
                    );
                }
                port = overrides.Port;
            }

            string? user = null;
            if (overrides.User != null)
            {
                if (string.IsNullOrWhiteSpace(overrides.User))
                {
                    throw new ArgumentException("User override must not be empty or whitespace.", nameof(overrides.User));
                }
                user = overrides.User;
            }

            string[]? identityFiles = null;
            if (overrides.IdentityFiles != null)
            {
                var list = new List<string>(overrides.IdentityFiles.Count);
                foreach (var identityFile in overrides.IdentityFiles)
                {
                    if (string.IsNullOrWhiteSpace(identityFile))
                    {
                        throw new ArgumentException(
                            "IdentityFiles override entries must not be null, empty, or whitespace.",
                            nameof(overrides.IdentityFiles)
                        );
                    }
                    list.Add(identityFile);
                    if (list.Count > MaxIdentityFiles)
                    {
                        throw new ArgumentException(
                            $"IdentityFiles override cannot contain more than {MaxIdentityFiles} entries.",
                            nameof(overrides.IdentityFiles)
                        );
                    }
                }
                identityFiles = list.ToArray();
            }

            return new ValidatedOverrides(hostName, port, user, identityFiles);
        }

        private sealed record ValidatedOverrides(string? HostName, int? Port, string? User, string[]? IdentityFiles);

        private enum TokenKind
        {
            HostName,
            User,
            IdentityFile,
            Include,
        }

        private sealed record RawIdentityFile(string Value, string SourcePath, int LineNumber);

        private sealed class Resolver
        {
            private const int MaxGlobTraversalEntries = 4096;

            private readonly string _alias;
            private readonly string? _rootDirectory;
            private readonly bool _allowIncludes;
            private readonly string? _overrideHostName;
            private readonly int? _overridePort;
            private readonly string? _overrideUser;
            private readonly string[]? _overrideIdentityFiles;

            private readonly List<RawIdentityFile> _configIdentityFiles = new();
            private readonly HashSet<string> _activeFiles = new(
                OperatingSystem.IsWindows() ? StringComparer.OrdinalIgnoreCase : StringComparer.Ordinal
            );

            private string? _configHostName;
            private int? _configPort;
            private string? _configUserRaw;
            private string _configUserSource = "";
            private int _configUserLine;
            private string? _localHome;
            private string? _localUser;
            private int _filesRead;
            private long _totalBytesRead;
            private bool _isActive = true;

            public Resolver(string alias, string? rootDirectory, bool allowIncludes, ValidatedOverrides overrides)
            {
                _alias = alias;
                _rootDirectory = rootDirectory;
                _allowIncludes = allowIncludes;
                _overrideHostName = overrides.HostName;
                _overridePort = overrides.Port;
                _overrideUser = overrides.User;
                _overrideIdentityFiles = overrides.IdentityFiles;
            }

            public OpenSshHostSettings BuildResult()
            {
                var hostName = _overrideHostName ?? NormalizeHostName(_configHostName ?? _alias);
                var port = _overridePort ?? _configPort ?? DefaultPort;

                string user;
                if (_overrideUser != null)
                {
                    user = _overrideUser;
                }
                else if (_configUserRaw != null)
                {
                    user = ExpandTokens(_configUserRaw, TokenKind.User, "User", _configUserSource, _configUserLine, hostName, port, null);
                    if (string.IsNullOrWhiteSpace(user))
                    {
                        throw Error(_configUserSource, _configUserLine, "User must not be empty or whitespace.");
                    }
                }
                else
                {
                    user = GetLocalUser(null, null, "User");
                }

                var identities = new List<string>();
                if (_overrideIdentityFiles != null)
                {
                    foreach (var identityFile in _overrideIdentityFiles)
                    {
                        if (IsNoneIdentitySentinel(identityFile))
                        {
                            continue;
                        }
                        AddUnique(identities, identityFile);
                    }
                }
                else
                {
                    foreach (var raw in _configIdentityFiles)
                    {
                        var expanded = ExpandTokens(
                            raw.Value,
                            TokenKind.IdentityFile,
                            "IdentityFile",
                            raw.SourcePath,
                            raw.LineNumber,
                            hostName,
                            port,
                            user
                        );
                        expanded = ExpandHome(expanded, "IdentityFile", raw.SourcePath, raw.LineNumber);
                        if (string.IsNullOrWhiteSpace(expanded))
                        {
                            throw Error(raw.SourcePath, raw.LineNumber, "IdentityFile must not be empty or whitespace.");
                        }
                        if (AddUnique(identities, expanded) && identities.Count > MaxIdentityFiles)
                        {
                            throw Error(raw.SourcePath, raw.LineNumber, $"IdentityFile count exceeds the maximum of {MaxIdentityFiles}.");
                        }
                    }
                }

                return new OpenSshHostSettings(hostName, port, user, Array.AsReadOnly(identities.ToArray()));
            }

            private static string NormalizeHostName(string hostName)
            {
                if (IsAddressLiteral(hostName))
                {
                    return hostName;
                }
                return hostName.ToLowerInvariant();
            }

            private static bool IsAddressLiteral(string value)
            {
                if (value.Length == 0)
                {
                    return false;
                }
                if (value.IndexOf('%') >= 0 || value.IndexOf(':') >= 0)
                {
                    return true;
                }
                var allDigitsOrDots = true;
                foreach (var c in value)
                {
                    if ((c < '0' || c > '9') && c != '.')
                    {
                        allDigitsOrDots = false;
                        break;
                    }
                }
                if (allDigitsOrDots)
                {
                    return true;
                }
                return System.Net.IPAddress.TryParse(value, out _);
            }

            private static bool IsNoneIdentitySentinel(string value)
            {
                return string.Equals(value, "none", StringComparison.OrdinalIgnoreCase);
            }

            private static bool AddUnique(List<string> identities, string value)
            {
                foreach (var existing in identities)
                {
                    if (string.Equals(existing, value, StringComparison.Ordinal))
                    {
                        return false;
                    }
                }
                identities.Add(value);
                return true;
            }

            public async ValueTask LoadFileAsync(
                string path,
                int depth,
                string? includeSource,
                int? includeLine,
                CancellationToken cancellationToken
            )
            {
                cancellationToken.ThrowIfCancellationRequested();
                if (depth > MaxIncludeDepth)
                {
                    throw Error(includeSource ?? path, includeLine, $"Include depth exceeds the maximum of {MaxIncludeDepth}.");
                }

                var fullPath = Path.GetFullPath(path);
                if (!_activeFiles.Add(fullPath))
                {
                    throw Error(includeSource ?? fullPath, includeLine, $"Include cycle detected at '{fullPath}'.");
                }
                try
                {
                    if (_filesRead >= MaxConfigFiles)
                    {
                        throw Error(
                            includeSource ?? fullPath,
                            includeLine,
                            $"Configuration file count exceeds the maximum of {MaxConfigFiles}."
                        );
                    }
                    _filesRead++;

                    string text;
                    try
                    {
                        text = await ReadFileTextAsync(fullPath, cancellationToken).ConfigureAwait(false);
                    }
                    catch (FileNotFoundException) when (includeSource != null)
                    {
                        return;
                    }

                    await ProcessTextAsync(text, fullPath, depth, cancellationToken).ConfigureAwait(false);
                }
                finally
                {
                    _activeFiles.Remove(fullPath);
                }
            }

            private async Task<string> ReadFileTextAsync(string path, CancellationToken cancellationToken)
            {
                cancellationToken.ThrowIfCancellationRequested();
                using var stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read, bufferSize: 8192, useAsync: true);
                using var memory = new MemoryStream();
                var buffer = new byte[8192];
                long fileBytes = 0;

                while (true)
                {
                    cancellationToken.ThrowIfCancellationRequested();
                    var remainingPerFile = MaxConfigFileBytes - fileBytes;
                    var toRead = (int)Math.Min(buffer.Length, remainingPerFile + 1);
                    if (toRead <= 0)
                    {
                        break;
                    }
                    var read = await stream.ReadAsync(buffer.AsMemory(0, toRead), cancellationToken).ConfigureAwait(false);
                    if (read == 0)
                    {
                        break;
                    }
                    fileBytes += read;
                    if (fileBytes > MaxConfigFileBytes)
                    {
                        throw Error(path, null, $"Configuration file exceeds the maximum of {MaxConfigFileBytes} bytes.");
                    }
                    if (_totalBytesRead + fileBytes > MaxTotalConfigBytes)
                    {
                        throw Error(path, null, $"Combined configuration size exceeds the maximum of {MaxTotalConfigBytes} bytes.");
                    }
                    memory.Write(buffer, 0, read);
                }
                _totalBytesRead += fileBytes;

                var bytes = memory.GetBuffer();
                var length = (int)memory.Length;
                var offset = 0;
                if (length >= 3 && bytes[0] == 0xEF && bytes[1] == 0xBB && bytes[2] == 0xBF)
                {
                    offset = 3;
                }
                try
                {
                    return new UTF8Encoding(encoderShouldEmitUTF8Identifier: false, throwOnInvalidBytes: true).GetString(
                        bytes,
                        offset,
                        length - offset
                    );
                }
                catch (DecoderFallbackException ex)
                {
                    throw new OpenSshConfigException("Configuration file is not valid UTF-8.", path, null, ex);
                }
            }

            public async ValueTask ProcessTextAsync(string text, string sourcePath, int depth, CancellationToken cancellationToken)
            {
                if (!_allowIncludes && text.Length > MaxTotalConfigBytes)
                {
                    throw Error(sourcePath, null, $"Configuration text exceeds the maximum of {MaxTotalConfigBytes} characters.");
                }

                var lineNumber = 0;
                var position = 0;
                while (position < text.Length)
                {
                    cancellationToken.ThrowIfCancellationRequested();
                    var newline = text.IndexOf('\n', position);
                    var end = newline < 0 ? text.Length : newline;
                    var lineEnd = end;
                    if (lineEnd > position && text[lineEnd - 1] == '\r')
                    {
                        lineEnd--;
                    }
                    lineNumber++;
                    var line = text.AsSpan(position, lineEnd - position);
                    if (line.IndexOf('\0') >= 0)
                    {
                        throw Error(sourcePath, lineNumber, "NUL characters are not allowed in configuration lines.");
                    }
                    var tokens = Tokenize(line, out var tokenError);
                    if (tokens == null)
                    {
                        throw Error(sourcePath, lineNumber, tokenError!);
                    }
                    if (tokens.Count > 0)
                    {
                        await ProcessTokensAsync(tokens, sourcePath, lineNumber, depth, cancellationToken).ConfigureAwait(false);
                    }
                    if (newline < 0)
                    {
                        break;
                    }
                    position = newline + 1;
                }
            }

            private async ValueTask ProcessTokensAsync(
                List<string> tokens,
                string sourcePath,
                int lineNumber,
                int depth,
                CancellationToken cancellationToken
            )
            {
                var keyword = tokens[0];
                if (keyword.Equals("Host", StringComparison.OrdinalIgnoreCase))
                {
                    ApplyHost(tokens, sourcePath, lineNumber);
                    return;
                }
                if (keyword.Equals("Match", StringComparison.OrdinalIgnoreCase))
                {
                    ApplyMatch(tokens, sourcePath, lineNumber);
                    return;
                }
                if (!_isActive)
                {
                    return;
                }

                if (keyword.Equals("HostName", StringComparison.OrdinalIgnoreCase))
                {
                    RequireSingleValue(tokens, "HostName", sourcePath, lineNumber);
                    var value = tokens[1];
                    if (string.IsNullOrWhiteSpace(value))
                    {
                        throw Error(sourcePath, lineNumber, "HostName requires a non-empty argument.");
                    }
                    if (_overrideHostName == null && _configHostName == null)
                    {
                        var expanded = ExpandTokens(value, TokenKind.HostName, "HostName", sourcePath, lineNumber);
                        if (string.IsNullOrWhiteSpace(expanded))
                        {
                            throw Error(sourcePath, lineNumber, "HostName must not be empty or whitespace.");
                        }
                        _configHostName = expanded;
                    }
                    return;
                }
                if (keyword.Equals("Port", StringComparison.OrdinalIgnoreCase))
                {
                    RequireSingleValue(tokens, "Port", sourcePath, lineNumber);
                    var value = tokens[1];
                    if (
                        value.Length == 0
                        || !int.TryParse(value, NumberStyles.None, CultureInfo.InvariantCulture, out var parsedPort)
                        || parsedPort is < 1 or > 65535
                    )
                    {
                        throw Error(sourcePath, lineNumber, $"Invalid Port '{value}'; expected an integer between 1 and 65535.");
                    }
                    _configPort ??= parsedPort;
                    return;
                }
                if (keyword.Equals("User", StringComparison.OrdinalIgnoreCase))
                {
                    RequireSingleValue(tokens, "User", sourcePath, lineNumber);
                    var value = tokens[1];
                    if (string.IsNullOrWhiteSpace(value))
                    {
                        throw Error(sourcePath, lineNumber, "User requires a non-empty argument.");
                    }
                    if (_overrideUser == null && _configUserRaw == null)
                    {
                        ValidateTokens(value, TokenKind.User, "User", sourcePath, lineNumber);
                        _configUserRaw = value;
                        _configUserSource = sourcePath;
                        _configUserLine = lineNumber;
                    }
                    return;
                }
                if (keyword.Equals("IdentityFile", StringComparison.OrdinalIgnoreCase))
                {
                    RequireSingleValue(tokens, "IdentityFile", sourcePath, lineNumber);
                    var value = tokens[1];
                    if (value.Length == 0)
                    {
                        throw Error(sourcePath, lineNumber, "IdentityFile requires a non-empty argument.");
                    }
                    if (_overrideIdentityFiles != null || IsNoneIdentitySentinel(value))
                    {
                        return;
                    }
                    ValidateTokens(value, TokenKind.IdentityFile, "IdentityFile", sourcePath, lineNumber);
                    ValidateHomePrefix(value, "IdentityFile", sourcePath, lineNumber);
                    _configIdentityFiles.Add(new RawIdentityFile(value, sourcePath, lineNumber));
                    return;
                }
                if (keyword.Equals("Include", StringComparison.OrdinalIgnoreCase))
                {
                    await HandleIncludeAsync(tokens, sourcePath, lineNumber, depth, cancellationToken).ConfigureAwait(false);
                }
                // Other value-only directives are intentionally unapplied.
            }

            private void ApplyHost(List<string> tokens, string sourcePath, int lineNumber)
            {
                if (tokens.Count < 2)
                {
                    throw Error(sourcePath, lineNumber, "Host requires at least one pattern.");
                }

                var positiveMatch = false;
                var negatedMatch = false;
                for (var i = 1; i < tokens.Count; i++)
                {
                    var pattern = tokens[i];
                    if (pattern.Length == 0)
                    {
                        throw Error(sourcePath, lineNumber, "Host pattern must not be empty.");
                    }
                    if (pattern[0] == '!')
                    {
                        if (pattern.Length == 1)
                        {
                            throw Error(sourcePath, lineNumber, "Negated Host pattern must not be empty.");
                        }
                        if (WildcardMatch(pattern.AsSpan(1), _alias.AsSpan()))
                        {
                            negatedMatch = true;
                        }
                    }
                    else if (WildcardMatch(pattern.AsSpan(), _alias.AsSpan()))
                    {
                        positiveMatch = true;
                    }
                }
                _isActive = positiveMatch && !negatedMatch;
            }

            private void ApplyMatch(List<string> tokens, string sourcePath, int lineNumber)
            {
                if (tokens.Count == 2 && string.Equals(tokens[1], "all", StringComparison.OrdinalIgnoreCase))
                {
                    _isActive = true;
                    return;
                }
                var condition = tokens.Count < 2 ? "" : " " + string.Join(' ', tokens.GetRange(1, tokens.Count - 1));
                throw Error(
                    sourcePath,
                    lineNumber,
                    $"Match{condition} is not supported; only 'Match all' is accepted and Match commands are never executed."
                );
            }

            private async ValueTask HandleIncludeAsync(
                List<string> tokens,
                string sourcePath,
                int lineNumber,
                int depth,
                CancellationToken cancellationToken
            )
            {
                if (!_allowIncludes)
                {
                    throw Error(
                        sourcePath,
                        lineNumber,
                        "Include is not supported while resolving configuration text; use OpenSshConfig.ResolveFileAsync with an explicit root path."
                    );
                }
                if (tokens.Count < 2)
                {
                    throw Error(sourcePath, lineNumber, "Include requires at least one path.");
                }

                var savedActive = _isActive;
                try
                {
                    for (var i = 1; i < tokens.Count; i++)
                    {
                        cancellationToken.ThrowIfCancellationRequested();
                        if (tokens[i].Length == 0)
                        {
                            throw Error(sourcePath, lineNumber, "Include path must not be empty.");
                        }
                        var expandedTokens = ExpandTokens(tokens[i], TokenKind.Include, "Include", sourcePath, lineNumber);
                        var expandedPath = ExpandHome(expandedTokens, "Include", sourcePath, lineNumber);
                        if (string.IsNullOrWhiteSpace(expandedPath))
                        {
                            throw Error(sourcePath, lineNumber, "Include path must not be empty or whitespace.");
                        }
                        var matches = ExpandIncludePattern(expandedPath, sourcePath, lineNumber, cancellationToken);
                        var remaining = MaxConfigFiles - _filesRead;
                        if (matches.Count > remaining)
                        {
                            throw Error(sourcePath, lineNumber, $"Include exceeds the maximum of {MaxConfigFiles} configuration files.");
                        }
                        foreach (var match in matches)
                        {
                            cancellationToken.ThrowIfCancellationRequested();
                            _isActive = savedActive;
                            try
                            {
                                await LoadFileAsync(match, depth + 1, sourcePath, lineNumber, cancellationToken).ConfigureAwait(false);
                            }
                            finally
                            {
                                _isActive = savedActive;
                            }
                        }
                    }
                }
                finally
                {
                    _isActive = savedActive;
                }
            }

            private List<string> ExpandIncludePattern(
                string pattern,
                string sourcePath,
                int lineNumber,
                CancellationToken cancellationToken
            )
            {
                cancellationToken.ThrowIfCancellationRequested();
                var normalized = pattern.Replace(Path.AltDirectorySeparatorChar, Path.DirectorySeparatorChar);
                if (normalized.IndexOfAny(['*', '?']) < 0)
                {
                    var literal = Path.IsPathFullyQualified(normalized)
                        ? Path.GetFullPath(normalized)
                        : Path.GetFullPath(Path.Combine(_rootDirectory!, normalized));
                    if (File.Exists(literal))
                    {
                        return [literal];
                    }
                    return [];
                }

                string basePath;
                string remainder;
                if (Path.IsPathFullyQualified(normalized))
                {
                    var root = Path.GetPathRoot(normalized) ?? Path.DirectorySeparatorChar.ToString();
                    basePath = root;
                    remainder = normalized.Substring(root.Length);
                }
                else
                {
                    basePath = _rootDirectory!;
                    remainder = normalized;
                }
                var segments = remainder.Split(Path.DirectorySeparatorChar, StringSplitOptions.RemoveEmptyEntries);
                if (segments.Length == 0)
                {
                    return [];
                }

                var results = new List<string>();
                var traversalEntries = 0;
                ExpandIncludeSegments(
                    basePath,
                    segments,
                    0,
                    results,
                    pattern,
                    sourcePath,
                    lineNumber,
                    ref traversalEntries,
                    cancellationToken
                );
                if (results.Count > 1)
                {
                    results.Sort(StringComparer.Ordinal);
                    var distinct = new List<string>(results.Count);
                    string? previous = null;
                    foreach (var result in results)
                    {
                        if (!string.Equals(previous, result, StringComparison.Ordinal))
                        {
                            distinct.Add(result);
                            previous = result;
                        }
                    }
                    return distinct;
                }
                return results;
            }

            private void ExpandIncludeSegments(
                string current,
                string[] segments,
                int index,
                List<string> results,
                string originalPattern,
                string sourcePath,
                int lineNumber,
                ref int traversalEntries,
                CancellationToken cancellationToken
            )
            {
                cancellationToken.ThrowIfCancellationRequested();
                var segment = segments[index];
                var last = index == segments.Length - 1;
                if (segment.IndexOfAny(['*', '?']) < 0)
                {
                    var next = Path.Combine(current, segment);
                    if (last)
                    {
                        if (File.Exists(next))
                        {
                            results.Add(Path.GetFullPath(next));
                            CheckGlobResultLimit(results, originalPattern, sourcePath, lineNumber);
                        }
                    }
                    else if (Directory.Exists(next))
                    {
                        ExpandIncludeSegments(
                            next,
                            segments,
                            index + 1,
                            results,
                            originalPattern,
                            sourcePath,
                            lineNumber,
                            ref traversalEntries,
                            cancellationToken
                        );
                    }
                    return;
                }

                if (!Directory.Exists(current))
                {
                    return;
                }

                var matched = new List<string>();
                try
                {
                    foreach (var entry in Directory.EnumerateFileSystemEntries(current))
                    {
                        cancellationToken.ThrowIfCancellationRequested();
                        traversalEntries++;
                        if (traversalEntries > MaxGlobTraversalEntries)
                        {
                            throw Error(
                                sourcePath,
                                lineNumber,
                                $"Include pattern '{originalPattern}' traversal exceeds the maximum of {MaxGlobTraversalEntries} entries."
                            );
                        }
                        var name = Path.GetFileName(entry);
                        if (name.Length == 0)
                        {
                            continue;
                        }
                        if (name[0] == '.' && segment[0] != '.')
                        {
                            continue;
                        }
                        if (!WildcardMatch(segment.AsSpan(), name.AsSpan()))
                        {
                            continue;
                        }
                        if (last ? !File.Exists(entry) : !Directory.Exists(entry))
                        {
                            continue;
                        }
                        matched.Add(entry);
                        if (matched.Count > MaxConfigFiles)
                        {
                            throw Error(
                                sourcePath,
                                lineNumber,
                                $"Include pattern '{originalPattern}' matched more than {MaxConfigFiles} entries."
                            );
                        }
                    }
                }
                catch (DirectoryNotFoundException)
                {
                    return;
                }

                if (matched.Count > 1)
                {
                    matched.Sort(StringComparer.Ordinal);
                }
                foreach (var entry in matched)
                {
                    cancellationToken.ThrowIfCancellationRequested();
                    if (last)
                    {
                        if (File.Exists(entry))
                        {
                            results.Add(Path.GetFullPath(entry));
                            CheckGlobResultLimit(results, originalPattern, sourcePath, lineNumber);
                        }
                    }
                    else if (Directory.Exists(entry))
                    {
                        ExpandIncludeSegments(
                            entry,
                            segments,
                            index + 1,
                            results,
                            originalPattern,
                            sourcePath,
                            lineNumber,
                            ref traversalEntries,
                            cancellationToken
                        );
                    }
                }
            }

            private void CheckGlobResultLimit(List<string> results, string originalPattern, string sourcePath, int lineNumber)
            {
                if (results.Count > MaxConfigFiles)
                {
                    throw Error(sourcePath, lineNumber, $"Include pattern '{originalPattern}' matched more than {MaxConfigFiles} files.");
                }
            }

            private static void RequireSingleValue(List<string> tokens, string directive, string sourcePath, int lineNumber)
            {
                if (tokens.Count != 2)
                {
                    throw Error(sourcePath, lineNumber, $"{directive} requires exactly one argument.");
                }
            }

            private string ExpandTokens(
                string value,
                TokenKind kind,
                string directive,
                string sourcePath,
                int lineNumber,
                string? hostName = null,
                int? port = null,
                string? remoteUser = null
            )
            {
                if (value.IndexOf("${", StringComparison.Ordinal) >= 0)
                {
                    throw Error(sourcePath, lineNumber, $"Environment variable expansion is not supported in {directive}.");
                }

                var builder = new StringBuilder(value.Length);
                for (var i = 0; i < value.Length; i++)
                {
                    var c = value[i];
                    if (c != '%')
                    {
                        builder.Append(c);
                        continue;
                    }
                    if (i + 1 >= value.Length)
                    {
                        throw Error(sourcePath, lineNumber, $"Incomplete '%' token in {directive}.");
                    }
                    var token = value[++i];
                    builder.Append(ResolveToken(kind, token, directive, sourcePath, lineNumber, hostName, port, remoteUser));
                }
                return builder.ToString();
            }

            private string ResolveToken(
                TokenKind kind,
                char token,
                string directive,
                string sourcePath,
                int lineNumber,
                string? hostName,
                int? port,
                string? remoteUser
            )
            {
                if (token == '%')
                {
                    return "%";
                }

                switch (kind)
                {
                    case TokenKind.HostName:
                        if (token == 'h')
                        {
                            return _alias;
                        }
                        break;
                    case TokenKind.User:
                        switch (token)
                        {
                            case 'd':
                                return GetLocalHome(sourcePath, lineNumber, directive);
                            case 'h':
                                return hostName ?? throw Error(sourcePath, lineNumber, "User host name is not available.");
                            case 'n':
                                return _alias;
                            case 'p':
                                return (port ?? throw Error(sourcePath, lineNumber, "User port is not available.")).ToString(
                                    CultureInfo.InvariantCulture
                                );
                            case 'u':
                                return GetLocalUser(sourcePath, lineNumber, directive);
                        }
                        break;
                    case TokenKind.IdentityFile:
                        switch (token)
                        {
                            case 'd':
                                return GetLocalHome(sourcePath, lineNumber, directive);
                            case 'h':
                                return hostName ?? throw Error(sourcePath, lineNumber, "IdentityFile host name is not available.");
                            case 'n':
                                return _alias;
                            case 'p':
                                return (port ?? throw Error(sourcePath, lineNumber, "IdentityFile port is not available.")).ToString(
                                    CultureInfo.InvariantCulture
                                );
                            case 'r':
                                return remoteUser ?? throw Error(sourcePath, lineNumber, "IdentityFile remote user is not available.");
                            case 'u':
                                return GetLocalUser(sourcePath, lineNumber, directive);
                        }
                        break;
                    case TokenKind.Include:
                        switch (token)
                        {
                            case 'd':
                                return GetLocalHome(sourcePath, lineNumber, directive);
                            case 'n':
                                return _alias;
                            case 'u':
                                return GetLocalUser(sourcePath, lineNumber, directive);
                        }
                        break;
                }

                throw Error(sourcePath, lineNumber, $"Unsupported token '%{token}' in {directive}.");
            }

            private static bool IsAllowedToken(TokenKind kind, char token)
            {
                if (token == '%')
                {
                    return true;
                }
                return kind switch
                {
                    TokenKind.HostName => token == 'h',
                    TokenKind.User => token is 'd' or 'h' or 'n' or 'p' or 'u',
                    TokenKind.IdentityFile => token is 'd' or 'h' or 'n' or 'p' or 'r' or 'u',
                    TokenKind.Include => token is 'd' or 'n' or 'u',
                    _ => false,
                };
            }

            private static void ValidateTokens(string value, TokenKind kind, string directive, string sourcePath, int lineNumber)
            {
                if (value.IndexOf("${", StringComparison.Ordinal) >= 0)
                {
                    throw Error(sourcePath, lineNumber, $"Environment variable expansion is not supported in {directive}.");
                }
                for (var i = 0; i < value.Length; i++)
                {
                    if (value[i] != '%')
                    {
                        continue;
                    }
                    if (i + 1 >= value.Length)
                    {
                        throw Error(sourcePath, lineNumber, $"Incomplete '%' token in {directive}.");
                    }
                    var token = value[++i];
                    if (!IsAllowedToken(kind, token))
                    {
                        throw Error(sourcePath, lineNumber, $"Unsupported token '%{token}' in {directive}.");
                    }
                }
            }

            private string ExpandHome(string value, string directive, string sourcePath, int lineNumber)
            {
                ValidateHomePrefix(value, directive, sourcePath, lineNumber);
                if (value.Length == 0 || value[0] != '~')
                {
                    return value;
                }
                var home = GetLocalHome(sourcePath, lineNumber, directive);
                if (value.Length == 1)
                {
                    return home;
                }
                var rest = value.Substring(2).TrimStart(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar);
                return rest.Length == 0 ? home : Path.Combine(home, rest);
            }

            private static void ValidateHomePrefix(string value, string directive, string sourcePath, int lineNumber)
            {
                if (value.Length == 0 || value[0] != '~')
                {
                    return;
                }
                var separator = Path.DirectorySeparatorChar;
                if (value.Length == 1 || value[1] == '/' || (separator != '/' && value[1] == separator))
                {
                    return;
                }
                throw Error(sourcePath, lineNumber, $"Unsupported home directory syntax in {directive}; only '~/' is supported.");
            }

            private string GetLocalUser(string? sourcePath, int? lineNumber, string directive)
            {
                if (_localUser == null)
                {
                    var user = Environment.UserName;
                    if (string.IsNullOrEmpty(user))
                    {
                        throw Error(sourcePath, lineNumber, $"Local username is unavailable for {directive}.");
                    }
                    _localUser = user;
                }
                return _localUser;
            }

            private string GetLocalHome(string sourcePath, int lineNumber, string directive)
            {
                if (_localHome == null)
                {
                    var home = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
                    if (string.IsNullOrEmpty(home))
                    {
                        throw Error(sourcePath, lineNumber, $"Local home directory is unavailable for {directive}.");
                    }
                    _localHome = home;
                }
                return _localHome;
            }

            private static List<string>? Tokenize(ReadOnlySpan<char> line, out string? error)
            {
                error = null;
                var tokens = new List<string>();
                var index = 0;
                while (true)
                {
                    while (index < line.Length && char.IsWhiteSpace(line[index]))
                    {
                        index++;
                    }
                    if (index >= line.Length || line[index] == '#')
                    {
                        break;
                    }
                    if (line[index] == '=' && tokens.Count <= 1)
                    {
                        index++;
                        continue;
                    }

                    var builder = new StringBuilder();
                    var hasContent = false;
                    var quote = '\0';
                    while (index < line.Length)
                    {
                        var c = line[index];
                        if (quote == '\0' && char.IsWhiteSpace(c))
                        {
                            break;
                        }
                        // '=' separates only the leading keyword; values may contain '=' unquoted.
                        if (quote == '\0' && c == '=' && tokens.Count == 0)
                        {
                            index++;
                            break;
                        }
                        if (c == '\\')
                        {
                            hasContent = true;
                            if (index + 1 < line.Length)
                            {
                                var next = line[index + 1];
                                if (next is '\'' or '"' or '\\' || (quote == '\0' && next == ' '))
                                {
                                    builder.Append(next);
                                    index += 2;
                                    continue;
                                }
                            }
                            builder.Append(c);
                            index++;
                            continue;
                        }
                        if (quote == '\0' && (c == '"' || c == '\''))
                        {
                            hasContent = true;
                            quote = c;
                            index++;
                            continue;
                        }
                        if (quote != '\0' && c == quote)
                        {
                            quote = '\0';
                            index++;
                            continue;
                        }
                        hasContent = true;
                        builder.Append(c);
                        index++;
                    }
                    if (quote != '\0')
                    {
                        error = "Unterminated quote.";
                        return null;
                    }
                    if (hasContent)
                    {
                        tokens.Add(builder.ToString());
                    }
                }
                return tokens;
            }

            private static bool WildcardMatch(ReadOnlySpan<char> pattern, ReadOnlySpan<char> text)
            {
                var p = 0;
                var t = 0;
                var star = -1;
                var match = 0;
                while (t < text.Length)
                {
                    if (p < pattern.Length && pattern[p] == '*')
                    {
                        while (p < pattern.Length && pattern[p] == '*')
                        {
                            p++;
                        }
                        if (p == pattern.Length)
                        {
                            return true;
                        }
                        star = p - 1;
                        match = t;
                        continue;
                    }
                    if (p < pattern.Length && (pattern[p] == '?' || pattern[p] == text[t]))
                    {
                        p++;
                        t++;
                        continue;
                    }
                    if (star >= 0)
                    {
                        p = star + 1;
                        t = ++match;
                        continue;
                    }
                    return false;
                }
                while (p < pattern.Length && pattern[p] == '*')
                {
                    p++;
                }
                return p == pattern.Length;
            }

            private static OpenSshConfigException Error(string? sourcePath, int? lineNumber, string message)
            {
                return new OpenSshConfigException(message, sourcePath, lineNumber);
            }
        }
    }
}
