using System;
using System.Diagnostics;
using System.Linq;
using System.Text;
using System.Text.RegularExpressions;
using Surfus.Shell.Network.Exceptions;

namespace Surfus.Shell.Network;

internal sealed class PromptMatcher
{
    internal const RegexOptions PromptOptions = RegexOptions.Multiline | RegexOptions.CultureInvariant;
    private static readonly TimeSpan RegexTimeout = TimeSpan.FromSeconds(5);
    private static readonly TimeSpan ErrorMatchTimeout = TimeSpan.FromSeconds(5);

    private readonly PromptPatternEntry[] _patterns;
    private readonly Regex[] _errorRegexes;
    private readonly string _promptRegexText;
    private readonly string? _enableRegexText;
    private readonly Regex? _enablePasswordRegex;

    public PromptMatcher(NetworkDeviceProfile profile)
    {
        var name = profile.Name;
        if (string.IsNullOrWhiteSpace(name))
            throw new ArgumentException("Profile must define a non-empty Name.", nameof(profile));

        var patterns = profile.PromptPatterns;
        if (patterns == null || patterns.Count == 0)
            throw new ArgumentException($"Profile '{name}' must define at least one prompt pattern.", nameof(profile));

        _patterns = new PromptPatternEntry[patterns.Count];
        for (var i = 0; i < patterns.Count; i++)
        {
            var pattern = patterns[i] ?? throw new ArgumentException($"Profile '{name}' prompt patterns cannot be null.", nameof(profile));
            _patterns[i] = new PromptPatternEntry(pattern, pattern.CompiledRegex);
        }

        _promptRegexText = BuildRegex(null);

        var enable = profile.EnableProcedure;
        if (enable != null)
        {
            if (!_patterns.Any(entry => entry.Pattern.Mode == NetworkDeviceMode.Privileged))
                throw new ArgumentException(
                    $"Profile '{name}' defines an enable procedure but has no Privileged prompt pattern.",
                    nameof(profile)
                );

            _enablePasswordRegex = enable.PasswordPromptRegex;
            _enableRegexText = BuildRegex(enable.PasswordPromptPattern);
        }

        if (profile.ConfigurationProcedure != null && !_patterns.Any(entry => entry.Pattern.Mode == NetworkDeviceMode.Configuration))
            throw new ArgumentException(
                $"Profile '{name}' defines a configuration procedure but has no Configuration prompt pattern.",
                nameof(profile)
            );

        var errorPatterns = profile.CommandErrorPatterns;
        if (errorPatterns == null)
        {
            _errorRegexes = Array.Empty<Regex>();
            return;
        }

        _errorRegexes = new Regex[errorPatterns.Count];
        for (var i = 0; i < errorPatterns.Count; i++)
        {
            var pattern = errorPatterns[i];
            if (string.IsNullOrWhiteSpace(pattern))
                throw new ArgumentException($"Profile '{name}' command error patterns must be non-empty.", nameof(profile));

            try
            {
                _errorRegexes[i] = new Regex(pattern, PromptOptions, RegexTimeout);
            }
            catch (ArgumentException ex)
            {
                throw new ArgumentException($"Profile '{name}' has an invalid command error pattern.", nameof(profile), ex);
            }
        }
    }

    public string PromptRegexText => _promptRegexText;

    public string EnableRegexText =>
        _enableRegexText ?? throw new InvalidOperationException("Profile does not define an enable procedure.");

    public NetworkDevicePrompt? TryGetPrompt(Match match)
    {
        try
        {
            foreach (var entry in _patterns)
            {
                var patternMatch = entry.Regex.Match(match.Value);
                if (IsFullMatch(patternMatch, match.Value))
                {
                    return new NetworkDevicePrompt(
                        patternMatch.Groups["prompt"].Value,
                        patternMatch.Groups["hostname"].Value,
                        entry.Pattern.Mode
                    );
                }
            }

            return null;
        }
        catch (RegexMatchTimeoutException)
        {
            throw new NetworkDeviceException("Timed out while matching device prompt output.");
        }
    }

    public NetworkDevicePrompt RequirePrompt(Match match) =>
        TryGetPrompt(match) ?? throw new NetworkDeviceException("Device output matched a prompt pattern without a prompt value.");

    public bool IsPasswordPrompt(Match match)
    {
        if (_enablePasswordRegex == null)
            return false;

        try
        {
            return IsFullMatch(_enablePasswordRegex.Match(match.Value), match.Value);
        }
        catch (RegexMatchTimeoutException)
        {
            throw new NetworkDeviceException("Timed out while matching device password prompt output.");
        }
    }

    public string? FindError(string output)
    {
        string? matched = null;
        var bestIndex = int.MaxValue;
        var stopwatch = Stopwatch.StartNew();
        foreach (var regex in _errorRegexes)
        {
            if (stopwatch.Elapsed > ErrorMatchTimeout)
                throw new NetworkDeviceException("Timed out while matching command output against the profile's error patterns.");

            Match match;
            try
            {
                match = regex.Match(output);
            }
            catch (RegexMatchTimeoutException)
            {
                throw new NetworkDeviceException("Timed out while matching command output against the profile's error patterns.");
            }

            if (match.Success && match.Index < bestIndex)
            {
                bestIndex = match.Index;
                matched = match.Value.Trim();
            }
        }

        return matched;
    }

    private string BuildRegex(string? passwordPromptPattern)
    {
        var builder = new StringBuilder();
        builder.Append("(?:");
        for (var i = 0; i < _patterns.Length; i++)
        {
            if (i > 0)
                builder.Append('|');
            builder.Append("(?:").Append(_patterns[i].Pattern.Pattern).Append(")");
        }

        if (passwordPromptPattern != null)
            builder.Append("|(?:").Append(passwordPromptPattern).Append(")");

        builder.Append(")(?=\\z)");
        return builder.ToString();
    }

    private static bool IsFullMatch(Match match, string value) => match.Success && match.Index == 0 && match.Length == value.Length;

    private sealed record PromptPatternEntry(NetworkPromptPattern Pattern, Regex Regex);
}
