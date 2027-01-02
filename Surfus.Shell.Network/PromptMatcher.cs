using System;
using System.Diagnostics;
using System.Linq;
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
            _patterns[i] = new PromptPatternEntry(pattern, EndAnchored(pattern.Pattern));
        }

        var enable = profile.EnableProcedure;
        if (enable != null)
        {
            if (!_patterns.Any(entry => entry.Pattern.Mode == NetworkDeviceMode.Privileged))
                throw new ArgumentException(
                    $"Profile '{name}' defines an enable procedure but has no Privileged prompt pattern.",
                    nameof(profile)
                );

            _enablePasswordRegex = EndAnchored(enable.PasswordPromptPattern);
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

    public PromptMatch? MatchPrompt(string text, bool includePasswordPrompt = false, Func<string, Match, bool>? acceptMatch = null)
    {
        PromptMatch? best = null;
        var bestIndex = int.MaxValue;
        var bestOrder = int.MaxValue;

        try
        {
            for (var i = 0; i < _patterns.Length; i++)
                Consider(_patterns[i].Regex.Match(text), _patterns[i].Pattern, i);

            if (includePasswordPrompt && _enablePasswordRegex != null)
                Consider(_enablePasswordRegex.Match(text), null, _patterns.Length);
        }
        catch (RegexMatchTimeoutException)
        {
            throw new NetworkDeviceException("Timed out while matching device prompt output.");
        }

        if (best != null && acceptMatch != null && !acceptMatch(text, best.Match))
            return null;

        return best;

        void Consider(Match match, NetworkPromptPattern? pattern, int order)
        {
            if (!match.Success)
                return;
            if (match.Index > bestIndex || (match.Index == bestIndex && order >= bestOrder))
                return;

            best = new PromptMatch(match, pattern);
            bestIndex = match.Index;
            bestOrder = order;
        }
    }

    public NetworkDevicePrompt RequirePrompt(PromptMatch match)
    {
        if (match.IsPasswordPrompt)
            throw new NetworkDeviceException("Device output matched a prompt pattern without a prompt value.");

        return new NetworkDevicePrompt(match.Match.Groups["prompt"].Value, match.Match.Groups["hostname"].Value, match.Pattern!.Mode);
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

    private static Regex EndAnchored(string pattern)
    {
        try
        {
            return new Regex($"(?:{pattern})(?=\\z)", PromptOptions, RegexTimeout);
        }
        catch (ArgumentException ex)
        {
            throw new ArgumentException("Prompt pattern is not a valid regular expression.", nameof(pattern), ex);
        }
    }

    private sealed record PromptPatternEntry(NetworkPromptPattern Pattern, Regex Regex);
}

internal sealed record PromptMatch(Match Match, NetworkPromptPattern? Pattern)
{
    public bool IsPasswordPrompt => Pattern is null;
}
