using System;
using System.Linq;
using System.Text.RegularExpressions;

namespace Surfus.Shell.Network;

/// <summary>
/// A prompt regular expression for one CLI mode. The pattern must define named
/// groups <c>prompt</c> (the exact prompt text) and <c>hostname</c>.
/// </summary>
public sealed class NetworkPromptPattern
{
    private static readonly TimeSpan PatternTimeout = TimeSpan.FromSeconds(5);

    /// <summary>Creates a prompt pattern for a CLI mode.</summary>
    public NetworkPromptPattern(NetworkDeviceMode mode, string pattern)
    {
        if (!Enum.IsDefined(mode))
            throw new ArgumentOutOfRangeException(nameof(mode), mode, "Prompt mode is not defined.");

        ArgumentException.ThrowIfNullOrWhiteSpace(pattern);

        Regex regex;
        try
        {
            regex = new Regex(pattern, PromptMatcher.PromptOptions, PatternTimeout);
        }
        catch (ArgumentException ex)
        {
            throw new ArgumentException("Prompt pattern is not a valid regular expression.", nameof(pattern), ex);
        }

        var groupNames = regex.GetGroupNames();
        if (!groupNames.Contains("prompt", StringComparer.Ordinal))
            throw new ArgumentException("Prompt pattern must contain a named group 'prompt' for the full prompt.", nameof(pattern));
        if (!groupNames.Contains("hostname", StringComparer.Ordinal))
            throw new ArgumentException("Prompt pattern must contain a named group 'hostname' for the device hostname.", nameof(pattern));

        Mode = mode;
        Pattern = pattern;
        CompiledRegex = regex;
    }

    /// <summary>The CLI mode represented by this prompt.</summary>
    public NetworkDeviceMode Mode { get; }

    /// <summary>The regular expression that matches this prompt.</summary>
    public string Pattern { get; }

    internal Regex CompiledRegex { get; }
}
