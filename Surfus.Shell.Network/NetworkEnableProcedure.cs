using System;
using System.Text.RegularExpressions;

namespace Surfus.Shell.Network;

/// <summary>
/// Describes how a profile enters privileged mode, including the command used and
/// the pattern that recognizes a password prompt.
/// </summary>
public sealed class NetworkEnableProcedure
{
    /// <summary>Matches a case-insensitive password prompt at the end of buffered output.</summary>
    public const string DefaultPasswordPromptPattern = @"^[ \t]*(?i:password)(?:[ \t]*:)?[ \t]*\r?$";

    /// <summary>Creates an enable procedure from the enable command and password prompt pattern.</summary>
    public NetworkEnableProcedure(string command, string passwordPromptPattern = DefaultPasswordPromptPattern)
    {
        NetworkCommandText.Validate(command, nameof(command));
        ArgumentException.ThrowIfNullOrWhiteSpace(passwordPromptPattern);

        Regex passwordPromptRegex;
        try
        {
            passwordPromptRegex = new Regex(passwordPromptPattern, PromptMatcher.PromptOptions, TimeSpan.FromSeconds(5));
        }
        catch (ArgumentException ex)
        {
            throw new ArgumentException("Password prompt pattern is not a valid regular expression.", nameof(passwordPromptPattern), ex);
        }

        Command = command;
        PasswordPromptPattern = passwordPromptPattern;
        PasswordPromptRegex = passwordPromptRegex;
    }

    /// <summary>The command that requests privileged mode.</summary>
    public string Command { get; }

    /// <summary>The pattern that recognizes the enable password prompt.</summary>
    public string PasswordPromptPattern { get; }

    internal Regex PasswordPromptRegex { get; }
}
