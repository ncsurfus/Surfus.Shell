using System;

namespace Surfus.Shell.Network;

internal static class NetworkCommandText
{
    public static void Validate(string command, string paramName)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(command, paramName);
        foreach (var character in command)
        {
            if (IsControlOrLineSeparator(character))
                throw new ArgumentException("Command must be a single line without control characters.", paramName);
        }
    }

    public static void ValidatePassword(string password, string paramName)
    {
        foreach (var character in password)
        {
            if (IsControlOrLineSeparator(character))
                throw new ArgumentException("Enable password must not contain control characters.", paramName);
        }
    }

    private static bool IsControlOrLineSeparator(char character) =>
        char.IsControl(character) || character is '\u2028' or '\u2029' or '\u0085';
}
