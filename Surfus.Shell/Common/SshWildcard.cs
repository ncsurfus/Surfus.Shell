using System;

namespace Surfus.Shell
{
    /// <summary>
    /// Matches OpenSSH host patterns with '*' and '?' wildcards without backtracking.
    /// </summary>
    internal static class SshWildcard
    {
        internal static bool Matches(string value, string pattern, bool ignoreCase)
        {
            var valueIndex = 0;
            var patternIndex = 0;
            var starIndex = -1;
            var matchIndex = 0;

            while (valueIndex < value.Length)
            {
                if (
                    patternIndex < pattern.Length
                    && (pattern[patternIndex] == '?' || CharsEqual(pattern[patternIndex], value[valueIndex], ignoreCase))
                )
                {
                    valueIndex++;
                    patternIndex++;
                }
                else if (patternIndex < pattern.Length && pattern[patternIndex] == '*')
                {
                    starIndex = patternIndex++;
                    matchIndex = valueIndex;
                }
                else if (starIndex != -1)
                {
                    patternIndex = starIndex + 1;
                    valueIndex = ++matchIndex;
                }
                else
                {
                    return false;
                }
            }

            while (patternIndex < pattern.Length && pattern[patternIndex] == '*')
            {
                patternIndex++;
            }
            return patternIndex == pattern.Length;
        }

        private static bool CharsEqual(char left, char right, bool ignoreCase) =>
            ignoreCase ? char.ToLowerInvariant(left) == char.ToLowerInvariant(right) : left == right;
    }
}
