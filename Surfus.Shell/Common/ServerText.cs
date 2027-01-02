using System;
using System.Linq;

namespace Surfus.Shell
{
    internal static class ServerText
    {
        private const int MaxDisplayedLength = 256;

        public static string Sanitize(string? text)
        {
            if (string.IsNullOrEmpty(text))
            {
                return string.Empty;
            }
            // Keep server-controlled text from injecting terminal escapes and cap error message payloads.
            var sanitized = new string(text.Select(ch => char.IsControl(ch) ? ' ' : ch).ToArray()).Trim();
            return sanitized.Length <= MaxDisplayedLength ? sanitized : sanitized[..MaxDisplayedLength] + "...";
        }
    }
}
