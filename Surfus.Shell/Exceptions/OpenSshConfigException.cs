using System;

namespace Surfus.Shell.Exceptions
{
    /// <summary>
    /// Reports an invalid or unsupported OpenSSH configuration file or value.
    /// </summary>
    public sealed class OpenSshConfigException : Exception
    {
        /// <summary>
        /// Creates a configuration error with optional source path and one-based line number.
        /// </summary>
        public OpenSshConfigException(string message, string? sourcePath = null, int? lineNumber = null)
            : this(message, sourcePath, lineNumber, null) { }

        /// <summary>
        /// Creates a configuration error with optional source path, line number, and inner exception.
        /// </summary>
        public OpenSshConfigException(string message, string? sourcePath, int? lineNumber, Exception? innerException)
            : base(Format(message, sourcePath, lineNumber), innerException)
        {
            SourcePath = sourcePath;
            LineNumber = lineNumber;
        }

        /// <summary>
        /// The configuration file path, or a text marker for in-memory configuration.
        /// </summary>
        public string? SourcePath { get; }

        /// <summary>
        /// The one-based line number in <see cref="SourcePath"/> when known.
        /// </summary>
        public int? LineNumber { get; }

        private static string Format(string message, string? sourcePath, int? lineNumber)
        {
            if (lineNumber.HasValue)
            {
                return $"{(string.IsNullOrEmpty(sourcePath) ? "(config)" : sourcePath)} line {lineNumber.Value}: {message}";
            }
            return string.IsNullOrEmpty(sourcePath) ? message : $"{sourcePath}: {message}";
        }
    }
}
