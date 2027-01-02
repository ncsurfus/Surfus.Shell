using System;
using System.Collections.Generic;
using System.Text;

namespace Surfus.Shell.Yang.Generator
{
    internal static class Naming
    {
        private static readonly HashSet<string> ReservedPropertyNames = new(StringComparer.Ordinal)
        {
            "ToXml",
            "FromXml",
            "FromXmlProjected",
            "ToXmlElements",
            "ToSubtreeFilter",
            "ToSubtreeMatchFilter",
            "ToString",
            "Equals",
            "GetHashCode",
            "GetType",
            "MemberwiseClone",
            "Finalize",
            "ReferenceEquals",
        };

        private static readonly HashSet<string> CSharpKeywords = new(StringComparer.Ordinal)
        {
            "abstract",
            "as",
            "base",
            "bool",
            "break",
            "byte",
            "case",
            "catch",
            "char",
            "checked",
            "class",
            "const",
            "continue",
            "decimal",
            "default",
            "delegate",
            "do",
            "double",
            "else",
            "enum",
            "event",
            "explicit",
            "extern",
            "false",
            "finally",
            "fixed",
            "float",
            "for",
            "foreach",
            "goto",
            "if",
            "implicit",
            "in",
            "int",
            "interface",
            "internal",
            "is",
            "lock",
            "long",
            "namespace",
            "new",
            "null",
            "object",
            "operator",
            "out",
            "override",
            "params",
            "private",
            "protected",
            "public",
            "readonly",
            "ref",
            "return",
            "sbyte",
            "sealed",
            "short",
            "sizeof",
            "stackalloc",
            "static",
            "string",
            "struct",
            "switch",
            "this",
            "throw",
            "true",
            "try",
            "typeof",
            "uint",
            "ulong",
            "unchecked",
            "unsafe",
            "ushort",
            "using",
            "virtual",
            "void",
            "volatile",
            "while",
        };

        public static string ToPascalCase(string value)
        {
            var builder = new StringBuilder(value.Length);
            var capitalize = true;
            foreach (var character in value)
            {
                var isLetter = (character >= 'a' && character <= 'z') || (character >= 'A' && character <= 'Z');
                var isDigit = character >= '0' && character <= '9';
                if (isLetter || isDigit)
                {
                    if (builder.Length == 0 && isDigit)
                    {
                        builder.Append("Value");
                    }
                    builder.Append(capitalize ? char.ToUpperInvariant(character) : character);
                    capitalize = false;
                }
                else
                {
                    capitalize = true;
                }
            }
            if (builder.Length == 0)
            {
                return "Value";
            }
            return builder.ToString();
        }

        public static string ToPropertyName(string yangName)
        {
            var name = ToPascalCase(yangName);
            if (ReservedPropertyNames.Contains(name))
            {
                name += "Value";
            }
            return name;
        }

        public static string ToEnumMemberName(string yangName, string enumName, HashSet<string> usedNames)
        {
            var name = ToPascalCase(yangName);
            if (name == enumName)
            {
                name += "Value";
            }
            var candidate = name;
            var suffix = 2;
            while (!usedNames.Add(candidate))
            {
                candidate = name + suffix;
                suffix++;
            }
            return candidate;
        }

        public static string ToNamespaceSegment(string value)
        {
            var builder = new StringBuilder(value.Length);
            var capitalize = true;
            foreach (var character in value)
            {
                var isLetter = (character >= 'a' && character <= 'z') || (character >= 'A' && character <= 'Z');
                var isDigit = character >= '0' && character <= '9';
                if (isLetter || isDigit)
                {
                    builder.Append(capitalize ? char.ToUpperInvariant(character) : character);
                    capitalize = false;
                }
                else
                {
                    capitalize = true;
                }
            }
            if (builder.Length == 0)
            {
                return "Module";
            }
            var result = builder.ToString();
            if (result[0] >= '0' && result[0] <= '9')
            {
                result = "Module" + result;
            }
            if (CSharpKeywords.Contains(result.ToLowerInvariant()))
            {
                result += "Module";
            }
            return result;
        }

        public static string SanitizeNamespace(string? rootNamespace)
        {
            var root = string.IsNullOrWhiteSpace(rootNamespace) ? "Surfus.Shell.Yang.Generated" : rootNamespace!.Trim();
            var segments = root.Split('.');
            var result = new List<string>();
            foreach (var rawSegment in segments)
            {
                var segment = rawSegment.Trim();
                if (segment.Length == 0)
                {
                    continue;
                }
                if (IsValidNamespaceSegment(segment))
                {
                    result.Add(segment);
                }
                else
                {
                    result.Add(ToNamespaceSegment(segment));
                }
            }
            if (result.Count == 0)
            {
                return "Surfus.Shell.Yang.Generated";
            }
            return string.Join(".", result);
        }

        public static string GetModuleNamespace(string rootNamespace, string moduleName)
        {
            return SanitizeNamespace(rootNamespace) + "." + ToNamespaceSegment(moduleName);
        }

        public static string StringLiteral(string? value)
        {
            if (value is null)
            {
                return "null";
            }
            var builder = new StringBuilder(value.Length + 2);
            builder.Append('"');
            foreach (var character in value)
            {
                switch (character)
                {
                    case '\\':
                        builder.Append("\\\\");
                        break;
                    case '"':
                        builder.Append("\\\"");
                        break;
                    case '\n':
                        builder.Append("\\n");
                        break;
                    case '\r':
                        builder.Append("\\r");
                        break;
                    case '\t':
                        builder.Append("\\t");
                        break;
                    default:
                        if (
                            character < 0x20
                            || char.IsControl(character)
                            || char.IsSurrogate(character)
                            || character == '\u2028'
                            || character == '\u2029'
                        )
                        {
                            builder.Append("\\u");
                            builder.Append(((int)character).ToString("x4"));
                        }
                        else
                        {
                            builder.Append(character);
                        }
                        break;
                }
            }
            builder.Append('"');
            return builder.ToString();
        }

        private static bool IsValidNamespaceSegment(string segment)
        {
            if (segment.Length == 0)
            {
                return false;
            }
            var first = segment[0];
            if (!((first >= 'a' && first <= 'z') || (first >= 'A' && first <= 'Z') || first == '_'))
            {
                return false;
            }
            foreach (var character in segment)
            {
                if (
                    !(
                        (character >= 'a' && character <= 'z')
                        || (character >= 'A' && character <= 'Z')
                        || (character >= '0' && character <= '9')
                        || character == '_'
                    )
                )
                {
                    return false;
                }
            }
            return !CSharpKeywords.Contains(segment);
        }
    }
}
