using System;
using System.Collections.Generic;
using System.Text;
using System.Threading;
using Microsoft.CodeAnalysis;
using Microsoft.CodeAnalysis.Text;

namespace Surfus.Shell.Yang.Generator
{
    internal sealed class YangSourceFile
    {
        private readonly int[] _lineStarts;

        public YangSourceFile(string filePath, string text)
        {
            FilePath = filePath;
            Text = text;
            var starts = new List<int> { 0 };
            for (var i = 0; i < text.Length; i++)
            {
                if (text[i] == '\n')
                {
                    starts.Add(i + 1);
                }
            }
            _lineStarts = starts.ToArray();
        }

        public string FilePath { get; }
        public string Text { get; }

        public int GetColumn(int offset)
        {
            var clamped = Clamp(offset);
            var line = FindLine(clamped);
            return clamped - _lineStarts[line];
        }

        public Location LocationAt(int offset)
        {
            var clamped = Clamp(offset);
            var line = FindLine(clamped);
            var column = clamped - _lineStarts[line];
            var position = new LinePosition(line, column);
            return Location.Create(FilePath, new TextSpan(clamped, 0), new LinePositionSpan(position, position));
        }

        private int Clamp(int offset) =>
            offset < 0 ? 0
            : offset > Text.Length ? Text.Length
            : offset;

        private int FindLine(int offset)
        {
            var low = 0;
            var high = _lineStarts.Length - 1;
            while (low <= high)
            {
                var middle = low + ((high - low) / 2);
                if (_lineStarts[middle] <= offset)
                {
                    low = middle + 1;
                }
                else
                {
                    high = middle - 1;
                }
            }
            return high < 0 ? 0 : high;
        }
    }

    internal sealed class YangStatement
    {
        public YangStatement(string keyword, string? argument, int offset, List<YangStatement> children, YangSourceFile source)
        {
            Keyword = keyword;
            Argument = argument;
            Offset = offset;
            Children = children;
            Source = source;
        }

        public string Keyword { get; }
        public string? Argument { get; }
        public int Offset { get; }
        public List<YangStatement> Children { get; }
        public YangSourceFile Source { get; }

        private Location? _location;

        public bool IsExtension => Keyword.IndexOf(':') >= 0;

        public Location Location => _location ??= Source.LocationAt(Offset);

        public YangStatement? Child(string keyword)
        {
            foreach (var child in Children)
            {
                if (child.Keyword == keyword)
                {
                    return child;
                }
            }
            return null;
        }

        public IEnumerable<YangStatement> ChildrenNamed(string keyword)
        {
            foreach (var child in Children)
            {
                if (child.Keyword == keyword)
                {
                    yield return child;
                }
            }
        }
    }

    internal sealed class YangParser
    {
        private const int MaxNestingDepth = 128;
        private const int MaxDiagnostics = 1000;
        private readonly YangSourceFile _source;
        private readonly string _text;
        private readonly CancellationToken _cancellationToken;
        private readonly List<Diagnostic> _diagnostics = new();
        private int _index;
        private int _depth;

        private YangParser(YangSourceFile source, CancellationToken cancellationToken)
        {
            _source = source;
            _text = source.Text;
            _cancellationToken = cancellationToken;
        }

        public static YangStatement? Parse(
            string text,
            string filePath,
            List<Diagnostic> diagnostics,
            CancellationToken cancellationToken = default
        )
        {
            return Parse(new YangSourceFile(filePath, text), diagnostics, cancellationToken);
        }

        public static YangStatement? Parse(
            YangSourceFile source,
            List<Diagnostic> diagnostics,
            CancellationToken cancellationToken = default
        )
        {
            var parser = new YangParser(source, cancellationToken);
            var statements = parser.ParseStatements(insideBlock: false);
            diagnostics.AddRange(parser._diagnostics);
            if (statements.Count == 0)
            {
                if (parser._diagnostics.Count == 0)
                {
                    diagnostics.Add(
                        YangDiagnostics.Create(
                            YangDiagnostics.SyntaxError,
                            source.LocationAt(0),
                            "The YANG file does not contain a statement."
                        )
                    );
                }
                return null;
            }
            if (statements.Count > 1)
            {
                diagnostics.Add(
                    YangDiagnostics.Create(
                        YangDiagnostics.SyntaxError,
                        statements[1].Location,
                        "A YANG file must contain exactly one top-level module or submodule statement."
                    )
                );
            }
            return statements[0];
        }

        private List<YangStatement> ParseStatements(bool insideBlock)
        {
            var statements = new List<YangStatement>();
            while (true)
            {
                _cancellationToken.ThrowIfCancellationRequested();
                SkipTrivia();
                if (_index >= _text.Length)
                {
                    if (insideBlock)
                    {
                        Error("Expected '}' before end of file.");
                    }
                    return statements;
                }
                if (_text[_index] == '}')
                {
                    if (!insideBlock)
                    {
                        Error("Unexpected '}'.");
                        Continue();
                        continue;
                    }
                    Continue();
                    return statements;
                }

                SkipTrivia();
                var statement = ParseStatement();
                if (statement is not null)
                {
                    statements.Add(statement);
                }
            }
        }

        private YangStatement? ParseStatement()
        {
            var keywordOffset = _index;
            var keyword = ReadKeyword();
            if (keyword is null)
            {
                Error($"Expected a YANG statement keyword, found '{CurrentChar}'.");
                RecoverFromBadStatement();
                return null;
            }

            SkipTrivia();
            string? argument = null;
            if (_index < _text.Length && !IsStatementDelimiter(_text[_index]))
            {
                argument = ReadArgument();
            }

            SkipTrivia();
            if (_index >= _text.Length)
            {
                Error($"Statement '{keyword}' is missing ';' or '{{'.");
                return new YangStatement(keyword, argument, keywordOffset, new List<YangStatement>(), _source);
            }

            var delimiter = _text[_index];
            if (delimiter == ';')
            {
                Continue();
                return new YangStatement(keyword, argument, keywordOffset, new List<YangStatement>(), _source);
            }
            if (delimiter == '{')
            {
                Continue();
                var children = ParseBlock();
                return new YangStatement(keyword, argument, keywordOffset, children, _source);
            }
            if (delimiter == '}')
            {
                Error($"Statement '{keyword}' is missing ';' or '{{' before '}}'.");
                return new YangStatement(keyword, argument, keywordOffset, new List<YangStatement>(), _source);
            }

            Error($"Statement '{keyword}' is missing ';' or '{{'.");
            RecoverFromBadStatement();
            return new YangStatement(keyword, argument, keywordOffset, new List<YangStatement>(), _source);
        }

        private List<YangStatement> ParseBlock()
        {
            if (_depth >= MaxNestingDepth)
            {
                Error($"YANG statement nesting exceeds the maximum depth of {MaxNestingDepth}.");
                SkipBlockBody();
                return new List<YangStatement>();
            }
            _depth++;
            try
            {
                return ParseStatements(insideBlock: true);
            }
            finally
            {
                _depth--;
            }
        }

        private void SkipBlockBody()
        {
            var depth = 1;
            while (_index < _text.Length && depth > 0)
            {
                var current = _text[_index];
                if (current == '"' || current == '\'')
                {
                    SkipQuotedText(current);
                    continue;
                }
                if (current == '/' && _index + 1 < _text.Length)
                {
                    if (_text[_index + 1] == '/')
                    {
                        while (_index < _text.Length && _text[_index] != '\n')
                        {
                            Continue();
                        }
                        continue;
                    }
                    if (_text[_index + 1] == '*')
                    {
                        Continue();
                        Continue();
                        while (_index < _text.Length)
                        {
                            if (_text[_index] == '*' && _index + 1 < _text.Length && _text[_index + 1] == '/')
                            {
                                Continue();
                                Continue();
                                break;
                            }
                            Continue();
                        }
                        continue;
                    }
                }
                if (current == '{')
                {
                    depth++;
                }
                else if (current == '}')
                {
                    depth--;
                }
                Continue();
            }
        }

        private void SkipQuotedText(char quote)
        {
            Continue();
            while (_index < _text.Length)
            {
                var current = _text[_index];
                if (current == quote)
                {
                    Continue();
                    return;
                }
                if (quote == '"' && current == '\\')
                {
                    Continue();
                    if (_index < _text.Length)
                    {
                        Continue();
                    }
                    continue;
                }
                Continue();
            }
        }

        private void RecoverFromBadStatement()
        {
            while (_index < _text.Length)
            {
                var current = _text[_index];
                if (current == ';')
                {
                    Continue();
                    return;
                }
                if (current == '{')
                {
                    Continue();
                    ParseBlock();
                    return;
                }
                if (current == '}')
                {
                    return;
                }
                Continue();
            }
        }

        private string? ReadKeyword()
        {
            var start = _index;
            if (!IsIdentifierStart(CurrentChar))
            {
                return null;
            }
            ContinueIdentifier();
            if (_index < _text.Length && _text[_index] == ':')
            {
                Continue();
                if (!IsIdentifierStart(CurrentChar))
                {
                    Error("Expected an identifier after ':' in statement keyword.");
                    return _text.Substring(start, _index - start);
                }
                ContinueIdentifier();
            }
            return _text.Substring(start, _index - start);
        }

        private string ReadArgument()
        {
            var builder = new StringBuilder();
            if (_index < _text.Length && (_text[_index] == '"' || _text[_index] == '\''))
            {
                while (true)
                {
                    builder.Append(ReadQuotedString());
                    SkipTrivia();
                    if (_index < _text.Length && _text[_index] == '+')
                    {
                        Continue();
                        SkipTrivia();
                        if (_index >= _text.Length || (_text[_index] != '"' && _text[_index] != '\''))
                        {
                            Error("Expected a quoted string after '+' in a YANG argument.");
                            break;
                        }
                        continue;
                    }
                    break;
                }
            }
            else
            {
                while (_index < _text.Length && !IsArgumentEnd(_text[_index]))
                {
                    if (_text[_index] == '/' && _index + 1 < _text.Length && (_text[_index + 1] == '/' || _text[_index + 1] == '*'))
                    {
                        break;
                    }
                    builder.Append(_text[_index]);
                    Continue();
                }
            }
            return builder.ToString();
        }

        private string ReadQuotedString()
        {
            var quote = _text[_index];
            var quoteColumn = _source.GetColumn(_index);
            Continue();
            if (quote == '\'')
            {
                var builder = new StringBuilder();
                while (_index < _text.Length)
                {
                    var current = _text[_index];
                    if (current == '\'')
                    {
                        Continue();
                        return builder.ToString();
                    }
                    builder.Append(current);
                    Continue();
                }
                Error("Unterminated quoted YANG string.");
                return builder.ToString();
            }
            var raw = new StringBuilder();
            while (_index < _text.Length)
            {
                var current = _text[_index];
                if (current == '"')
                {
                    Continue();
                    return UnescapeDoubleQuoted(raw.ToString());
                }
                if (current == '\\')
                {
                    var escapeOffset = _index;
                    raw.Append(current);
                    Continue();
                    if (_index >= _text.Length)
                    {
                        break;
                    }
                    var escaped = _text[_index];
                    if (escaped != 'n' && escaped != 't' && escaped != '"' && escaped != '\\')
                    {
                        AddDiagnostic(
                            YangDiagnostics.Create(
                                YangDiagnostics.SyntaxError,
                                _source.LocationAt(escapeOffset),
                                $"Invalid escape sequence '\\{escaped}' in a YANG string."
                            )
                        );
                    }
                    raw.Append(escaped);
                    Continue();
                    continue;
                }
                if (current == '\r' || current == '\n')
                {
                    while (raw.Length > 0 && (raw[raw.Length - 1] == ' ' || raw[raw.Length - 1] == '\t'))
                    {
                        raw.Length--;
                    }
                    if (current == '\r')
                    {
                        Continue();
                        if (_index < _text.Length && _text[_index] == '\n')
                        {
                            Continue();
                        }
                    }
                    else
                    {
                        Continue();
                    }
                    raw.Append('\n');
                    var remaining = quoteColumn + 1;
                    while (_index < _text.Length && remaining > 0)
                    {
                        var indent = _text[_index];
                        if (indent == ' ')
                        {
                            remaining--;
                            Continue();
                        }
                        else if (indent == '\t')
                        {
                            if (remaining >= 8)
                            {
                                remaining -= 8;
                                Continue();
                            }
                            raw.Append(' ', 8 - remaining);
                            remaining = 0;
                            Continue();
                        }
                        else
                        {
                            break;
                        }
                    }
                    continue;
                }
                raw.Append(current);
                Continue();
            }
            Error("Unterminated quoted YANG string.");
            return UnescapeDoubleQuoted(raw.ToString());
        }

        private static string UnescapeDoubleQuoted(string raw)
        {
            var builder = new StringBuilder(raw.Length);
            for (var index = 0; index < raw.Length; index++)
            {
                var current = raw[index];
                if (current != '\\' || index + 1 >= raw.Length)
                {
                    builder.Append(current);
                    continue;
                }
                var escaped = raw[++index];
                switch (escaped)
                {
                    case 'n':
                        builder.Append('\n');
                        break;
                    case 't':
                        builder.Append('\t');
                        break;
                    case '"':
                        builder.Append('"');
                        break;
                    case '\\':
                        builder.Append('\\');
                        break;
                }
            }
            return builder.ToString();
        }

        private void SkipTrivia()
        {
            while (_index < _text.Length)
            {
                var current = _text[_index];
                if (char.IsWhiteSpace(current))
                {
                    Continue();
                    continue;
                }
                if (current == '/' && _index + 1 < _text.Length)
                {
                    if (_text[_index + 1] == '/')
                    {
                        while (_index < _text.Length && _text[_index] != '\n')
                        {
                            Continue();
                        }
                        continue;
                    }
                    if (_text[_index + 1] == '*')
                    {
                        var commentOffset = _index;
                        Continue();
                        Continue();
                        var closed = false;
                        while (_index < _text.Length)
                        {
                            if (_text[_index] == '*' && _index + 1 < _text.Length && _text[_index + 1] == '/')
                            {
                                Continue();
                                Continue();
                                closed = true;
                                break;
                            }
                            Continue();
                        }
                        if (!closed)
                        {
                            AddDiagnostic(
                                YangDiagnostics.Create(
                                    YangDiagnostics.SyntaxError,
                                    _source.LocationAt(commentOffset),
                                    "Unterminated block comment."
                                )
                            );
                        }
                        continue;
                    }
                }
                break;
            }
        }

        private void ContinueIdentifier()
        {
            while (_index < _text.Length && IsIdentifierPart(_text[_index]))
            {
                Continue();
            }
        }

        private void Continue()
        {
            if (_index >= _text.Length)
            {
                return;
            }
            _index++;
        }

        private void Error(string message)
        {
            AddDiagnostic(YangDiagnostics.Create(YangDiagnostics.SyntaxError, _source.LocationAt(_index), message));
        }

        private void AddDiagnostic(Diagnostic diagnostic)
        {
            if (_diagnostics.Count < MaxDiagnostics)
            {
                _diagnostics.Add(diagnostic);
            }
        }

        private char CurrentChar => _index < _text.Length ? _text[_index] : '\0';

        private static bool IsIdentifierStart(char value) =>
            (value >= 'a' && value <= 'z') || (value >= 'A' && value <= 'Z') || value == '_';

        private static bool IsIdentifierPart(char value) =>
            IsIdentifierStart(value) || (value >= '0' && value <= '9') || value == '.' || value == '-';

        private static bool IsStatementDelimiter(char value) => value == ';' || value == '{' || value == '}';

        private static bool IsArgumentEnd(char value) => char.IsWhiteSpace(value) || value == ';' || value == '{' || value == '}';
    }
}
