using System;

namespace Surfus.Shell;

/// <summary>
/// Receives terminal activity without wrapping or replacing the terminal's public streams.
/// </summary>
internal interface ITerminalEventSink
{
    void Initialize(string terminalType, uint columns, uint rows);

    void OnOutput(ReadOnlySpan<byte> data);

    void OnError(ReadOnlySpan<byte> data);

    void OnInput(ReadOnlySpan<byte> data);

    void OnResize(uint columns, uint rows);

    void OnTerminalDisposed();
}
