using System;
using System.Collections.Generic;
using System.Globalization;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using System.Xml.Linq;
using Surfus.Shell.Exceptions;

namespace Surfus.Shell
{
    /// <summary>
    /// A NETCONF session over an SSH "netconf" subsystem channel (RFC 6241, RFC 6242).
    /// </summary>
    public sealed class NetconfClient : IAsyncDisposable
    {
        internal const string SubsystemName = "netconf";
        private const int MaxIgnoredReplies = 1024;

        private readonly SshChannel _channel;
        private readonly NetconfFramingReader _reader;
        private readonly NetconfFramingMode _framing;
        private readonly int _maxMessageSize;
        private readonly int _maxXmlDepth;
        private readonly int _maxXmlElements;
        private readonly int _maxPendingRequests;
        private readonly SemaphoreSlim _writeLock = new(1, 1);
        private readonly object _pendingLock = new();
        private readonly Dictionary<string, TaskCompletionSource<NetconfRpcReply>> _pending = new(StringComparer.Ordinal);
        private readonly HashSet<string> _ignoredReplies = new(StringComparer.Ordinal);
        private readonly Queue<string> _ignoredReplyOrder = new();
        private readonly CancellationTokenSource _closeCts = new();
        private readonly object _disposeLock = new();
        private Task? _disposeTask;
        private Task? _readLoop;
        private Task? _closeTask;
        private int _nextMessageId;
        private int _disposed;
        private volatile bool _closed;
        private Exception? _failure;

        private NetconfClient(
            SshChannel channel,
            NetconfHello serverHello,
            NetconfFramingMode framing,
            NetconfFramingReader reader,
            NetconfClientOptions options
        )
        {
            _channel = channel;
            ServerHello = serverHello;
            _framing = framing;
            _reader = reader;
            _maxMessageSize = options.MaxMessageSize;
            _maxXmlDepth = options.MaxXmlDepth;
            _maxXmlElements = options.MaxXmlElements;
            _maxPendingRequests = options.MaxPendingRequests;
        }

        /// <summary>
        /// The server hello received when the session opened.
        /// </summary>
        public NetconfHello ServerHello { get; }

        /// <summary>
        /// The server-assigned NETCONF session identifier.
        /// </summary>
        public uint SessionId => ServerHello.SessionId;

        /// <summary>
        /// Capabilities advertised by the server.
        /// </summary>
        public IReadOnlyList<string> Capabilities => ServerHello.Capabilities;

        /// <summary>
        /// Whether the session is still open and usable.
        /// </summary>
        public bool IsOpen => Volatile.Read(ref _disposed) == 0 && !_closed;

        /// <summary>
        /// Returns whether the server advertised the exact capability identifier.
        /// </summary>
        public bool SupportsCapability(string capability) => ServerHello.SupportsCapability(capability);

        internal static async Task<NetconfClient> ConnectAsync(
            SshChannel channel,
            NetconfClientOptions options,
            CancellationToken cancellationToken
        )
        {
            options.Validate();
            var reader = new NetconfFramingReader(channel.StandardOutput, options.MaxMessageSize);

            // RFC 6241 requires both peers to send hello immediately without waiting for each other.
            var clientHello = NetconfHello.CreateClientMessage();
            var clientHelloPayload = NetconfFramingWriter.EncodeMessage(
                clientHello,
                NetconfFramingMode.EndOfMessage,
                options.MaxMessageSize
            );
            await NetconfFramingWriter
                .WriteMessageAsync(channel, clientHelloPayload, NetconfFramingMode.EndOfMessage, cancellationToken)
                .ConfigureAwait(false);

            var serverHelloMessage = await reader
                .ReadMessageAsync(NetconfFramingMode.EndOfMessage, cancellationToken)
                .ConfigureAwait(false);
            if (serverHelloMessage is null)
            {
                throw new NetconfException("The server closed the NETCONF session before sending its hello.");
            }
            var serverHello = NetconfHello.Parse(
                NetconfXml.ParseElement(
                    serverHelloMessage,
                    options.MaxMessageSize,
                    options.MaxXmlDepth,
                    options.MaxXmlElements,
                    cancellationToken
                )
            );
            var client = new NetconfClient(channel, serverHello, serverHello.NegotiatedFraming, reader, options);
            client._readLoop = client.ReadLoopAsync();
            return client;
        }

        /// <summary>
        /// Sends an RPC operation wrapped in an &lt;rpc&gt; message with a fresh message-id
        /// and waits for the matching &lt;rpc-reply&gt;. Throws <see cref="NetconfRpcException"/>
        /// when the reply contains an rpc-error with error severity or an unrecognized severity.
        /// Callers should supply a cancellation token to bound the wait; no default timeout is applied.
        /// </summary>
        public Task<NetconfRpcReply> SendRpcAsync(string rpcXml, CancellationToken cancellationToken = default)
        {
            ArgumentNullException.ThrowIfNull(rpcXml);
            XElement element;
            try
            {
                element = NetconfXml.ParseElement(rpcXml, _maxMessageSize, _maxXmlDepth, _maxXmlElements, cancellationToken);
            }
            catch (NetconfProtocolException ex)
            {
                throw new ArgumentException("The RPC content must be a single valid XML element.", nameof(rpcXml), ex);
            }
            return SendRpcAsync(element, cancellationToken);
        }

        /// <summary>
        /// Sends an RPC operation element wrapped in an &lt;rpc&gt; message with a fresh message-id
        /// and waits for the matching &lt;rpc-reply&gt;. Throws <see cref="NetconfRpcException"/>
        /// when the reply contains an rpc-error with error severity or an unrecognized severity.
        /// Callers should supply a cancellation token to bound the wait; no default timeout is applied.
        /// </summary>
        public async Task<NetconfRpcReply> SendRpcAsync(XElement rpcContent, CancellationToken cancellationToken = default)
        {
            ArgumentNullException.ThrowIfNull(rpcContent);
            ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);
            ThrowIfUnavailable();
            cancellationToken.ThrowIfCancellationRequested();

            var messageId = Interlocked.Increment(ref _nextMessageId).ToString(CultureInfo.InvariantCulture);
            var rpc = new XElement(NetconfXml.Namespace + "rpc", new XAttribute("message-id", messageId), new XElement(rpcContent));
            var frame = rpc.ToString(SaveOptions.DisableFormatting);
            var payload = NetconfFramingWriter.EncodeMessage(frame, _framing, _maxMessageSize);

            var tcs = new TaskCompletionSource<NetconfRpcReply>(TaskCreationOptions.RunContinuationsAsynchronously);
            await _writeLock.WaitAsync(cancellationToken).ConfigureAwait(false);
            try
            {
                ThrowIfUnavailable();
                lock (_pendingLock)
                {
                    ThrowIfUnavailable();
                    if (_pending.Count >= _maxPendingRequests)
                    {
                        throw new NetconfException($"The NETCONF session already has {_maxPendingRequests} pending RPC requests.");
                    }
                    _pending.Add(messageId, tcs);
                }

                try
                {
                    await NetconfFramingWriter.WriteMessageAsync(_channel, payload, _framing, cancellationToken).ConfigureAwait(false);
                }
                catch (Exception ex)
                {
                    lock (_pendingLock)
                    {
                        _pending.Remove(messageId);
                    }
                    var failure = ex as NetconfException ?? new NetconfException("Failed to send a NETCONF message.", ex);
                    FailSession(failure, closeTransport: true);
                    if (ex is OperationCanceledException canceled && cancellationToken.IsCancellationRequested)
                    {
                        throw new OperationCanceledException("The NETCONF RPC send was cancelled.", canceled, cancellationToken);
                    }
                    throw failure;
                }
            }
            finally
            {
                _writeLock.Release();
            }

            using var registration = cancellationToken.Register(() => tcs.TrySetCanceled(cancellationToken));
            NetconfRpcReply reply;
            try
            {
                reply = await tcs.Task.ConfigureAwait(false);
            }
            catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
            {
                lock (_pendingLock)
                {
                    if (_pending.Remove(messageId))
                    {
                        AddIgnoredReply(messageId);
                    }
                }
                throw;
            }

            if (reply.HasErrors)
            {
                throw new NetconfRpcException(reply);
            }
            return reply;
        }

        /// <inheritdoc/>
        public ValueTask DisposeAsync()
        {
            lock (_disposeLock)
            {
                _disposeTask ??= DisposeCoreAsync();
                return new ValueTask(_disposeTask);
            }
        }

        private async Task DisposeCoreAsync()
        {
            Interlocked.Exchange(ref _disposed, 1);
            FailSession(new NetconfException("The NETCONF session has been closed."), closeTransport: false);

            var readLoop = _readLoop;
            if (readLoop is not null)
            {
                try
                {
                    await readLoop.WaitAsync(TimeSpan.FromSeconds(2)).ConfigureAwait(false);
                }
                catch (Exception) { }
            }

            var closeTask = Volatile.Read(ref _closeTask);
            if (closeTask is not null)
            {
                try
                {
                    await closeTask.WaitAsync(TimeSpan.FromSeconds(2)).ConfigureAwait(false);
                }
                catch (Exception) { }
            }

            try
            {
                await _channel.DisposeAsync().ConfigureAwait(false);
            }
            catch { }

            if (readLoop is null || readLoop.IsCompleted)
            {
                try
                {
                    _closeCts.Dispose();
                }
                catch { }
            }
        }

        private async Task ReadLoopAsync()
        {
            Exception? error = null;
            try
            {
                var token = _closeCts.Token;
                while (true)
                {
                    var message = await _reader.ReadMessageAsync(_framing, token).ConfigureAwait(false);
                    if (message is null)
                    {
                        error = new NetconfException("The NETCONF session was closed by the server.");
                        return;
                    }
                    HandleMessage(message, token);
                }
            }
            catch (OperationCanceledException) when (_closeCts.IsCancellationRequested)
            {
                // Local dispose or session failure cancelled the read.
            }
            catch (Exception ex)
            {
                error = ex is NetconfException ? ex : new NetconfException("The NETCONF session failed.", ex);
            }
            finally
            {
                FailSession(error ?? new NetconfException("The NETCONF session has been closed."), closeTransport: error != null);
            }
        }

        private void HandleMessage(string message, CancellationToken cancellationToken)
        {
            var root = NetconfXml.ParseElement(message, _maxMessageSize, _maxXmlDepth, _maxXmlElements, cancellationToken);
            var reply = NetconfRpcReply.Parse(root);

            TaskCompletionSource<NetconfRpcReply>? tcs;
            lock (_pendingLock)
            {
                if (!_pending.Remove(reply.MessageId, out tcs))
                {
                    if (_ignoredReplies.Remove(reply.MessageId))
                    {
                        return;
                    }
                    throw new NetconfProtocolException("The server sent an rpc-reply with an unexpected message-id.");
                }
            }
            tcs.TrySetResult(reply);
        }

        private void AddIgnoredReply(string messageId)
        {
            _ignoredReplies.Add(messageId);
            _ignoredReplyOrder.Enqueue(messageId);
            while (_ignoredReplyOrder.Count > MaxIgnoredReplies)
            {
                _ignoredReplies.Remove(_ignoredReplyOrder.Dequeue());
            }
        }

        private void ThrowIfUnavailable()
        {
            if (_closed)
            {
                var failure = Volatile.Read(ref _failure);
                if (failure is null)
                {
                    throw new NetconfException("The NETCONF session is closed.");
                }
                throw new NetconfException("The NETCONF session is no longer usable.", failure);
            }
        }

        private void FailSession(Exception failure, bool closeTransport)
        {
            Interlocked.CompareExchange(ref _failure, failure, null);
            _closed = true;
            try
            {
                _closeCts.Cancel();
            }
            catch (ObjectDisposedException) { }

            List<TaskCompletionSource<NetconfRpcReply>> pending;
            lock (_pendingLock)
            {
                pending = _pending.Values.ToList();
                _pending.Clear();
                _ignoredReplies.Clear();
                _ignoredReplyOrder.Clear();
            }
            foreach (var tcs in pending)
            {
                tcs.TrySetException(failure);
            }

            if (closeTransport && Volatile.Read(ref _closeTask) is null)
            {
                var task = CloseTransportAsync();
                Interlocked.CompareExchange(ref _closeTask, task, null);
            }
        }

        private async Task CloseTransportAsync()
        {
            try
            {
                await _channel.DisposeAsync().ConfigureAwait(false);
            }
            catch
            {
                // Best-effort cleanup after a session failure.
            }
        }
    }
}
