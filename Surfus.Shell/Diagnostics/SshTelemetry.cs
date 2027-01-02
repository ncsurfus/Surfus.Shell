using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Diagnostics.Metrics;
using System.IO;
using System.Net.Sockets;
using System.Threading;
using Surfus.Shell.Authentication;
using Surfus.Shell.Exceptions;

namespace Surfus.Shell.Diagnostics;

internal enum SshOperation
{
    Connect,
    Authenticate,
    Command,
}

/// <summary>
/// Built-in ActivitySource and Meter for SSH client operations. No exporter dependency is required.
/// </summary>
internal static class SshTelemetry
{
    internal const string SourceName = "Surfus.Shell";
    internal const string MeterName = "Surfus.Shell";
    internal const string OperationsInstrumentName = "ssh.client.operations";
    internal const string DurationInstrumentName = "ssh.client.operation.duration";

    private const string ConnectActivityName = "ssh.connect";
    private const string AuthenticateActivityName = "ssh.authenticate";
    private const string CommandActivityName = "ssh.command";
    private const string ConnectOperationName = "connect";
    private const string AuthenticateOperationName = "authenticate";
    private const string CommandOperationName = "command";

    private static readonly string Version = typeof(SshTelemetry).Assembly.GetName().Version?.ToString() ?? "0.0.0";

    private static int _initializationState;
    private static ActivitySource? _source;
    private static Meter? _meter;
    private static Counter<long>? _operations;
    private static Histogram<double>? _operationDuration;

    internal static SshOperationTelemetry Start(SshOperation operation, string? authMethod = null)
    {
        try
        {
            return StartCore(operation, authMethod);
        }
        catch
        {
            return SshOperationTelemetry.Disabled;
        }
    }

    private static SshOperationTelemetry StartCore(SshOperation operation, string? authMethod)
    {
        if (!EnsureInitialized())
        {
            return SshOperationTelemetry.Disabled;
        }

        var metricsEnabled = false;
        try
        {
            metricsEnabled = (_operations?.Enabled ?? false) || (_operationDuration?.Enabled ?? false);
        }
        catch { }

        var previousActivity = CaptureCallerActivity();
        var activity = TryStartActivity(operation, authMethod, previousActivity);
        if (activity == null && !metricsEnabled)
        {
            return SshOperationTelemetry.Disabled;
        }
        var startTimestamp = metricsEnabled ? Stopwatch.GetTimestamp() : 0;

        return new SshOperationTelemetry(
            OperationName(operation),
            operation == SshOperation.Authenticate,
            authMethod,
            activity,
            previousActivity,
            metricsEnabled,
            startTimestamp
        );
    }

    internal static ActivityScope WithoutActivity(Activity? activity) => new(activity);

    internal static Activity? CaptureCallerActivity()
    {
        try
        {
            return Activity.Current;
        }
        catch
        {
            return null;
        }
    }

    internal static void TrySetCurrent(Activity? activity)
    {
        try
        {
            Activity.Current = activity;
        }
        catch { }
    }

    internal static string ClassifyAuthMethod(IAuthMethod? method) =>
        method switch
        {
            null => "other",
            PasswordAuth => "password",
            PrivateKeyAuth => "publickey",
            KeyboardInteractiveAuth => "keyboard-interactive",
            AgentAuth => "agent",
            _ => "other",
        };

    internal static string ClassifyAuthSnapshot(IAuthMethod[] snapshot)
    {
        if (snapshot.Length == 1)
        {
            return ClassifyAuthMethod(snapshot[0]);
        }
        return snapshot.Length > 1 ? "multiple" : "other";
    }

    internal static void RecordMetrics(
        string operation,
        bool isAuthenticate,
        string? authMethod,
        string outcome,
        string? errorType,
        double elapsedSeconds
    )
    {
        var operations = _operations;
        var duration = _operationDuration;
        if (operations == null && duration == null)
        {
            return;
        }

        var tags = new TagList { { "ssh.operation", operation }, { "ssh.outcome", outcome } };
        if (errorType != null)
        {
            tags.Add("error.type", errorType);
        }
        if (isAuthenticate && authMethod != null)
        {
            tags.Add("ssh.auth.method", authMethod);
        }

        if (operations != null)
        {
            try
            {
                operations.Add(1, tags);
            }
            catch { }
        }
        if (duration != null)
        {
            try
            {
                duration.Record(elapsedSeconds, tags);
            }
            catch { }
        }
    }

    internal static string ClassifyError(Exception exception) =>
        exception switch
        {
            SshAuthenticationException => "authentication_failed",
            SshTimeoutException => "timeout",
            SshDisconnectException => "disconnected",
            SshCorruptMac or SshInvalidMessageException or SshUnexpectedMessage => "protocol_error",
            SocketException or IOException => "io_error",
            SshException => "ssh_error",
            _ => "other",
        };

    internal static void ResetForTests()
    {
        Volatile.Write(ref _initializationState, 1);
        try
        {
            try
            {
                _source?.Dispose();
            }
            catch { }
            try
            {
                _meter?.Dispose();
            }
            catch { }
            _source = null;
            _meter = null;
            _operations = null;
            _operationDuration = null;
        }
        finally
        {
            Volatile.Write(ref _initializationState, 0);
        }
    }

    private static bool EnsureInitialized()
    {
        var state = Volatile.Read(ref _initializationState);
        if (state == 2)
        {
            return true;
        }
        if (state != 0)
        {
            return false;
        }
        if (Interlocked.CompareExchange(ref _initializationState, 1, 0) != 0)
        {
            return false;
        }

        try
        {
            try
            {
                _source = new ActivitySource(SourceName, Version);
            }
            catch { }
            try
            {
                _meter = new Meter(MeterName, Version);
                try
                {
                    _operations = _meter.CreateCounter<long>(
                        OperationsInstrumentName,
                        unit: "{operation}",
                        description: "Number of completed SSH client operations."
                    );
                }
                catch { }
                if (_operations != null)
                {
                    try
                    {
                        _operationDuration = _meter.CreateHistogram<double>(
                            DurationInstrumentName,
                            unit: "s",
                            description: "Duration of completed SSH client operations."
                        );
                    }
                    catch { }
                }
            }
            catch { }
        }
        finally
        {
            Volatile.Write(ref _initializationState, 2);
        }
        return true;
    }

    private static Activity? TryStartActivity(SshOperation operation, string? authMethod, Activity? previousActivity)
    {
        Activity? activity = null;
        var source = _source;
        var activityName = ActivityName(operation);
        try
        {
            if (source == null || activityName == null || !source.HasListeners())
            {
                return null;
            }
            activity = source.CreateActivity(activityName, ActivityKind.Client);
            if (activity == null)
            {
                return null;
            }
            activity.Start();
            activity.SetTag("ssh.operation", OperationName(operation));
            if (authMethod != null)
            {
                activity.SetTag("ssh.auth.method", authMethod);
            }
            return activity;
        }
        catch
        {
            try
            {
                activity?.Dispose();
            }
            catch { }
            finally
            {
                TrySetCurrent(previousActivity);
            }
            return null;
        }
    }

    private static string? ActivityName(SshOperation operation) =>
        operation switch
        {
            SshOperation.Connect => ConnectActivityName,
            SshOperation.Authenticate => AuthenticateActivityName,
            SshOperation.Command => CommandActivityName,
            _ => null,
        };

    private static string OperationName(SshOperation operation) =>
        operation switch
        {
            SshOperation.Connect => ConnectOperationName,
            SshOperation.Authenticate => AuthenticateOperationName,
            SshOperation.Command => CommandOperationName,
            _ => "other",
        };
}

internal readonly struct ActivityScope : IDisposable
{
    private readonly Activity? _previous;

    internal ActivityScope(Activity? activity)
    {
        _previous = SshTelemetry.CaptureCallerActivity();
        if (!ReferenceEquals(_previous, activity))
        {
            SshTelemetry.TrySetCurrent(activity);
        }
    }

    public void Dispose() => SshTelemetry.TrySetCurrent(_previous);
}

internal sealed class SshOperationTelemetry : IDisposable
{
    internal static readonly SshOperationTelemetry Disabled = new();

    private readonly bool _enabled;
    private readonly string? _operation;
    private readonly bool _isAuthenticate;
    private string? _authMethod;
    private Activity? _activity;
    private readonly Activity? _previousActivity;
    private readonly bool _metricsEnabled;
    private readonly long _startTimestamp;
    private bool _completed;

    private SshOperationTelemetry() { }

    internal SshOperationTelemetry(
        string operation,
        bool isAuthenticate,
        string? authMethod,
        Activity? activity,
        Activity? previousActivity,
        bool metricsEnabled,
        long startTimestamp
    )
    {
        _enabled = true;
        _operation = operation;
        _isAuthenticate = isAuthenticate;
        _authMethod = authMethod;
        _activity = activity;
        _previousActivity = previousActivity;
        _metricsEnabled = metricsEnabled;
        _startTimestamp = startTimestamp;
    }

    internal bool IsEnabled => _enabled;

    internal void SetAuthMethod(string authMethod)
    {
        if (!_enabled)
        {
            return;
        }
        try
        {
            _authMethod = authMethod;
            _activity?.SetTag("ssh.auth.method", authMethod);
        }
        catch { }
    }

    internal void Succeed()
    {
        if (!_enabled)
        {
            return;
        }
        Complete("success", null);
    }

    internal void Fail(Exception exception)
    {
        if (!_enabled)
        {
            return;
        }
        try
        {
            // Cancellation is a distinct bounded outcome, not a raw exception surface.
            if (exception is OperationCanceledException)
            {
                Complete("cancelled", "cancelled");
                return;
            }
            Complete("failure", SshTelemetry.ClassifyError(exception));
        }
        catch { }
    }

    internal void Fail(string errorType)
    {
        if (!_enabled)
        {
            return;
        }
        Complete("failure", errorType);
    }

    public void Dispose()
    {
        if (!_enabled || _completed)
        {
            return;
        }
        // An operation that exits without an explicit outcome is recorded as an unknown failure.
        Complete("failure", "other");
    }

    private void Complete(string outcome, string? errorType)
    {
        if (_completed)
        {
            return;
        }
        _completed = true;

        try
        {
            var authMethod = _authMethod;
            if (_isAuthenticate && authMethod == null)
            {
                authMethod = "other";
                _authMethod = authMethod;
            }

            var elapsedSeconds = 0.0;
            var measuredWithActivity = false;
            var activity = _activity;
            _activity = null;
            if (activity != null)
            {
                try
                {
                    activity.SetTag("ssh.outcome", outcome);
                    if (errorType != null)
                    {
                        activity.SetTag("error.type", errorType);
                    }
                    if (_isAuthenticate && authMethod != null)
                    {
                        activity.SetTag("ssh.auth.method", authMethod);
                    }
                    activity.SetStatus(outcome == "success" ? ActivityStatusCode.Ok : ActivityStatusCode.Error);
                }
                catch { }
                finally
                {
                    try
                    {
                        activity.Dispose();
                    }
                    catch { }
                    try
                    {
                        if (ReferenceEquals(Activity.Current, activity))
                        {
                            Activity.Current = _previousActivity;
                        }
                    }
                    catch { }
                }
                if (_metricsEnabled)
                {
                    elapsedSeconds = activity.Duration.TotalSeconds;
                    measuredWithActivity = true;
                }
            }

            if (_metricsEnabled && _operation != null)
            {
                if (!measuredWithActivity)
                {
                    elapsedSeconds = Stopwatch.GetElapsedTime(_startTimestamp).TotalSeconds;
                }
                try
                {
                    SshTelemetry.RecordMetrics(_operation, _isAuthenticate, authMethod, outcome, errorType, elapsedSeconds);
                }
                catch { }
            }
        }
        catch { }
    }
}
