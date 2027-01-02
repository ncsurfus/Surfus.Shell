# Observability

Surfus.Shell includes built-in `System.Diagnostics.ActivitySource` and `System.Diagnostics.Metrics.Meter` instrumentation with no mandatory exporter or OpenTelemetry package dependency. Configure tracing and metrics separately with OpenTelemetry:

```csharp
builder.Services.AddOpenTelemetry()
    .WithTracing(tracing => tracing.AddSource("Surfus.Shell"))
    .WithMetrics(metrics => metrics.AddMeter("Surfus.Shell"));
```

Both the activity source and the meter are named `Surfus.Shell`. Activities are client spans named `ssh.connect`, `ssh.authenticate`, and `ssh.command`, and they use the ambient `Activity.Current` as their parent when one is present. Long-lived read, key-exchange, and keepalive workers are launched without the connect or authenticate span as their ambient activity while preserving other caller execution context, so they do not keep a stopped span as their parent.

Recording boundaries and durations:

- `ssh.connect` starts once `SshClient.ConnectAsync` accepts the connecting state and sets up the attempt token, and includes transport creation, version exchange, and the initial key exchange. On success it finishes after the client enters the connected state and the read loop has been started. On failure or cancellation it finishes when the failure is observed, before teardown and cleanup; slow cleanup therefore does not extend the failure duration.
- `ssh.authenticate` starts once an authentication attempt owns the client and passes its initial ready-state check, and includes the second state check, method-list validation, the service request, and every fallback method in the supplied list. It finishes after the client enters the authenticated state and keepalive starts, or when the attempt fails or is cancelled, before the authentication lease is released.
- `ssh.command` starts in `RunCommandAsync` after argument validation and includes opening the session channel, the exec request, closing standard input, draining output, command completion, and channel teardown. It finishes when the result is ready, or when the command fails or is cancelled after teardown. A completed command with a non-zero remote exit code is recorded as a success. Direct `CreateCommandAsync` and `SshCommand` usage is not instrumented.

When both tracing and metrics are enabled, the histogram records the activity's own duration so span and histogram use the same measured interval, including listener work during activity creation. When metrics are enabled without an activity, the histogram uses a monotonic clock from the telemetry start call to the same completion call. Failures measure until the failure is observed; successful commands include channel teardown before completion.

Span attributes and metric dimensions are deliberately bounded:

- `ssh.operation`: `connect`, `authenticate`, or `command`.
- `ssh.outcome`: `success`, `failure`, or `cancelled`.
- `error.type`, present only for `failure` or `cancelled`: `cancelled`, `authentication_failed`, `timeout`, `disconnected`, `protocol_error`, `io_error`, `ssh_error`, or `other`.
- `ssh.auth.method`, present only on authentication, describes the authentication input supplied to `AuthenticateAsync`, not the method the server ultimately accepts: `password`, `publickey`, `keyboard-interactive`, `agent`, `multiple`, or `other`. Single-method overloads use the supplied method category. A supplied method list is classified from its validated snapshot: a single entry uses that method's category, multiple entries use `multiple`, and a custom `IAuthMethod` uses `other`. `other` is also used when list validation fails before a snapshot exists.

Successful spans have `Ok` status; failures and cancellations have `Error` status. No exception events or raw exception messages are recorded.

The meter exposes two instruments named `ssh.client.operations` (counter, unit `{operation}`) and `ssh.client.operation.duration` (histogram, unit `s`). Each completed instrumented operation records one measurement on both instruments with the same dimensions as its span. Metrics are recorded for every completed operation whether or not an activity listener is attached, and with no activity or metric listener the instrumentation takes a no-op fast path without allocating a scope, reading a duration clock, or building tags.

Telemetry listener callbacks are isolated from SSH behavior: failures during source or instrument publication, starting or sampling an activity, changing the ambient activity, stopping an activity, or recording a measurement are contained and do not change operation results, connection or authentication state, cleanup, or replace the original operation exception. Telemetry initialization is single-attempt and non-blocking, so reentrant telemetry during publication callbacks is skipped and failed publication is not retried indefinitely. Authentication method arrays remain attempt-local and are not retained by telemetry; only the bounded method category is recorded when telemetry is enabled.

Host names, ports, usernames, credentials, command text, output, and raw exception messages are never added to names, tags, status descriptions, or events. The fixed attribute values above are the only dimensions recorded.
