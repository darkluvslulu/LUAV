using System.IO.Pipes;

using LUAV.Contracts.Ipc;
using LUAV.Core.Health;
using LUAV.Core.Persistence;
using LUAV.Domain.Health;
using LUAV.Windows.Ipc;

using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;

namespace LUAV.Service.Ipc;

/// <summary>Limits for the control pipe.</summary>
internal sealed record ControlPipeOptions
{
    public string PipeName { get; init; } = IpcProtocol.PipeName;

    /// <summary>Connections handled at once; further clients wait or time out.</summary>
    public int MaxClients { get; init; } = 4;

    /// <summary>Time allowed for each request to arrive; idle connections are closed.</summary>
    public TimeSpan ReadTimeout { get; init; } = TimeSpan.FromSeconds(5);

    /// <summary>Requests served per connection before it is closed.</summary>
    public int MaxRequestsPerConnection { get; init; } = 64;

    /// <summary>Malformed or rejected requests tolerated per connection before disconnecting.</summary>
    public int MaxRejectedPerConnection { get; init; } = 3;
}

/// <summary>
/// Named-pipe control server (SERVICE_AND_IPC.md): protected DACL, first-instance creation (fails if another
/// process already owns the name), kernel-identified callers, allow-listed commands with per-command roles,
/// strict decoding, bounded size/time/concurrency, and audit of every denial and rejection.
/// </summary>
internal sealed partial class ControlPipeServer(
    ControlPipeOptions options,
    IpcRequestHandler handler,
    IIpcAuditSink audit,
    TimeProvider time,
    ILogger<ControlPipeServer> log) : BackgroundService, IHealthContributor
{
    private volatile string _state = "starting";
    private volatile string? _failure;
    private long _served;
    private long _rejected;
    private long _denied;

    public long Served => Interlocked.Read(ref _served);

    public long Rejected => Interlocked.Read(ref _rejected);

    public long Denied => Interlocked.Read(ref _denied);

    /// <summary>True once the first pipe instance exists and the server accepts connections.</summary>
    public bool Listening => _state == "listening";

    public IEnumerable<ComponentHealth> CheckHealth(DateTimeOffset now)
    {
        yield return _state switch
        {
            "listening" => new ComponentHealth("ipc", HealthStatus.Healthy, $"Listening on \\\\.\\pipe\\{options.PipeName}; served {Served}, rejected {Rejected}, denied {Denied}.", now),
            "failed" => new ComponentHealth("ipc", HealthStatus.Faulted, _failure, now),
            "stopped" => new ComponentHealth("ipc", HealthStatus.Unavailable, "Stopped.", now),
            _ => new ComponentHealth("ipc", HealthStatus.Unknown, "Starting.", now),
        };
    }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        NamedPipeServerStream listening;
        try
        {
            listening = CreateInstance(first: true);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            // Another process already owns the pipe name (squatting) or access was refused: never share it.
            _failure = $"Cannot create the control pipe: {ex.Message} Another process may own \\\\.\\pipe\\{options.PipeName}.";
            _state = "failed";
            LogCreateFailed(log, options.PipeName, ex);
            await RecordAsync("ipc.start_failed", null, AuditOutcome.Failed, _failure).ConfigureAwait(false);
            return;
        }

        _state = "listening";
        LogListening(log, options.PipeName);
        using var slots = new SemaphoreSlim(options.MaxClients, options.MaxClients);
        var running = new List<Task>();
        try
        {
            while (!stoppingToken.IsCancellationRequested)
            {
                await listening.WaitForConnectionAsync(stoppingToken).ConfigureAwait(false);
                var connected = listening;
                await slots.WaitAsync(stoppingToken).ConfigureAwait(false);

                // Create the next listening instance before handling this one, so the pipe name is never unowned.
                listening = CreateInstance(first: false);
                running.RemoveAll(t => t.IsCompleted);
                running.Add(Task.Run(
                    async () =>
                    {
                        try
                        {
                            await HandleConnectionAsync(connected, stoppingToken).ConfigureAwait(false);
                        }
                        finally
                        {
                            await connected.DisposeAsync().ConfigureAwait(false);
                            slots.Release();
                        }
                    },
                    CancellationToken.None));
            }
        }
        catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested)
        {
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            _failure = $"Control pipe stopped unexpectedly: {ex.Message}";
            _state = "failed";
            LogServerFailed(log, ex);
            await RecordAsync("ipc.failed", null, AuditOutcome.Failed, _failure).ConfigureAwait(false);
        }
        finally
        {
            await listening.DisposeAsync().ConfigureAwait(false);
            await Task.WhenAll(running).ConfigureAwait(false);
            if (_state != "failed")
            {
                _state = "stopped";
            }
        }
    }

    private NamedPipeServerStream CreateInstance(bool first) =>
        NamedPipeServerStreamAcl.Create(
            options.PipeName,
            PipeDirection.InOut,
            options.MaxClients + 1,
            PipeTransmissionMode.Byte,
            PipeOptions.Asynchronous | (first ? PipeOptions.FirstPipeInstance : PipeOptions.None),
            IpcProtocol.MaxMessageBytes,
            IpcProtocol.MaxMessageBytes,
            ControlPipeSecurity.Create());

    internal async Task HandleConnectionAsync(NamedPipeServerStream pipe, CancellationToken ct)
    {
        var caller = PipeIdentity.IdentifyClient(pipe);
        var minimum = IpcAuthorizer.Authorize(caller, IpcRole.Read);
        if (!minimum.Allowed)
        {
            Interlocked.Increment(ref _denied);
            LogDenied(log, caller.Describe(), "connect", minimum.Reason!);
            await RecordAsync("ipc.denied", caller, AuditOutcome.Denied, $"connect refused: {minimum.Reason}").ConfigureAwait(false);
            return; // disconnect without reading anything
        }

        var rejected = 0;
        for (var i = 0; i < options.MaxRequestsPerConnection && !ct.IsCancellationRequested; i++)
        {
            Contracts.Ipc.IpcResponse response;
            using (var timeout = CancellationTokenSource.CreateLinkedTokenSource(ct))
            {
                timeout.CancelAfter(options.ReadTimeout);
                Domain.Results.Result<byte[]>? frame;
                try
                {
                    frame = await IpcFraming.ReadAsync(pipe, timeout.Token).ConfigureAwait(false);
                }
                catch (OperationCanceledException) when (!ct.IsCancellationRequested)
                {
                    return; // idle or slow client: close
                }
                catch (IOException)
                {
                    return; // client went away
                }

                if (frame is null)
                {
                    return; // clean close
                }

                if (!frame.Value.IsSuccess)
                {
                    // Bad length or truncated: the stream position is unknown, so answer once and close.
                    Interlocked.Increment(ref _rejected);
                    await RecordAsync("ipc.rejected", caller, AuditOutcome.Denied, frame.Value.Error!.Code).ConfigureAwait(false);
                    await TryRespondAsync(pipe, IpcRequestHandler.Error(Guid.Empty, frame.Value.Error.Code, "Request rejected."), ct).ConfigureAwait(false);
                    return;
                }

                var decoded = IpcProtocol.DecodeRequest(frame.Value.Value);
                if (!decoded.IsSuccess)
                {
                    Interlocked.Increment(ref _rejected);
                    rejected++;
                    await RecordAsync("ipc.rejected", caller, AuditOutcome.Denied, decoded.Error!.Code).ConfigureAwait(false);
                    response = IpcRequestHandler.Error(Guid.Empty, decoded.Error.Code, "Request rejected.");
                }
                else
                {
                    var request = decoded.Value;
                    var role = IpcAuthorizer.RequiredRole(request.Command);
                    var decision = role is { } r ? IpcAuthorizer.Authorize(caller, r) : IpcDecision.Deny("command has no role");
                    if (!decision.Allowed)
                    {
                        Interlocked.Increment(ref _denied);
                        rejected++;
                        LogDenied(log, caller.Describe(), request.Command.ToString(), decision.Reason!);
                        await RecordAsync("ipc.denied", caller, AuditOutcome.Denied, $"{request.Command}: {decision.Reason}").ConfigureAwait(false);
                        response = IpcRequestHandler.Error(request.RequestId, "ipc.denied", "Access denied.");
                    }
                    else
                    {
                        try
                        {
                            response = handler.Execute(request);
                            Interlocked.Increment(ref _served);
                        }
                        catch (Exception ex) when (ex is not OperationCanceledException)
                        {
                            LogHandlerFailed(log, request.Command.ToString(), ex);
                            response = IpcRequestHandler.Error(request.RequestId, "ipc.internal", "The service could not complete the request.");
                        }
                    }
                }
            }

            if (!await TryRespondAsync(pipe, response, ct).ConfigureAwait(false) || rejected >= options.MaxRejectedPerConnection)
            {
                return;
            }
        }
    }

    private static async Task<bool> TryRespondAsync(NamedPipeServerStream pipe, Contracts.Ipc.IpcResponse response, CancellationToken ct)
    {
        try
        {
            await IpcFraming.WriteAsync(pipe, IpcProtocol.Encode(response), ct).ConfigureAwait(false);
            return true;
        }
        catch (IOException)
        {
            return false;
        }
    }

    private async Task RecordAsync(string action, PipeCaller? caller, AuditOutcome outcome, string? detail)
    {
        try
        {
            await audit.RecordAsync(new AuditEntry(time.GetUtcNow(), caller?.UserSid ?? "service", action, caller?.Describe(), outcome, detail), CancellationToken.None).ConfigureAwait(false);
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            LogAuditFailed(log, action, ex);
        }
    }

    [LoggerMessage(Level = LogLevel.Information, Message = "Control pipe listening on {Pipe}")]
    private static partial void LogListening(ILogger logger, string pipe);

    [LoggerMessage(Level = LogLevel.Critical, Message = "Cannot create control pipe {Pipe}")]
    private static partial void LogCreateFailed(ILogger logger, string pipe, Exception ex);

    [LoggerMessage(Level = LogLevel.Error, Message = "Control pipe server failed")]
    private static partial void LogServerFailed(ILogger logger, Exception ex);

    [LoggerMessage(Level = LogLevel.Warning, Message = "IPC denied ({Caller}) {Command}: {Reason}")]
    private static partial void LogDenied(ILogger logger, string caller, string command, string reason);

    [LoggerMessage(Level = LogLevel.Error, Message = "IPC handler failed for {Command}")]
    private static partial void LogHandlerFailed(ILogger logger, string command, Exception ex);

    [LoggerMessage(Level = LogLevel.Error, Message = "Could not write IPC audit entry {Action}")]
    private static partial void LogAuditFailed(ILogger logger, string action, Exception ex);
}