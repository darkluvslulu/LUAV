using System.Buffers.Binary;
using System.Globalization;
using System.Net;
using System.Net.Sockets;

using LUAV.Domain.Telemetry;
using LUAV.Sensor.Contracts;

using Microsoft.Diagnostics.Tracing;

namespace LUAV.Sensor.Providers.Etw;

/// <summary>Raw Microsoft-Windows-Kernel-Network TCP connection event fields LUAV uses.</summary>
/// <param name="EventId">Manifest event id.</param>
/// <param name="Timestamp">Event time.</param>
/// <param name="ProcessId">Owning process (payload PID).</param>
/// <param name="Local">Local address (payload <c>saddr</c>).</param>
/// <param name="LocalPort">Local port, host byte order (payload <c>sport</c>).</param>
/// <param name="Remote">Remote address (payload <c>daddr</c>).</param>
/// <param name="RemotePort">Remote port, host byte order (payload <c>dport</c>).</param>
public readonly record struct KernelNetworkRecord(int EventId, DateTimeOffset Timestamp, int ProcessId, IPAddress? Local, ushort LocalPort, IPAddress? Remote, ushort RemotePort);

/// <summary>Normalises Kernel-Network records. Pure.</summary>
public sealed class KernelNetworkNormalizer : IEventNormalizer<KernelNetworkRecord>
{
    /// <summary>Microsoft-Windows-Kernel-Network.</summary>
    public static readonly Guid ProviderId = new("7dd42a49-5329-4832-8dfd-43d979153a88");

    /// <summary>TCP connection attempted, IPv4.</summary>
    public const int ConnectV4Id = 12;

    /// <summary>TCP connection accepted, IPv4.</summary>
    public const int AcceptV4Id = 15;

    /// <summary>TCP connection attempted, IPv6.</summary>
    public const int ConnectV6Id = 28;

    /// <summary>TCP connection accepted, IPv6.</summary>
    public const int AcceptV6Id = 31;

    /// <summary>IPV4 | IPV6.</summary>
    public const ulong Keywords = 0x10 | 0x20;

    /// <summary>Only connection events; send/receive (per packet) are excluded at the kernel.</summary>
    public static readonly IReadOnlyList<int> EventIds = [ConnectV4Id, AcceptV4Id, ConnectV6Id, AcceptV6Id];

    /// <inheritdoc/>
    public SensorEvent? Normalize(KernelNetworkRecord raw, EventEnvelope envelope)
    {
        EventAction? action = raw.EventId switch
        {
            ConnectV4Id or ConnectV6Id => EventAction.NetworkConnect,
            AcceptV4Id or AcceptV6Id => EventAction.NetworkAccept,
            _ => null,
        };

        if (action is null || raw.ProcessId < 0 || raw.Timestamp == default || raw.Local is null || raw.Remote is null)
        {
            return null;
        }

        return new NetworkEvent
        {
            EventId = Guid.CreateVersion7(envelope.ReceivedAt),
            SourceId = envelope.SourceId,
            Sequence = envelope.Sequence,
            Timestamp = raw.Timestamp,
            ReceivedAt = envelope.ReceivedAt,
            Action = action.Value,
            Process = new ProcessIdentity(raw.ProcessId, null),
            Transport = NetworkTransport.Tcp,
            Local = new IPEndPoint(raw.Local, raw.LocalPort),
            Remote = new IPEndPoint(raw.Remote, raw.RemotePort),
        };
    }
}

/// <summary>Options for <see cref="EtwNetworkEventSource"/>.</summary>
public sealed record EtwNetworkSourceOptions : EtwSourceOptions;

/// <summary>
/// TCP connect and accept (IPv4/IPv6) from the standard Microsoft-Windows-Kernel-Network provider. UDP, DNS and
/// per-packet traffic are not collected.
/// </summary>
public sealed class EtwNetworkEventSource : EtwEventSource<KernelNetworkRecord>
{
    /// <summary>Source id.</summary>
    public const string Id = "etw.kernel-network";

    /// <summary>ETW session name.</summary>
    public const string SessionName = "LUAV-KernelNetwork";

    /// <summary>Creates the source.</summary>
    public EtwNetworkEventSource(EtwNetworkSourceOptions? options = null, TimeProvider? time = null)
        : this(options, null, time, () => new EtwProviderTrace<KernelNetworkRecord>(
            (options ?? new EtwNetworkSourceOptions()).SessionName ?? SessionName,
            [new EtwProviderSpec(KernelNetworkNormalizer.ProviderId, KernelNetworkNormalizer.Keywords, KernelNetworkNormalizer.EventIds)],
            (data, _) => Parse(data),
            null,
            (options ?? new EtwNetworkSourceOptions()).FlushInterval))
    {
    }

    internal EtwNetworkEventSource(EtwNetworkSourceOptions? options, Func<bool>? isElevated, TimeProvider? time, Func<IEtwTrace<KernelNetworkRecord>> traceFactory)
        : base(Id, new HashSet<SensorEventKind> { SensorEventKind.Network }, "Administrator (standard ETW kernel provider)", options ?? new EtwNetworkSourceOptions(), isElevated, time, traceFactory, new KernelNetworkNormalizer())
    {
    }

    private protected override string SessionDescription => "Kernel-Network ETW session";

    internal static KernelNetworkRecord? Parse(TraceEvent data)
    {
        var id = (int)data.ID;
        var v6 = id is KernelNetworkNormalizer.ConnectV6Id or KernelNetworkNormalizer.AcceptV6Id;
        if (!v6 && id is not (KernelNetworkNormalizer.ConnectV4Id or KernelNetworkNormalizer.AcceptV4Id))
        {
            return null;
        }

        var pid = Payload.Int(data, "PID");
        var sport = Payload.UShort(data, "sport");
        var dport = Payload.UShort(data, "dport");
        if (pid is null || sport is null || dport is null)
        {
            return null;
        }

        return new KernelNetworkRecord(
            id,
            Payload.Timestamp(data),
            pid.Value,
            v6 ? V6(Payload.Bytes(data, "saddr")) : V4(Payload.UInt(data, "saddr")),
            NetworkPort(sport.Value),
            v6 ? V6(Payload.Bytes(data, "daddr")) : V4(Payload.UInt(data, "daddr")),
            NetworkPort(dport.Value));
    }

    /// <summary>The provider reports ports in network byte order.</summary>
    internal static ushort NetworkPort(ushort raw) => BinaryPrimitives.ReverseEndianness(raw);

    /// <summary>IPv4 address stored as the raw in_addr bytes (network order) read as a little-endian integer.</summary>
    internal static IPAddress? V4(uint? raw) => raw is { } v ? new IPAddress(v) : null;

    internal static IPAddress? V6(byte[]? raw) => raw is { Length: 16 } b ? new IPAddress(b) : null;

    private protected override string? SelfTestKey(in KernelNetworkRecord record) =>
        record.EventId is KernelNetworkNormalizer.ConnectV4Id or KernelNetworkNormalizer.ConnectV6Id ? PortPair(record.LocalPort, record.RemotePort) : null;

    private protected override string DescribeSelfTest(string key) => $"loopback TCP connection {key}";

    private protected override async Task<string> TriggerSelfTestAsync(CancellationToken ct)
    {
        var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start(1);
        try
        {
            var listenPort = ((IPEndPoint)listener.LocalEndpoint).Port;
            using var client = new TcpClient(AddressFamily.InterNetwork);
            var accept = listener.AcceptTcpClientAsync(ct).AsTask();
            await client.ConnectAsync(IPAddress.Loopback, listenPort, ct).ConfigureAwait(false);
            using var server = await accept.ConfigureAwait(false);
            var clientPort = ((IPEndPoint)client.Client.LocalEndPoint!).Port;
            return PortPair((ushort)clientPort, (ushort)listenPort);
        }
        finally
        {
            listener.Stop();
        }
    }

    /// <summary>Order-independent key, so the self-test does not depend on which side the provider calls local.</summary>
    private static string PortPair(ushort a, ushort b) =>
        string.Create(CultureInfo.InvariantCulture, $"{Math.Min(a, b)}-{Math.Max(a, b)}");
}