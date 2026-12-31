using System.Runtime.InteropServices;
using System.Net;
using System.Net.Sockets;
using CrioFire.Core.Interop;

namespace CrioFire.Core;

/// <summary>
/// A session with the Windows Base Filtering Engine (BFE), scoped to CrioFire's own
/// provider and sublayer. Every method needs administrator rights.
/// </summary>
/// <remarks>
/// Safety rules for this prototype:
/// <list type="bullet">
/// <item>Rules only ever match one application; there is no "block everything" filter,
/// so a mistake cannot cut the whole PC off the network.</item>
/// <item><see cref="SetPanic"/> (criofire panic) allows or blocks everything above every rule, keeping the rules.</item>
/// <item><see cref="RemoveAllFilters"/> (criofire panic remove) always removes every CrioFire filter.</item>
/// </list>
/// </remarks>
public sealed unsafe class WfpEngine : IDisposable, IDomainFilters
{
    private const string ProviderName = "CrioFire Private Firewall";
    private const string ProviderDescription = "criofire-provider: CrioFire Private Firewall by CrioSoft LLC";
    private const string SubLayerName = "CrioFire rules";
    private const string SubLayerDescription = "criofire-sublayer: per-app rules set by CrioFire Private Firewall";

    /// <summary>
    /// CrioFire's sublayer weight. Across sublayers a block always beats a permit, so CrioFire
    /// can add blocks on top of Windows Firewall but a CrioFire permit cannot override its blocks.
    /// </summary>
    private const ushort SubLayerWeight = 0x8000;

    // Rules pushed by a company's CrioFire Server live in their own sublayer, evaluated before the
    // user's: their blocks win over any user permit (block always wins across sublayers), and their
    // permits are hard permits (FWPM_FILTER_FLAG_CLEAR_ACTION_RIGHT) that user blocks cannot override.
    private const ushort ManagedSubLayerWeight = 0x8001;
    private const string ManagedSubLayerName = "CrioFire organization rules";
    private const string ManagedSubLayerDescription = "criofire-managed-sublayer: rules set by the organization's CrioFire Server";

    /// <summary>True while <see cref="Managed{T}"/> runs: rules are written to and matched in the managed sublayer.</summary>
    private bool _managed;

    // Filter weights inside CrioFire's sublayer (0-15): a user's rule beats the built-in permits,
    // which beat the catch-all block of Ask/Allow-list mode.
    private const byte RuleWeight = 10;
    private const byte ServiceRuleWeight = 11;   // a service rule beats a rule for all of svchost.exe
    private const byte BuiltInWeight = 5;
    private const byte DefaultBlockWeight = 0;
    private const byte BlocklistWeight = 15;   // no allow rule opens a listed network: exceptions do

    /// <summary>Addresses in one blocklist filter. Windows matches any of them; a few filters are quicker to replace than thousands.</summary>
    private const int BlocklistChunk = 500;

    /// <summary>
    /// Closed ports: above the rules for a program or a service, below those by port and address. So a
    /// program that may accept connections does not open a closed port, and a rule for the port does.
    /// </summary>
    private const ulong IncomingWeight = ((ulong)ServiceRuleWeight << 60) | 0x0FFF_FFFF_FFFF_FFFF;

    /// <summary>
    /// The panic filters' weight, a full 64-bit value above every other filter in the sublayer
    /// (rules use 4-bit weights, which the engine places in the top bits of their 64-bit weight).
    /// </summary>
    private const ulong PanicWeight = ulong.MaxValue - 1;

    /// <summary>Above everything, so that an administrator who blocks everything from afar can connect again.</summary>
    private const ulong StayConnectedWeight = ulong.MaxValue;

    private IntPtr _handle;

    private WfpEngine(IntPtr handle) => _handle = handle;

    /// <summary>
    /// What a new session's <see cref="BlockLocal"/> starts as. False, except where someone asks
    /// for the old behaviour (the service, from diagnostics.txt; the tests, which connect to
    /// their own PC).
    /// </summary>
    public static bool BlockLocalByDefault { get; set; }

    /// <summary>
    /// Whether block rules also stop connections that stay on this PC (localhost, or the PC's own
    /// address). Off by default: blocking a program from the network must not cut it off from the
    /// programs it works with on the same PC (a local server, a development tool, an assistant
    /// talking to an editor). A rule that names a local address itself (block 127.0.0.1) always
    /// applies.
    /// </summary>
    public bool BlockLocal { get; set; } = BlockLocalByDefault;

    /// <summary>Opens a session with the local filtering engine.</summary>
    public static WfpEngine Open()
    {
        if (!OperatingSystem.IsWindows())
        {
            throw new PlatformNotSupportedException("CrioFire needs Windows 10 or 11.");
        }

        if (!Environment.Is64BitProcess)
        {
            throw new PlatformNotSupportedException("CrioFire runs only as a 64-bit process (x64 or ARM64).");
        }

        Check("FwpmEngineOpen0", Fwpuclnt.FwpmEngineOpen0(null, FwpmFlags.RPC_C_AUTHN_WINNT, null, null, out var handle));
        return new WfpEngine(handle);
    }

    /// <summary>True when the criofire-provider is registered with the BFE.</summary>
    public bool IsInstalled()
    {
        ThrowIfDisposed();
        var key = WfpIds.ProviderKey;
        FWPM_PROVIDER0* provider = null;
        var result = Fwpuclnt.FwpmProviderGetByKey0(_handle, &key, &provider);
        if (result == FwpErrors.FWP_E_PROVIDER_NOT_FOUND)
        {
            return false;
        }

        // Expected not-found code per winerror.h; confirm on real hardware during Phase 0 testing.
        Check("FwpmProviderGetByKey0", result);
        Fwpuclnt.FwpmFreeMemory0((void**)&provider);
        return true;
    }

    /// <summary>Registers the criofire-provider and criofire-sublayer. Safe to call repeatedly.</summary>
    public void Install()
    {
        ThrowIfDisposed();
        using var tx = BeginTransaction();
        {
            var providerKey = WfpIds.ProviderKey;
            fixed (char* pName = ProviderName)
            fixed (char* pDesc = ProviderDescription)
            {
                var provider = new FWPM_PROVIDER0
                {
                    providerKey = providerKey,
                    displayData = new FWPM_DISPLAY_DATA0 { name = pName, description = pDesc },
                    flags = FwpmFlags.FWPM_PROVIDER_FLAG_PERSISTENT,
                };
                CheckAllowExisting("FwpmProviderAdd0", Fwpuclnt.FwpmProviderAdd0(_handle, &provider, null));
            }

            fixed (char* pName = SubLayerName)
            fixed (char* pDesc = SubLayerDescription)
            {
                var subLayer = new FWPM_SUBLAYER0
                {
                    subLayerKey = WfpIds.SubLayerKey,
                    displayData = new FWPM_DISPLAY_DATA0 { name = pName, description = pDesc },
                    flags = FwpmFlags.FWPM_SUBLAYER_FLAG_PERSISTENT,
                    providerKey = &providerKey,
                    weight = SubLayerWeight,
                };
                CheckAllowExisting("FwpmSubLayerAdd0", Fwpuclnt.FwpmSubLayerAdd0(_handle, &subLayer, null));
            }
        }

        tx.Commit();
        EnsureManagedSublayer();
        EnableNetEventCollection();
    }

    /// <summary>Adds the sublayer for organization rules (installs from before it existed get it here). Safe to call repeatedly.</summary>
    public void EnsureManagedSublayer()
    {
        ThrowIfDisposed();
        var providerKey = WfpIds.ProviderKey;
        fixed (char* pName = ManagedSubLayerName)
        fixed (char* pDesc = ManagedSubLayerDescription)
        {
            var subLayer = new FWPM_SUBLAYER0
            {
                subLayerKey = WfpIds.ManagedSubLayerKey,
                displayData = new FWPM_DISPLAY_DATA0 { name = pName, description = pDesc },
                flags = FwpmFlags.FWPM_SUBLAYER_FLAG_PERSISTENT,
                providerKey = &providerKey,
                weight = ManagedSubLayerWeight,
            };
            CheckAllowExisting("FwpmSubLayerAdd0", Fwpuclnt.FwpmSubLayerAdd0(_handle, &subLayer, null));
        }
    }

    /// <summary>
    /// Runs rule changes for the organization's rules: inside, SetAppRule, AddNetRule,
    /// SetServiceRule and the removals work on the managed sublayer only. Outside, they never touch
    /// organization rules.
    /// </summary>
    public T Managed<T>(Func<T> action)
    {
        ArgumentNullException.ThrowIfNull(action);
        ThrowIfDisposed();
        EnsureManagedSublayer();
        _managed = true;
        try
        {
            return action();
        }
        finally
        {
            _managed = false;
        }
    }

    /// <summary>Removes every organization rule (not panic). Returns how many filters were removed.</summary>
    public int ClearManaged()
    {
        ThrowIfDisposed();
        using var tx = BeginTransaction();
        var managed = ListFilters().Where(f => f.Managed && f.Kind != FilterKind.Panic).ToList();
        foreach (var filter in managed)
        {
            DeleteFilter(filter.FilterId, ignoreMissing: true);
        }

        tx.Commit();
        return managed.Count;
    }

    /// <summary>
    /// Turns on the engine's net event collection (FWPM_ENGINE_COLLECT_NET_EVENTS), so dropped
    /// connections can be read back with <see cref="ReadBlockedConnections"/>. A machine-wide
    /// setting that Windows usually has on already; CrioFire never turns it off.
    /// </summary>
    public void EnableNetEventCollection()
    {
        ThrowIfDisposed();
        var value = new FWP_VALUE0 { type = FWP_DATA_TYPE.FWP_UINT32, value = new FWP_VALUE_UNION { uint32 = 1 } };
        Check("FwpmEngineSetOption0", Fwpuclnt.FwpmEngineSetOption0(_handle, FWPM_ENGINE_OPTION.FWPM_ENGINE_COLLECT_NET_EVENTS, &value));
        _ = SetAllowedEventCollection(true);
    }

    /// <summary>
    /// The same, for calling now and then: another program can turn these machine-wide settings off, and
    /// then no connection is reported any more. Returns true when something had to be turned on again.
    /// </summary>
    public bool KeepNetEventCollection()
    {
        ThrowIfDisposed();
        var collecting = Option(FWPM_ENGINE_OPTION.FWPM_ENGINE_COLLECT_NET_EVENTS);
        var keywords = Option(FWPM_ENGINE_OPTION.FWPM_ENGINE_NET_EVENT_MATCH_ANY_KEYWORDS);
        if (collecting != 0 && (keywords is null || (keywords & FwpmNetEventKeywords.CLASSIFY_ALLOW) != 0))
        {
            return false;   // on, or Windows will not say
        }

        EnableNetEventCollection();
        return true;
    }

    private uint? Option(FWPM_ENGINE_OPTION option)
    {
        FWP_VALUE0* current = null;
        if (Fwpuclnt.FwpmEngineGetOption0(_handle, option, &current) != FwpErrors.ERROR_SUCCESS || current == null)
        {
            return null;
        }

        try
        {
            return current->type == FWP_DATA_TYPE.FWP_UINT32 ? current->value.uint32 : 0;
        }
        finally
        {
            Fwpuclnt.FwpmFreeMemory0((void**)&current);
        }
    }

    /// <summary>
    /// Turns recording of allowed connections (net event keyword CLASSIFY_ALLOW) on or off, keeping
    /// any other keywords set by other software. Machine-wide; Uninstall turns it off again.
    /// Returns false when this Windows version refuses it (blocking still works without it).
    /// </summary>
    public bool SetAllowedEventCollection(bool enabled)
    {
        ThrowIfDisposed();
        FWP_VALUE0* current = null;
        if (Fwpuclnt.FwpmEngineGetOption0(_handle, FWPM_ENGINE_OPTION.FWPM_ENGINE_NET_EVENT_MATCH_ANY_KEYWORDS, &current) != FwpErrors.ERROR_SUCCESS)
        {
            return false;
        }

        uint keywords;
        try
        {
            keywords = current != null && current->type == FWP_DATA_TYPE.FWP_UINT32 ? current->value.uint32 : 0;
        }
        finally
        {
            if (current != null)
            {
                Fwpuclnt.FwpmFreeMemory0((void**)&current);
            }
        }

        var wanted = enabled ? keywords | FwpmNetEventKeywords.CLASSIFY_ALLOW : keywords & ~FwpmNetEventKeywords.CLASSIFY_ALLOW;
        if (wanted == keywords)
        {
            return true;
        }

        var value = new FWP_VALUE0 { type = FWP_DATA_TYPE.FWP_UINT32, value = new FWP_VALUE_UNION { uint32 = wanted } };
        return Fwpuclnt.FwpmEngineSetOption0(_handle, FWPM_ENGINE_OPTION.FWPM_ENGINE_NET_EVENT_MATCH_ANY_KEYWORDS, &value) == FwpErrors.ERROR_SUCCESS;
    }

    /// <summary>
    /// Reads connections the filtering engine allowed between <paramref name="fromUtc"/> and
    /// <paramref name="toUtc"/>, with the reason: a CrioFire rule, an automatic permit, loopback,
    /// or no CrioFire rule at all. Needs <see cref="SetAllowedEventCollection"/> on.
    /// </summary>
    public IReadOnlyList<AllowedConnection> ReadAllowedConnections(DateTime fromUtc, DateTime? toUtc = null, NtPathMapper? paths = null, IReadOnlyList<CrioFireFilter>? filters = null)
    {
        ThrowIfDisposed();
        paths ??= NtPathMapper.FromSystem();
        filters ??= ListFilters();   // listing reads every filter on the PC: callers that poll pass the list they already have
        var result = new List<AllowedConnection>();

        var template = new FWPM_NET_EVENT_ENUM_TEMPLATE0
        {
            startTime = FILETIME.FromDateTime(fromUtc.ToUniversalTime()),
            endTime = FILETIME.FromDateTime((toUtc ?? DateTime.UtcNow).ToUniversalTime()),
        };

        IntPtr enumHandle;
        Check("FwpmNetEventCreateEnumHandle0", Fwpuclnt.FwpmNetEventCreateEnumHandle0(_handle, &template, &enumHandle));
        try
        {
            while (true)
            {
                FWPM_NET_EVENT2** entries = null;
                uint count = 0;
                Check("FwpmNetEventEnum2", Fwpuclnt.FwpmNetEventEnum2(_handle, enumHandle, 512, &entries, &count));
                try
                {
                    for (var i = 0; i < count; i++)
                    {
                        var e = entries[i];
                        if (e->type != FwpmNetEventTypes.FWPM_NET_EVENT_TYPE_CLASSIFY_ALLOW || e->details == null)
                        {
                            continue;
                        }

                        var allow = (FWPM_NET_EVENT_CLASSIFY_ALLOW0*)e->details;
                        var decoded = Decode(&e->header.common, allow->filterId, null, paths);
                        var direction = allow->msFwpDirection == FwpDirection.FWP_DIRECTION_IN
                            ? TrafficDirection.Inbound
                            : TrafficDirection.Outbound;
                        var connection = new AllowedConnection(
                            decoded.TimeUtc, decoded.AppPath, decoded.Protocol, decoded.Local, decoded.Remote, direction,
                            AllowReasons.IsLoopback(allow->isLoopback != 0, decoded.Local, decoded.Remote), allow->filterId, null);
                        result.Add(connection with { Rule = AllowReasons.Resolve(filters, connection) });
                    }
                }
                finally
                {
                    if (entries != null)
                    {
                        Fwpuclnt.FwpmFreeMemory0((void**)&entries);
                    }
                }

                if (count < 512)
                {
                    break;
                }
            }
        }
        finally
        {
            _ = Fwpuclnt.FwpmNetEventDestroyEnumHandle0(_handle, enumHandle);
        }

        result.Sort((a, b) => a.TimeUtc.CompareTo(b.TimeUtc));
        return result;
    }

    /// <summary>
    /// Reads connection attempts the filtering engine dropped between <paramref name="fromUtc"/> and
    /// <paramref name="toUtc"/> (default: now). The engine keeps a limited in-memory history, so poll
    /// regularly. With <paramref name="crioFireOnly"/>, drops caused by other firewalls are left out.
    /// </summary>
    public IReadOnlyList<BlockedConnection> ReadBlockedConnections(DateTime fromUtc, DateTime? toUtc = null, bool crioFireOnly = true, NtPathMapper? paths = null, IReadOnlyList<CrioFireFilter>? filters = null)
    {
        ThrowIfDisposed();
        paths ??= NtPathMapper.FromSystem();
        var ours = (filters ?? ListFilters()).ToDictionary(f => f.FilterId);
        var result = new List<BlockedConnection>();

        var template = new FWPM_NET_EVENT_ENUM_TEMPLATE0
        {
            startTime = FILETIME.FromDateTime(fromUtc.ToUniversalTime()),
            endTime = FILETIME.FromDateTime((toUtc ?? DateTime.UtcNow).ToUniversalTime()),
        };

        IntPtr enumHandle;
        Check("FwpmNetEventCreateEnumHandle0", Fwpuclnt.FwpmNetEventCreateEnumHandle0(_handle, &template, &enumHandle));
        try
        {
            while (true)
            {
                // Enum2, not Enum0: once allowed events are recorded, Enum0 fails with
                // FWP_E_INVALID_ENUMERATOR because version 0 cannot represent them.
                FWPM_NET_EVENT2** entries = null;
                uint count = 0;
                Check("FwpmNetEventEnum2", Fwpuclnt.FwpmNetEventEnum2(_handle, enumHandle, 256, &entries, &count));
                try
                {
                    for (var i = 0; i < count; i++)
                    {
                        var e = entries[i];
                        if (e->type != FwpmNetEventTypes.FWPM_NET_EVENT_TYPE_CLASSIFY_DROP || e->details == null)
                        {
                            continue;
                        }

                        // FWPM_NET_EVENT_CLASSIFY_DROP2 starts like DROP0: filterId first.
                        var drop = (FWPM_NET_EVENT_CLASSIFY_DROP0*)e->details;
                        ours.TryGetValue(drop->filterId, out var rule);
                        if (crioFireOnly && rule is null)
                        {
                            continue;
                        }

                        result.Add(Decode(&e->header.common, drop->filterId, rule, paths));
                    }
                }
                finally
                {
                    if (entries != null)
                    {
                        Fwpuclnt.FwpmFreeMemory0((void**)&entries);
                    }
                }

                if (count < 256)
                {
                    break;
                }
            }
        }
        finally
        {
            _ = Fwpuclnt.FwpmNetEventDestroyEnumHandle0(_handle, enumHandle);
        }

        result.Sort((a, b) => a.TimeUtc.CompareTo(b.TimeUtc));
        return result;
    }

    /// <summary>
    /// Has Windows deliver blocked and allowed connections as they happen, until the result is
    /// disposed. The connections come without their rule (<see cref="BlockedConnection.Rule"/> is
    /// null): look it up by FilterId. The callbacks run on Windows' own threads, several at a time.
    /// Unlike <see cref="ReadBlockedConnections"/> and <see cref="ReadAllowedConnections"/>, this
    /// leaks nothing: see <see cref="NetEventFeed"/>.
    /// </summary>
    public IDisposable SubscribeNetEvents(Action<BlockedConnection> blocked, Action<AllowedConnection> allowed)
    {
        ArgumentNullException.ThrowIfNull(blocked);
        ArgumentNullException.ThrowIfNull(allowed);
        ThrowIfDisposed();
        return new NetEventSubscription(_handle, blocked, allowed);
    }

    private sealed class NetEventSubscription : IDisposable
    {
        private static readonly TimeSpan PathsFor = TimeSpan.FromMinutes(2);

        private readonly IntPtr _engine;
        private readonly Action<BlockedConnection> _blocked;
        private readonly Action<AllowedConnection> _allowed;
        private readonly Lock _gate = new();
        private System.Runtime.InteropServices.GCHandle _self;
        private IntPtr _events;
        private NtPathMapper _paths = NtPathMapper.FromSystem();
        private DateTime _pathsReadUtc = DateTime.UtcNow;

        public NetEventSubscription(IntPtr engine, Action<BlockedConnection> blocked, Action<AllowedConnection> allowed)
        {
            _engine = engine;
            _blocked = blocked;
            _allowed = allowed;
            _self = System.Runtime.InteropServices.GCHandle.Alloc(this);
            var subscription = default(FWPM_NET_EVENT_SUBSCRIPTION0);
            var context = (void*)System.Runtime.InteropServices.GCHandle.ToIntPtr(_self);
            IntPtr events;
            uint result;
            try
            {
                // The newest version of the call (Windows 10 1809 and later). Measured on Windows 11
                // and Server 2025: only this one delivers allowed connections; version 1 delivers
                // the blocked ones alone.
                result = Fwpuclnt.FwpmNetEventSubscribe4(engine, &subscription, &OnEvent5, context, &events);
            }
            catch (EntryPointNotFoundException)
            {
                result = Fwpuclnt.FwpmNetEventSubscribe1(engine, &subscription, &OnEvent, context, &events);
            }

            if (result != FwpErrors.ERROR_SUCCESS)
            {
                _self.Free();
                Check("FwpmNetEventSubscribe1", result);
            }

            _events = events;
        }

        public void Dispose()
        {
            if (_events != IntPtr.Zero)
            {
                _ = Fwpuclnt.FwpmNetEventUnsubscribe0(_engine, _events);   // returns when no callback is running any more
                _events = IntPtr.Zero;
            }

            if (_self.IsAllocated)
            {
                _self.Free();
            }
        }

        /// <summary>Drive letters for the paths Windows reports; read again now and then (a drive can be added).</summary>
        private NtPathMapper Paths()
        {
            lock (_gate)
            {
                if (DateTime.UtcNow - _pathsReadUtc > PathsFor)
                {
                    _paths = NtPathMapper.FromSystem();
                    _pathsReadUtc = DateTime.UtcNow;
                }

                return _paths;
            }
        }

        /// <summary>Version 1 of the call: a FWPM_NET_EVENT2.</summary>
        [System.Runtime.InteropServices.UnmanagedCallersOnly]
        private static void OnEvent(void* context, FWPM_NET_EVENT2* e)
        {
            if (e != null)
            {
                Deliver(context, &e->header.common, e->type, e->details);
            }
        }

        /// <summary>
        /// Version 4 of the call: a FWPM_NET_EVENT5. Its header (FWPM_NET_EVENT_HEADER3) starts like
        /// HEADER2 and adds an enterprise id, policy flags and an effective name: 32 bytes. The type
        /// and the pointer to the details follow, as in every version.
        /// </summary>
        [System.Runtime.InteropServices.UnmanagedCallersOnly]
        private static void OnEvent5(void* context, void* e)
        {
            if (e != null)
            {
                var afterHeader = (byte*)e + sizeof(FWPM_NET_EVENT_HEADER2) + 32;
                Deliver(context, (FWPM_NET_EVENT_HEADER0*)e, *(uint*)afterHeader, *(void**)(afterHeader + 8));
            }
        }

        private static void Deliver(void* context, FWPM_NET_EVENT_HEADER0* header, uint type, void* details)
        {
            try
            {
                if (context == null || details == null
                    || System.Runtime.InteropServices.GCHandle.FromIntPtr((IntPtr)context).Target is not NetEventSubscription self)
                {
                    return;
                }

                if (type == FwpmNetEventTypes.FWPM_NET_EVENT_TYPE_CLASSIFY_DROP)
                {
                    // FWPM_NET_EVENT_CLASSIFY_DROP2 starts like DROP0: filterId first.
                    var drop = (FWPM_NET_EVENT_CLASSIFY_DROP0*)details;
                    self._blocked(Decode(header, drop->filterId, null, self.Paths()));
                }
                else if (type == FwpmNetEventTypes.FWPM_NET_EVENT_TYPE_CLASSIFY_ALLOW)
                {
                    var allow = (FWPM_NET_EVENT_CLASSIFY_ALLOW0*)details;
                    var decoded = Decode(header, allow->filterId, null, self.Paths());
                    var direction = allow->msFwpDirection == FwpDirection.FWP_DIRECTION_IN ? TrafficDirection.Inbound : TrafficDirection.Outbound;
                    self._allowed(new AllowedConnection(
                        decoded.TimeUtc, decoded.AppPath, decoded.Protocol, decoded.Local, decoded.Remote, direction,
                        AllowReasons.IsLoopback(allow->isLoopback != 0, decoded.Local, decoded.Remote), allow->filterId, null));
                }
            }
#pragma warning disable CA1031 // Nothing may cross back into Windows' own thread: it would end the service.
            catch (Exception)
            {
            }
#pragma warning restore CA1031
        }
    }

    private static BlockedConnection Decode(FWPM_NET_EVENT_HEADER0* h, ulong filterId, CrioFireFilter? rule, NtPathMapper paths)
    {
        string? app = null;
        if ((h->flags & FwpmNetEventFlags.APP_ID_SET) != 0 && h->appId.data != null)
        {
            var nt = NetEventDecoding.DecodeAppId(new ReadOnlySpan<byte>(h->appId.data, checked((int)h->appId.size)));
            app = nt is null ? null : paths.ToDosPath(nt);
        }

        var isV6 = (h->flags & FwpmNetEventFlags.IP_VERSION_SET) != 0 && h->ipVersion == 1;
        IPAddress? Address(FWP_ADDR_UNION* a) => isV6
            ? new IPAddress(new ReadOnlySpan<byte>(a->v6, 16))
            : NetEventDecoding.FromHostOrderV4(a->v4);

        IPEndPoint? local = (h->flags & FwpmNetEventFlags.LOCAL_ADDR_SET) != 0
            ? new IPEndPoint(Address(&h->localAddr)!, (h->flags & FwpmNetEventFlags.LOCAL_PORT_SET) != 0 ? h->localPort : 0)
            : null;
        IPEndPoint? remote = (h->flags & FwpmNetEventFlags.REMOTE_ADDR_SET) != 0
            ? new IPEndPoint(Address(&h->remoteAddr)!, (h->flags & FwpmNetEventFlags.REMOTE_PORT_SET) != 0 ? h->remotePort : 0)
            : null;

        var protocol = (h->flags & FwpmNetEventFlags.IP_PROTOCOL_SET) != 0 ? (ProtocolType)h->ipProtocol : ProtocolType.Unknown;
        return new BlockedConnection(h->timeStamp.ToDateTime(), app, protocol, local, remote, filterId, rule);
    }

    /// <summary>Removes every CrioFire filter, then the sublayer and provider.</summary>
    public void Uninstall()
    {
        ThrowIfDisposed();
        using var tx = BeginTransaction();
        {
            foreach (var filter in ListFilters())
            {
                DeleteFilter(filter.FilterId, ignoreMissing: true);
            }

            ReplaceBootFilters(1, []);   // before the sublayer they are in
            ReplaceBootFilters(2, []);
            var subLayerKey = WfpIds.SubLayerKey;
            var result = Fwpuclnt.FwpmSubLayerDeleteByKey0(_handle, &subLayerKey);
            if (result != FwpErrors.FWP_E_SUBLAYER_NOT_FOUND)
            {
                Check("FwpmSubLayerDeleteByKey0", result);
            }

            var managedKey = WfpIds.ManagedSubLayerKey;
            result = Fwpuclnt.FwpmSubLayerDeleteByKey0(_handle, &managedKey);
            if (result != FwpErrors.FWP_E_SUBLAYER_NOT_FOUND)
            {
                Check("FwpmSubLayerDeleteByKey0", result);
            }

            var providerKey = WfpIds.ProviderKey;
            result = Fwpuclnt.FwpmProviderDeleteByKey0(_handle, &providerKey);
            if (result != FwpErrors.FWP_E_PROVIDER_NOT_FOUND)
            {
                Check("FwpmProviderDeleteByKey0", result);
            }
        }

        tx.Commit();
        _ = SetAllowedEventCollection(false);
    }

    /// <summary>
    /// Sets the rule for one application, replacing any earlier CrioFire rule for the same
    /// app in the same direction. Returns the IDs of the filters added (one per IP version
    /// and direction). With <paramref name="networks"/>, the rule applies on those kinds of
    /// network only; elsewhere the mode decides, as for a program without a rule.
    /// </summary>
    public IReadOnlyList<ulong> SetAppRule(string appPath, RuleAction action, TrafficDirection direction, NetworkProfiles networks = NetworkProfiles.Any)
    {
        ThrowIfDisposed();
        ArgumentException.ThrowIfNullOrWhiteSpace(appPath);

        KnownApps.RequireLocal(appPath);
        var fullPath = KnownApps.Normalize(appPath);
        if (StoreApps.IsPackage(fullPath))
        {
            return SetPackageRule(fullPath, action, direction, StoreApps.RootFromPath(appPath), networks);
        }

        var kernel = KnownApps.IsKernel(fullPath);
        if (!kernel && !File.Exists(fullPath))
        {
            throw new FileNotFoundException("No program at that path.", fullPath);
        }

        using var appId = kernel ? AppId.ForKernel() : AppId.FromFile(fullPath);
        using var tx = BeginTransaction();
        var layers = FilterLayers.For(direction);
        RemoveAppRulesInternal(fullPath, layers);
        var added = AddAppRuleFilters(appId, fullPath, action, direction, networks);
        tx.Commit();
        return added;
    }

    /// <summary>The current mode, read from the filters themselves (no default block = Learning).</summary>
    public FirewallMode GetMode()
    {
        ThrowIfDisposed();
        return ListFilters().FirstOrDefault(f => f.Kind == FilterKind.DefaultBlock)?.Mode ?? FirewallMode.Learning;
    }

    /// <summary>
    /// Switches the firewall mode. Ask and Allow-list add a catch-all outbound block (loopback is
    /// exempt) below the user's rules, plus built-in permits so Windows keeps working: services
    /// hosted in svchost.exe (DNS, DHCP, Windows Update) and the kernel ("System"). Learning removes
    /// them. Inbound traffic is left to Windows Firewall and per-app inbound rules.
    /// </summary>
    /// <param name="alsoAllow">
    /// Programs to give an outbound allow rule at the same time (programs that already have a
    /// CrioFire rule are left alone), e.g. the programs running right now.
    /// </param>
    /// <param name="policy">Which automatic permits to add; default: the saved <see cref="AutoRulePolicy"/>.</param>
    public void SetMode(FirewallMode mode, IEnumerable<string>? alsoAllow = null, AutoRulePolicy? policy = null)
    {
        ThrowIfDisposed();
        policy ??= AutoRulePolicy.Load(AutoRulePolicy.DefaultPath);
        var existingRules = ListFilters()
            .Where(f => f.Rule is not null)
            .Select(f => f.Rule!.AppPath)
            .ToHashSet(StringComparer.OrdinalIgnoreCase);

        var extraApps = new List<(AppId Id, string Path)>();
        try
        {
            foreach (var path in (alsoAllow ?? []).Where(p => !KnownApps.IsNetworkPath(p)).Select(Path.GetFullPath).Distinct(StringComparer.OrdinalIgnoreCase))
            {
                if (!existingRules.Contains(path) && File.Exists(path))
                {
                    try
                    {
                        extraApps.Add((AppId.FromFile(path), path));
                    }
                    catch (WfpException)
                    {
                        // A program we cannot resolve (e.g. on a removed drive) just gets no rule.
                    }
                }
            }

            using var tx = BeginTransaction();
            foreach (var filter in ListFilters().Where(f => f.Kind is FilterKind.DefaultBlock or FilterKind.BuiltInAllow))
            {
                DeleteFilter(filter.FilterId, ignoreMissing: true);
            }

            foreach (var (id, path) in extraApps)
            {
                AddAppRuleFilters(id, path, RuleAction.Allow, TrafficDirection.Outbound, NetworkProfiles.Any);
            }

            if (mode != FirewallMode.Learning)
            {
                AddBuiltIns(policy);

                foreach (var layer in new[] { FilterLayers.ConnectV4, FilterLayers.ConnectV6 })
                {
                    var notLoopback = new FWPM_FILTER_CONDITION0
                    {
                        fieldKey = WfpIds.ConditionFlags,
                        matchType = FWP_MATCH_TYPE.FWP_MATCH_FLAGS_NONE_SET,
                        conditionValue = new FWP_VALUE0
                        {
                            type = FWP_DATA_TYPE.FWP_UINT32,
                            value = new FWP_VALUE_UNION { uint32 = FwpConditionFlags.FWP_CONDITION_FLAG_IS_LOOPBACK },
                        },
                    };
                    var name = mode == FirewallMode.Ask ? "CrioFire: block programs without a rule (ask)" : "CrioFire: block programs without a rule (allow-list)";
                    AddFilter(layer, name, FilterDescriptions.DefaultBlock(mode), FwpActionType.FWP_ACTION_BLOCK, DefaultBlockWeight, &notLoopback, 1);
                }
            }

            tx.Commit();
        }
        finally
        {
            foreach (var (id, _) in extraApps)
            {
                id.Dispose();
            }
        }
    }

    /// <summary>
    /// Switches one automatic permit (svchost or system) on or off, saves the choice and, in Ask
    /// and Allow-list modes, applies it at once. Turning "svchost" off in Ask mode stops DNS for
    /// every program without its own rule.
    /// </summary>
    public void SetAutoRule(string name, bool enabled, string? policyPath = null)
    {
        ThrowIfDisposed();
        policyPath ??= AutoRulePolicy.DefaultPath;
        var policy = AutoRulePolicy.Load(policyPath);
        policy.Set(name, enabled);
        policy.Save(policyPath);

        RefreshAutoRules(policy);
    }

    /// <summary>
    /// Makes the automatic permits in force as the policy (and this version of CrioFire) has them. False
    /// in Learning mode, which has none.
    /// </summary>
    public bool RefreshAutoRules(AutoRulePolicy policy)
    {
        ArgumentNullException.ThrowIfNull(policy);
        ThrowIfDisposed();
        var filters = ListFilters();
        if (!filters.Any(f => f.Kind == FilterKind.DefaultBlock))
        {
            return false;   // nothing to change until the mode changes
        }

        using var tx = BeginTransaction();
        foreach (var filter in filters.Where(f => f.Kind == FilterKind.BuiltInAllow))
        {
            DeleteFilter(filter.FilterId, ignoreMissing: true);
        }

        AddBuiltIns(policy);
        tx.Commit();
        return true;
    }

    /// <summary>Which automatic permits are switched on, and which are in force right now.</summary>
    public IReadOnlyList<(string Name, bool Enabled, bool Active)> GetAutoRules(string? policyPath = null)
    {
        ThrowIfDisposed();
        var policy = AutoRulePolicy.Load(policyPath ?? AutoRulePolicy.DefaultPath);
        var active = ListFilters().Where(f => f.Kind == FilterKind.BuiltInAllow).Select(f => f.BuiltIn).ToHashSet(StringComparer.OrdinalIgnoreCase);
        return AutoRulePolicy.Names.Select(n => (n, policy.IsEnabled(n), n == AutoRulePolicy.Essential ? policy.IsEnabled(n) && active.Contains(AutoRulePolicy.WindowsServices) : active.Contains(n))).ToList();
    }

    /// <summary>
    /// Sets the rule for one Windows service, replacing an earlier one in the same direction.
    /// Matched by the service SID, so it works inside a shared svchost.exe for services that run
    /// with a service SID (most Windows services do).
    /// </summary>
    public IReadOnlyList<ulong> SetServiceRule(string serviceName, RuleAction action, TrafficDirection direction, NetworkProfiles networks = NetworkProfiles.Any)
    {
        ThrowIfDisposed();
        if (!ServiceRule.IsValidName(serviceName))
        {
            throw new ArgumentException("Not a valid service name.", nameof(serviceName));
        }

        var rule = new ServiceRule(action, direction, serviceName, NetworkScope.Normalize(networks));
        using var sd = SecurityDescriptor.FromSddl(ServiceSid.Sddl(ServiceSid.For(serviceName)));
        using var tx = BeginTransaction();
        var layers = FilterLayers.For(direction);
        RemoveServiceRulesInternal(serviceName, layers);

        var condition = new FWPM_FILTER_CONDITION0
        {
            fieldKey = WfpIds.ConditionAleUserId,
            matchType = FWP_MATCH_TYPE.FWP_MATCH_EQUAL,
            conditionValue = new FWP_VALUE0
            {
                type = FWP_DATA_TYPE.FWP_SECURITY_DESCRIPTOR_TYPE,
                value = new FWP_VALUE_UNION { byteBlob = sd.Blob },
            },
        };
        var name = $"CrioFire: {RuleDescription.ActionText(action)} service {serviceName}";
        var type = action == RuleAction.Block ? FwpActionType.FWP_ACTION_BLOCK : FwpActionType.FWP_ACTION_PERMIT;
        var added = new List<ulong>();
        foreach (var layer in layers)
        {
            added.Add(AddFilter(layer, name, rule.Format(), type, ServiceRuleWeight, &condition, 1, rule.Networks));
        }

        tx.Commit();
        return added;
    }

    /// <summary>Removes CrioFire's rules for one Windows service in the given direction.</summary>
    public int RemoveServiceRules(string serviceName, TrafficDirection direction = TrafficDirection.Both)
    {
        ThrowIfDisposed();
        using var tx = BeginTransaction();
        var removed = RemoveServiceRulesInternal(serviceName, FilterLayers.For(direction));
        tx.Commit();
        return removed;
    }

    /// <summary>Removes CrioFire's rules for one application in the given direction.</summary>
    public int RemoveAppRules(string appPath, TrafficDirection direction = TrafficDirection.Both)
    {
        ThrowIfDisposed();
        var fullPath = KnownApps.Normalize(appPath);
        using var tx = BeginTransaction();
        var removed = RemoveAppRulesInternal(fullPath, FilterLayers.For(direction));
        tx.Commit();
        return removed;
    }

    /// <summary>
    /// Removes one CrioFire filter by ID; for a network rule, all of that rule's filters (one per
    /// layer). Refuses filters that CrioFire does not own. Returns how many filters were removed.
    /// </summary>
    public int RemoveFilter(ulong filterId)
    {
        ThrowIfDisposed();
        using var tx = BeginTransaction();
        var filters = ListFilters();
        var target = filters.FirstOrDefault(f => f.FilterId == filterId)
            ?? throw new InvalidOperationException($"Filter {filterId} does not belong to CrioFire, or does not exist.");
        if (target.Managed != _managed)
        {
            throw new InvalidOperationException("That rule is set by your organization's CrioFire Server.");
        }

        var removed = 0;
        if (target.Net is { } net)
        {
            removed = RemoveNetRuleInternal(filters, net.Format());
        }
        else
        {
            DeleteFilter(filterId, ignoreMissing: false);
            removed = 1;
        }

        tx.Commit();
        return removed;
    }

    /// <summary>
    /// Adds a rule by port and/or remote address, optionally for one program, replacing an
    /// identical rule. One filter per matching layer: an IPv4-only address list adds no IPv6
    /// filters (an IPv6 filter without the address condition would match everything).
    /// </summary>
    public IReadOnlyList<ulong> AddNetRule(NetRule rule)
    {
        ThrowIfDisposed();
        ArgumentNullException.ThrowIfNull(rule);
        if (rule.AppPath is not null && !File.Exists(rule.AppPath))
        {
            throw new FileNotFoundException("No program at that path.", rule.AppPath);
        }

        using var appId = rule.AppPath is null ? null : AppId.FromFile(rule.AppPath);
        using var tx = BeginTransaction();
        var description = rule.Format();
        RemoveNetRuleInternal(ListFilters(), description);

        var name = $"CrioFire: {RuleDescription.ActionText(rule.Action)} {rule.Summary()}";
        var action = rule.Action == RuleAction.Block ? FwpActionType.FWP_ACTION_BLOCK : FwpActionType.FWP_ACTION_PERMIT;
        var added = new List<ulong>();
        foreach (var layer in FilterLayers.For(rule.Direction))
        {
            var v6 = layer == FilterLayers.ConnectV6 || layer == FilterLayers.RecvAcceptV6;
            var family = v6 ? System.Net.Sockets.AddressFamily.InterNetworkV6 : System.Net.Sockets.AddressFamily.InterNetwork;
            var addresses = rule.AddressList.Where(a => a.Family == family).ToList();
            if (rule.AddressList.Count > 0 && addresses.Count == 0)
            {
                continue;
            }

            added.Add(AddNetFilter(layer, rule, addresses, appId, name, description, action));
        }

        if (added.Count == 0)
        {
            throw new ArgumentException("None of the addresses can be used: give at least one IPv4 or IPv6 address.");
        }

        tx.Commit();
        return added;
    }

    /// <summary>
    /// Replaces the threat blocklists (none: removes them), in one step so there is no moment
    /// without them: connections with these addresses are blocked for every program, in every
    /// mode. Panic "allow everything" and the organization's permits still win.
    /// </summary>
    public void SetBlocklist(IReadOnlyList<BlocklistPart> lists)
    {
        ArgumentNullException.ThrowIfNull(lists);
        ReplaceAddressBlocks(FilterKind.Blocklist, [.. lists.Select(l => ($"CrioFire: threat blocklist ({l.Name})", FilterDescriptions.Blocklist(l.Id), l.InboundOnly, l.Ranges))]);
    }

    /// <summary>Replaces the addresses on the list of blocked addresses.</summary>
    /// <param name="ranges">Those that kept failing to sign in: incoming connections only.</param>
    /// <param name="bothWays">Those blocked by hand or for being on a threat blocklist.</param>
    public void SetOffenders(IReadOnlyList<AddressRange> ranges, IReadOnlyList<AddressRange> bothWays)
    {
        ArgumentNullException.ThrowIfNull(ranges);
        ArgumentNullException.ThrowIfNull(bothWays);
        ReplaceAddressBlocks(FilterKind.Offender, [("CrioFire: kept failing to sign in", FilterDescriptions.Offender, true, ranges), ("CrioFire: blocked address", FilterDescriptions.Offender, false, bothWays)]);
    }

    /// <summary>Replaces the closed ports (none: opens them), in one step.</summary>
    public void SetIncoming(IReadOnlyList<IncomingBlock> blocks)
    {
        ArgumentNullException.ThrowIfNull(blocks);
        ThrowIfDisposed();
        var old = ListFilters().Where(f => f.Kind == FilterKind.Incoming).ToList();
        if (old.Count == 0 && blocks.Count == 0)
        {
            return;
        }

        using var tx = BeginTransaction();
        foreach (var filter in old)
        {
            DeleteFilter(filter.FilterId, ignoreMissing: true);
        }

        foreach (var block in blocks)
        {
            Add(block);
        }

        ReplaceBootFilters(1, [.. blocks.Select(b => (Action)(() => Add(b)))]);
        tx.Commit();

        void Add(IncomingBlock block)
        {
            var rule = new NetRule(RuleAction.Block, TrafficDirection.Inbound, block.Udp ? NetProtocol.Udp : NetProtocol.Tcp, string.Empty, string.Empty, null);
            var layer = block.Family == System.Net.Sockets.AddressFamily.InterNetworkV6 ? FilterLayers.RecvAcceptV6 : FilterLayers.RecvAcceptV4;
            AddNetFilter(layer, rule, [.. block.From ?? []], null, "CrioFire: closed for incoming connections", FilterDescriptions.Incoming, FwpActionType.FWP_ACTION_BLOCK, exactly: IncomingWeight, exactPorts: block.Ports);
        }
    }

    /// <summary>The most startup filters of one kind.</summary>
    private const int MostBootFilters = 64;

    /// <summary>Startup filters of one kind: 1 closed ports, 2 panic. They have keys of their own, and ListFilters leaves them out: each repeats a filter that is there already.</summary>
    private static Guid BootKey(int kind, int number) => new(0x6b0c9a11, 0x5f27, 0x4c0e, 0x9d, 0x41, 0x2e, 0x7a, 0x13, 0xc5, (byte)kind, (byte)number);

    /// <summary>Set while filters for the time before Windows' filtering service runs are added.</summary>
    private Guid? _boot;

    /// <summary>
    /// Between the start of the network driver and that of Windows' filtering service, rules are not in
    /// force yet; filters marked for that time are. Windows changes over from one to the other without a gap.
    /// </summary>
    private void ReplaceBootFilters(int kind, IReadOnlyList<Action> add)
    {
        for (var i = 0; i < MostBootFilters; i++)
        {
            var key = BootKey(kind, i);
            var result = Fwpuclnt.FwpmFilterDeleteByKey0(_handle, &key);
            if (result != FwpErrors.FWP_E_FILTER_NOT_FOUND)
            {
                Check("FwpmFilterDeleteByKey0", result);
            }
        }

        try
        {
            for (var i = 0; i < Math.Min(add.Count, MostBootFilters); i++)
            {
                _boot = BootKey(kind, i);
                add[i]();
            }
        }
        finally
        {
            _boot = null;
        }
    }

    /// <summary>How many startup filters there are; for tests and diagnostics.</summary>
    public int CountBootFilters()
    {
        ThrowIfDisposed();
        var count = 0;
        foreach (var kind in new[] { 1, 2 })
        {
            for (var i = 0; i < MostBootFilters; i++)
            {
                var key = BootKey(kind, i);
                FWPM_FILTER0* filter = null;
                if (Fwpuclnt.FwpmFilterGetByKey0(_handle, &key, &filter) == FwpErrors.ERROR_SUCCESS && filter != null)
                {
                    count++;
                    Fwpuclnt.FwpmFreeMemory0((void**)&filter);
                }
            }
        }

        return count;
    }

    private void ReplaceAddressBlocks(FilterKind kind, List<(string Name, string Description, bool InboundOnly, IReadOnlyList<AddressRange> Ranges)> blocks)
    {
        ThrowIfDisposed();
        var old = ListFilters().Where(f => f.Kind == kind).ToList();
        if (old.Count == 0 && blocks.All(b => b.Ranges.Count == 0))
        {
            return;
        }

        var rule = new NetRule(RuleAction.Block, TrafficDirection.Both, NetProtocol.Any, string.Empty, string.Empty, null);
        using var tx = BeginTransaction();
        foreach (var filter in old)
        {
            DeleteFilter(filter.FilterId, ignoreMissing: true);
        }

        foreach (var (name, description, inboundOnly, ranges) in blocks)
        {
            foreach (var layer in FilterLayers.For(inboundOnly ? TrafficDirection.Inbound : TrafficDirection.Both))
            {
                var v6 = layer == FilterLayers.ConnectV6 || layer == FilterLayers.RecvAcceptV6;
                foreach (var chunk in ranges.Where(r => (r.Family == System.Net.Sockets.AddressFamily.InterNetworkV6) == v6).Chunk(BlocklistChunk))
                {
                    AddNetFilter(layer, rule, [.. chunk], null, name, description, FwpActionType.FWP_ACTION_BLOCK, BlocklistWeight);
                }
            }
        }

        tx.Commit();
    }

    public IReadOnlyList<(ulong FilterId, DomainAddress Address)> ListDomainAddresses() =>
        ListFilters().Where(f => f.Domain is not null).Select(f => (f.FilterId, f.Domain!)).ToList();

    /// <summary>
    /// Adds the filter for one address a domain rule's names resolved to: outgoing connections to
    /// that address (for the rule's program and networks only, when it has them). An organization's
    /// rule goes in the organization's sublayer.
    /// </summary>
    public void AddDomainAddress(DomainRule rule, IPAddress address)
    {
        ThrowIfDisposed();
        ArgumentNullException.ThrowIfNull(rule);
        ArgumentNullException.ThrowIfNull(address);
        var net = rule.ForAddress(address, out var error) ?? throw new ArgumentException(error);
        if (net.AppPath is not null && !File.Exists(net.AppPath))
        {
            throw new FileNotFoundException("No program at that path.", net.AppPath);
        }

        if (rule.Managed && !_managed)
        {
            Managed(() =>
            {
                AddDomainAddress(rule, address);
                return 0;
            });
            return;
        }

        using var appId = net.AppPath is null ? null : AppId.FromFile(net.AppPath);
        using var tx = BeginTransaction();
        var layer = address.AddressFamily == System.Net.Sockets.AddressFamily.InterNetworkV6 ? FilterLayers.ConnectV6 : FilterLayers.ConnectV4;
        var description = new DomainAddress(rule.Id, rule.Action, rule.Networks, address, rule.AppPath).Format();
        var action = rule.Action == RuleAction.Block ? FwpActionType.FWP_ACTION_BLOCK : FwpActionType.FWP_ACTION_PERMIT;
        AddNetFilter(layer, net, net.AddressList.ToList(), appId, $"CrioFire: {rule.Summary()} ({address})", description, action);
        tx.Commit();
    }

    /// <summary>Removes filters by id (ones already gone are skipped).</summary>
    public void RemoveFilters(IEnumerable<ulong> filterIds)
    {
        ThrowIfDisposed();
        ArgumentNullException.ThrowIfNull(filterIds);
        var ids = filterIds.ToList();
        if (ids.Count == 0)
        {
            return;
        }

        using var tx = BeginTransaction();
        foreach (var id in ids)
        {
            DeleteFilter(id, ignoreMissing: true);
        }

        tx.Commit();
    }

    /// <summary>Recovery: removes every CrioFire filter (keeps provider and sublayer). Returns the count.</summary>
    /// <summary>
    /// The panic switch. <see cref="PanicState.AllowAll"/> lets every connection through and
    /// <see cref="PanicState.BlockAll"/> blocks every network connection in and out (loopback still
    /// works), both above every rule; rules, mode and automatic rules are left as they are, so
    /// <see cref="PanicState.Off"/> brings everything back. Kept across restarts like any rule.
    /// </summary>
    /// <param name="keep">Who stays connected all the same.</param>
    /// <returns>How many panic filters were added (0 for Off).</returns>
    public int SetPanic(PanicState state, IReadOnlyList<KeptAccess>? keep = null)
    {
        ThrowIfDisposed();
        using var tx = BeginTransaction();
        foreach (var filter in ListFilters().Where(f => f.Kind == FilterKind.Panic || (f.Kind == FilterKind.StayConnected && f.Managed)))
        {
            DeleteFilter(filter.FilterId, ignoreMissing: true);
        }

        if (state == PanicState.BlockAll && keep is { Count: > 0 })
        {
            EnsureManagedSublayer();
            AddStayConnected(keep, StayConnectedKeeper.VpnProgram, managed: true);
        }

        var added = 0;
        if (state != PanicState.Off)
        {
            var notLoopback = new FWPM_FILTER_CONDITION0
            {
                fieldKey = WfpIds.ConditionFlags,
                matchType = FWP_MATCH_TYPE.FWP_MATCH_FLAGS_NONE_SET,
                conditionValue = new FWP_VALUE0
                {
                    type = FWP_DATA_TYPE.FWP_UINT32,
                    value = new FWP_VALUE_UNION { uint32 = FwpConditionFlags.FWP_CONDITION_FLAG_IS_LOOPBACK },
                },
            };
            var weight = PanicWeight;
            var weightValue = new FWP_VALUE0 { type = FWP_DATA_TYPE.FWP_UINT64, value = new FWP_VALUE_UNION { uint64 = &weight } };
            foreach (var layer in FilterLayers.All)
            {
                if (state == PanicState.AllowAll)
                {
                    AddFilter(layer, "CrioFire panic: allow everything (rules paused)", FilterDescriptions.Panic(state),
                        FwpActionType.FWP_ACTION_PERMIT, weightValue, null, 0);
                }
                else
                {
                    AddFilter(layer, "CrioFire panic: block all network traffic", FilterDescriptions.Panic(state),
                        FwpActionType.FWP_ACTION_BLOCK, weightValue, &notLoopback, 1);

                    // The same block above the organization's rules, whose permits would otherwise win.
                    EnsureManagedSublayer();
                    _managed = true;
                    try
                    {
                        AddFilter(layer, "CrioFire panic: block all network traffic", FilterDescriptions.Panic(state),
                            FwpActionType.FWP_ACTION_BLOCK, weightValue, &notLoopback, 1);
                    }
                    finally
                    {
                        _managed = false;
                    }
                }

                added++;
            }
        }

        ReplaceBootFilters(2, state != PanicState.BlockAll ? [] : [.. FilterLayers.All.Select(layer => (Action)(() => AddPanicBlock(layer)))]);
        tx.Commit();
        return added;
    }

    /// <summary>Replaces the filters that keep administrators connected; does nothing when they are there already.</summary>
    /// <param name="program">The program an address is reached through (a VPN's), or null.</param>
    public void SetStayConnected(IReadOnlyList<KeptAccess> keep, Func<AddressRange, string?> program)
    {
        ArgumentNullException.ThrowIfNull(keep);
        ArgumentNullException.ThrowIfNull(program);
        ThrowIfDisposed();
        var all = ListFilters();
        var old = all.Where(f => f.Kind == FilterKind.StayConnected).ToList();

        // Panic blocks above the organization's rules too: there it needs the same exception.
        var twice = all.Any(f => f is { Kind: FilterKind.Panic, Panic: PanicState.BlockAll });
        var wanted = StayConnectedNames(keep, program);
        if (old.Where(f => !f.Managed).Select(f => f.Name).Order(StringComparer.Ordinal).SequenceEqual(wanted)
            && old.Where(f => f.Managed).Select(f => f.Name).Order(StringComparer.Ordinal).SequenceEqual(twice ? wanted : []))
        {
            return;
        }

        using var tx = BeginTransaction();
        foreach (var filter in old)
        {
            DeleteFilter(filter.FilterId, ignoreMissing: true);
        }

        AddStayConnected(keep, program, managed: false);
        if (twice && keep.Count > 0)
        {
            EnsureManagedSublayer();
            AddStayConnected(keep, program, managed: true);
        }

        tx.Commit();
    }

    private static string VpnName(string program) => $"CrioFire: keeps the VPN online ({Path.GetFileName(program)})";

    private static List<string> StayConnectedNames(IReadOnlyList<KeptAccess> keep, Func<AddressRange, string?> program) =>
        [.. keep.Select(k => k.Name).Concat(VpnPrograms(keep, program).SelectMany(p => Enumerable.Repeat(VpnName(p), FilterLayers.All.Count))).Order(StringComparer.Ordinal)];

    private static IEnumerable<string> VpnPrograms(IReadOnlyList<KeptAccess> keep, Func<AddressRange, string?> program) =>
        keep.Select(k => AddressRange.TryParse(k.Address, out var r) ? program(r!) : null).OfType<string>().Distinct(StringComparer.OrdinalIgnoreCase);

    private void AddStayConnected(IReadOnlyList<KeptAccess> keep, Func<AddressRange, string?> program, bool managed)
    {
        _managed = managed;
        try
        {
            foreach (var k in keep)
            {
                if (AddressRange.TryParse(k.Address, out var range) && StayConnected.PortsOf(k) is { Count: > 0 } ports)
                {
                    var layer = range!.Family == System.Net.Sockets.AddressFamily.InterNetworkV6 ? FilterLayers.RecvAcceptV6 : FilterLayers.RecvAcceptV4;
                    var rule = new NetRule(RuleAction.Allow, TrafficDirection.Inbound, NetProtocol.Any, string.Empty, string.Empty, null);
                    AddNetFilter(layer, rule, [range], null, k.Name, FilterDescriptions.StayConnected, FwpActionType.FWP_ACTION_PERMIT, exactly: StayConnectedWeight,
                        exactPorts: [.. ports.Select(p => new PortRange((ushort)p, (ushort)p))]);
                }
            }

            foreach (var vpn in VpnPrograms(keep, program))
            {
                using var app = AppId.FromFile(vpn);
                foreach (var layer in FilterLayers.All)
                {
                    AddNetFilter(layer, new NetRule(RuleAction.Allow, layer.Direction, NetProtocol.Any, string.Empty, string.Empty, vpn), [], app, VpnName(vpn), FilterDescriptions.StayConnected,
                        FwpActionType.FWP_ACTION_PERMIT, exactly: StayConnectedWeight);
                }
            }
        }
        finally
        {
            _managed = false;
        }
    }

    private void AddPanicBlock(FilterLayer layer)
    {
        var weight = PanicWeight;
        var notLocal = NotLocal();
        AddFilter(layer, "CrioFire panic: block all network traffic", FilterDescriptions.Panic(PanicState.BlockAll), FwpActionType.FWP_ACTION_BLOCK,
            new FWP_VALUE0 { type = FWP_DATA_TYPE.FWP_UINT64, value = new FWP_VALUE_UNION { uint64 = &weight } }, &notLocal, 1);
    }

    /// <summary>
    /// Who made a filter, for any filter in Windows' filtering engine (CrioFire's or another
    /// program's): its name, and the name of its provider (null when it has none, as with many of
    /// Windows' own). Null when there is no such filter any more.
    /// </summary>
    public FilterOwner? DescribeFilter(ulong filterId)
    {
        ThrowIfDisposed();
        FWPM_FILTER0* filter = null;
        if (Fwpuclnt.FwpmFilterGetById0(_handle, filterId, &filter) != FwpErrors.ERROR_SUCCESS || filter == null)
        {
            return null;
        }

        try
        {
            var name = filter->displayData.name == null ? null : new string(filter->displayData.name);
            string? provider = null;
            if (filter->providerKey != null)
            {
                FWPM_PROVIDER0* owner = null;
                var key = *filter->providerKey;
                if (Fwpuclnt.FwpmProviderGetByKey0(_handle, &key, &owner) == FwpErrors.ERROR_SUCCESS && owner != null)
                {
                    provider = owner->displayData.name == null ? key.ToString() : new string(owner->displayData.name);
                    Fwpuclnt.FwpmFreeMemory0((void**)&owner);
                }
                else
                {
                    provider = key.ToString();
                }
            }

            return new FilterOwner(name, provider, filter->providerKey != null && *filter->providerKey == WfpIds.ProviderKey);
        }
        finally
        {
            Fwpuclnt.FwpmFreeMemory0((void**)&filter);
        }
    }

    /// <summary>The panic switch's current state.</summary>
    public PanicState GetPanic()
    {
        ThrowIfDisposed();
        return ListFilters().FirstOrDefault(f => f.Kind == FilterKind.Panic)?.Panic ?? PanicState.Off;
    }

    public int RemoveAllFilters()
    {
        ThrowIfDisposed();
        using var tx = BeginTransaction();
        // Organization rules stay (the server manages them); panic filters go wherever they are.
        var filters = ListFilters().Where(f => !f.Managed || f.Kind == FilterKind.Panic).ToList();
        foreach (var filter in filters)
        {
            DeleteFilter(filter.FilterId, ignoreMissing: true);
        }

        ReplaceBootFilters(1, []);
        ReplaceBootFilters(2, []);
        tx.Commit();
        return filters.Count;
    }

    /// <summary>Lists the filters that belong to the criofire-provider, without those that only hold while Windows starts.</summary>
    public IReadOnlyList<CrioFireFilter> ListFilters()
    {
        ThrowIfDisposed();
        var result = new List<CrioFireFilter>();

        IntPtr enumHandle;
        // A null template enumerates every filter; we keep only ours. Simple and layout-safe.
        Check("FwpmFilterCreateEnumHandle0", Fwpuclnt.FwpmFilterCreateEnumHandle0(_handle, null, &enumHandle));
        try
        {
            while (true)
            {
                FWPM_FILTER0** entries = null;
                uint count = 0;
                Check("FwpmFilterEnum0", Fwpuclnt.FwpmFilterEnum0(_handle, enumHandle, 256, &entries, &count));
                try
                {
                    for (var i = 0; i < count; i++)
                    {
                        var f = entries[i];
                        if (f->providerKey == null || *f->providerKey != WfpIds.ProviderKey || (f->flags & FwpmFlags.FWPM_FILTER_FLAG_BOOTTIME) != 0)   // those for the start of Windows: see ReplaceBootFilters
                        {
                            continue;
                        }

                        var name = f->displayData.name == null ? string.Empty : new string(f->displayData.name);
                        var description = f->displayData.description == null ? null : new string(f->displayData.description);
                        var rule = RuleDescription.TryParse(description, out var parsed) ? parsed : null;
                        var (kind, mode) = FilterDescriptions.Classify(description);
                        var net = kind == FilterKind.NetRule && NetRule.TryParse(description, out var parsedNet) ? parsedNet : null;
                        var service = kind == FilterKind.ServiceRule && ServiceRule.TryParse(description, out var parsedService) ? parsedService : null;
                        var builtIn = kind == FilterKind.BuiltInAllow ? FilterDescriptions.BuiltInName(description) : null;
                        var panic = kind == FilterKind.Panic ? FilterDescriptions.PanicOf(description) : null;
                        var domain = kind == FilterKind.DomainAddress && DomainAddress.TryParse(description, out var parsedDomain) ? parsedDomain : null;
                        result.Add(new CrioFireFilter(f->filterId, name, FilterLayers.Find(f->layerKey), rule, kind, mode, net, builtIn, service, panic,
                            Managed: f->subLayerKey == WfpIds.ManagedSubLayerKey, Domain: domain, Blocks: f->action.type == FwpActionType.FWP_ACTION_BLOCK));
                    }
                }
                finally
                {
                    if (entries != null)
                    {
                        Fwpuclnt.FwpmFreeMemory0((void**)&entries);
                    }
                }

                if (count < 256)
                {
                    break;
                }
            }
        }
        finally
        {
            _ = Fwpuclnt.FwpmFilterDestroyEnumHandle0(_handle, enumHandle);
        }

        return result;
    }

    public void Dispose()
    {
        if (_handle != IntPtr.Zero)
        {
            _ = Fwpuclnt.FwpmEngineClose0(_handle);
            _handle = IntPtr.Zero;
        }
    }

    /// <summary>
    /// A rule for a Microsoft Store app, by package family: one filter on the package SID (which
    /// covers sandboxed Store apps whatever their version), plus one per program file of the
    /// installed version (for desktop apps from the Store, which run without a sandbox). The
    /// service renews these when the app updates (<see cref="StoreApps.Refresh"/>).
    /// </summary>
    private List<ulong> SetPackageRule(string key, RuleAction action, TrafficDirection direction, string? root, NetworkProfiles networks)
    {
        var family = StoreApps.Family(key);
        string[] roots = root is null ? [StoreApps.DefaultRoot] : [StoreApps.DefaultRoot, root];
        var programs = StoreApps.Programs(family, roots);
        networks = NetworkScope.Normalize(networks);
        var description = new RuleDescription(action, direction, key, networks).Format();
        var name = $"CrioFire: {RuleDescription.ActionText(action)} {StoreApps.DisplayName(key)}";
        var type = action == RuleAction.Block ? FwpActionType.FWP_ACTION_BLOCK : FwpActionType.FWP_ACTION_PERMIT;

        var hr = Userenv.DeriveAppContainerSidFromAppContainerName(family.ToLowerInvariant(), out var sid);
        if (hr != 0)
        {
            throw new ArgumentException($"'{family}' is not a valid Store app package family.");
        }

        try
        {
            using var tx = BeginTransaction();
            var layers = FilterLayers.For(direction);
            RemoveAppRulesInternal(key, layers);
            var added = new List<ulong>();
            foreach (var layer in layers)
            {
                var condition = new FWPM_FILTER_CONDITION0
                {
                    fieldKey = WfpIds.ConditionAlePackageId,
                    matchType = FWP_MATCH_TYPE.FWP_MATCH_EQUAL,
                    conditionValue = new FWP_VALUE0
                    {
                        type = FWP_DATA_TYPE.FWP_SID,
                        value = new FWP_VALUE_UNION { sid = (void*)sid },
                    },
                };
                added.Add(AddFilter(layer, name, description, type, RuleWeight, &condition, 1, networks));
            }

            foreach (var program in programs)
            {
                AppId appId;
                try
                {
                    appId = AppId.FromFile(program);
                }
                catch (WfpException)
                {
                    continue;   // a file being replaced by an update; the next renewal picks it up
                }

                using (appId)
                {
                    foreach (var layer in layers)
                    {
                        added.Add(AddAppIdFilter(layer, appId, name, description, type, RuleWeight, networks));
                    }
                }
            }

            tx.Commit();
            return added;
        }
        finally
        {
            _ = Userenv.FreeSid(sid);
        }
    }

    private List<ulong> AddAppRuleFilters(AppId appId, string fullPath, RuleAction action, TrafficDirection direction, NetworkProfiles networks)
    {
        networks = NetworkScope.Normalize(networks);
        var description = new RuleDescription(action, direction, fullPath, networks).Format();
        var name = $"CrioFire: {RuleDescription.ActionText(action)} {Path.GetFileName(fullPath)}";
        var type = action == RuleAction.Block ? FwpActionType.FWP_ACTION_BLOCK : FwpActionType.FWP_ACTION_PERMIT;
        var added = new List<ulong>();
        foreach (var layer in FilterLayers.For(direction))
        {
            added.Add(AddAppIdFilter(layer, appId, name, description, type, RuleWeight, networks));
        }

        return added;
    }

    private ulong AddAppIdFilter(FilterLayer layer, AppId appId, string name, string description, uint action, byte weight, NetworkProfiles networks = NetworkProfiles.Any)
    {
        var condition = new FWPM_FILTER_CONDITION0
        {
            fieldKey = WfpIds.ConditionAleAppId,
            matchType = FWP_MATCH_TYPE.FWP_MATCH_EQUAL,
            conditionValue = new FWP_VALUE0
            {
                type = FWP_DATA_TYPE.FWP_BYTE_BLOB_TYPE,
                value = new FWP_VALUE_UNION { byteBlob = appId.Blob },
            },
        };
        return AddFilter(layer, name, description, action, weight, &condition, 1, networks);
    }

    private ulong AddFilter(FilterLayer layer, string name, string description, uint action, byte weight, FWPM_FILTER_CONDITION0* conditions, uint conditionCount,
        NetworkProfiles networks = NetworkProfiles.Any) =>
        AddFilter(layer, name, description, action, new FWP_VALUE0 { type = FWP_DATA_TYPE.FWP_UINT8, value = new FWP_VALUE_UNION { uint8 = weight } }, conditions, conditionCount, networks);

    /// <summary>
    /// Adds a filter. With <paramref name="networks"/>, also one condition per kind of network on
    /// FWPM_CONDITION_CURRENT_PROFILE_ID; WFP ORs conditions on the same field, so the filter
    /// matches traffic on any of those networks.
    /// </summary>
    private ulong AddFilter(FilterLayer layer, string name, string description, uint action, FWP_VALUE0 weight, FWPM_FILTER_CONDITION0* conditions, uint conditionCount,
        NetworkProfiles networks = NetworkProfiles.Any)
    {
        var profileIds = NetworkScope.ProfileIds(networks);
        if (profileIds.Count == 0)
        {
            return AddFilterExactly(layer, name, description, action, weight, conditions, conditionCount);
        }

        var total = conditionCount + (uint)profileIds.Count;
        var all = (FWPM_FILTER_CONDITION0*)NativeMemory.AllocZeroed(total, (nuint)sizeof(FWPM_FILTER_CONDITION0));
        try
        {
            for (var i = 0; i < conditionCount; i++)
            {
                all[i] = conditions[i];
            }

            for (var i = 0; i < profileIds.Count; i++)
            {
                all[conditionCount + i] = new FWPM_FILTER_CONDITION0
                {
                    fieldKey = WfpIds.ConditionCurrentProfileId,
                    matchType = FWP_MATCH_TYPE.FWP_MATCH_EQUAL,
                    conditionValue = new FWP_VALUE0 { type = FWP_DATA_TYPE.FWP_UINT32, value = new FWP_VALUE_UNION { uint32 = profileIds[i] } },
                };
            }

            return AddFilterExactly(layer, name, description, action, weight, all, total);
        }
        finally
        {
            NativeMemory.Free(all);
        }
    }

    private ulong AddFilterExactly(FilterLayer layer, string name, string description, uint action, FWP_VALUE0 weight, FWPM_FILTER_CONDITION0* conditions, uint conditionCount)
    {
        if (action == FwpActionType.FWP_ACTION_BLOCK && !BlockLocal && !SettlesLocal(conditions, conditionCount))
        {
            // Every block spares connections that stay on this PC (see BlockLocal).
            var withLocal = (FWPM_FILTER_CONDITION0*)NativeMemory.AllocZeroed(conditionCount + 1, (nuint)sizeof(FWPM_FILTER_CONDITION0));
            try
            {
                for (var i = 0; i < conditionCount; i++)
                {
                    withLocal[i] = conditions[i];
                }

                withLocal[conditionCount] = NotLocal();
                return AddFilterAsGiven(layer, name, description, action, weight, withLocal, conditionCount + 1);
            }
            finally
            {
                NativeMemory.Free(withLocal);
            }
        }

        return AddFilterAsGiven(layer, name, description, action, weight, conditions, conditionCount);
    }

    /// <summary>Matches connections that leave this PC: the "loopback" flag is not set.</summary>
    private static FWPM_FILTER_CONDITION0 NotLocal() => new()
    {
        fieldKey = WfpIds.ConditionFlags,
        matchType = FWP_MATCH_TYPE.FWP_MATCH_FLAGS_NONE_SET,
        conditionValue = new FWP_VALUE0
        {
            type = FWP_DATA_TYPE.FWP_UINT32,
            value = new FWP_VALUE_UNION { uint32 = FwpConditionFlags.FWP_CONDITION_FLAG_IS_LOOPBACK },
        },
    };

    /// <summary>
    /// Whether a filter's conditions already decide about local connections: they test the flags
    /// themselves, or name a loopback address (127.x.x.x or ::1), alone or inside a range.
    /// </summary>
    private static bool SettlesLocal(FWPM_FILTER_CONDITION0* conditions, uint count)
    {
        const uint LoopbackLow = 0x7F000000, LoopbackHigh = 0x7FFFFFFF;   // 127.0.0.0/8, host order
        ReadOnlySpan<byte> v6 = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
        for (var i = 0; i < count; i++)
        {
            var c = conditions[i];
            if (c.fieldKey == WfpIds.ConditionFlags)
            {
                return true;
            }

            if (c.fieldKey != WfpIds.ConditionIpRemoteAddress)
            {
                continue;
            }

            var value = c.conditionValue;
            if (value.type == FWP_DATA_TYPE.FWP_UINT32 && value.value.uint32 is >= LoopbackLow and <= LoopbackHigh)
            {
                return true;
            }

            if (value.type == FWP_DATA_TYPE.FWP_BYTE_ARRAY16_TYPE && value.value.byteArray16 != null && new ReadOnlySpan<byte>(value.value.byteArray16, 16).SequenceEqual(v6))
            {
                return true;
            }

            if (value.type == FWP_DATA_TYPE.FWP_RANGE_TYPE && value.value.rangeValue != null)
            {
                var (low, high) = (value.value.rangeValue->valueLow, value.value.rangeValue->valueHigh);
                if (low.type == FWP_DATA_TYPE.FWP_UINT32 && low.value.uint32 <= LoopbackHigh && high.value.uint32 >= LoopbackLow)
                {
                    return true;
                }

                if (low.type == FWP_DATA_TYPE.FWP_BYTE_ARRAY16_TYPE && low.value.byteArray16 != null && high.value.byteArray16 != null
                    && new ReadOnlySpan<byte>(low.value.byteArray16, 16).SequenceCompareTo(v6) <= 0
                    && new ReadOnlySpan<byte>(high.value.byteArray16, 16).SequenceCompareTo(v6) >= 0)
                {
                    return true;
                }
            }
        }

        return false;
    }

    /// <summary>
    /// Gives the block rules made by an earlier version the same exception for connections that
    /// stay on this PC: each such filter is replaced by one with the extra condition, everything
    /// else as it was. Does nothing with <see cref="BlockLocal"/> on. Returns how many it replaced.
    /// </summary>
    public int SpareLocalInExistingBlocks()
    {
        ThrowIfDisposed();
        if (BlockLocal)
        {
            return 0;
        }

        var replaced = 0;
        using var tx = BeginTransaction();
        foreach (var id in ListFilters().Select(f => f.FilterId))
        {
            FWPM_FILTER0* old = null;
            if (Fwpuclnt.FwpmFilterGetById0(_handle, id, &old) != FwpErrors.ERROR_SUCCESS || old == null)
            {
                continue;
            }

            try
            {
                if (old->action.type != FwpActionType.FWP_ACTION_BLOCK || SettlesLocal(old->filterCondition, old->numFilterConditions))
                {
                    continue;
                }

                var count = old->numFilterConditions;
                var conditions = (FWPM_FILTER_CONDITION0*)NativeMemory.AllocZeroed(count + 1, (nuint)sizeof(FWPM_FILTER_CONDITION0));
                try
                {
                    for (var i = 0; i < count; i++)
                    {
                        conditions[i] = old->filterCondition[i];
                    }

                    conditions[count] = NotLocal();
                    var copy = *old;                 // name, description, layer, sublayer, weight and flags as they were
                    copy.filterKey = Guid.Empty;     // Windows gives the new filter a key and an id of its own
                    copy.filterId = 0;
                    copy.flags &= FwpmFlags.FWPM_FILTER_FLAG_PERSISTENT | FwpmFlags.FWPM_FILTER_FLAG_CLEAR_ACTION_RIGHT;   // not the ones Windows sets itself
                    copy.reserved = null;
                    copy.effectiveWeight = default;
                    copy.numFilterConditions = count + 1;
                    copy.filterCondition = conditions;
                    ulong added;
                    Check("FwpmFilterAdd0", Fwpuclnt.FwpmFilterAdd0(_handle, &copy, null, &added));
                    DeleteFilter(id, ignoreMissing: true);
                    replaced++;
                }
                finally
                {
                    NativeMemory.Free(conditions);
                }
            }
            finally
            {
                Fwpuclnt.FwpmFreeMemory0((void**)&old);
            }
        }

        tx.Commit();
        return replaced;
    }

    private ulong AddFilterAsGiven(FilterLayer layer, string name, string description, uint action, FWP_VALUE0 weight, FWPM_FILTER_CONDITION0* conditions, uint conditionCount)
    {
        var providerKey = WfpIds.ProviderKey;
        fixed (char* pName = name)
        fixed (char* pDesc = description)
        {
            var filter = new FWPM_FILTER0
            {
                displayData = new FWPM_DISPLAY_DATA0 { name = pName, description = pDesc },
                filterKey = _boot ?? Guid.Empty,
                flags = (_boot is null ? FwpmFlags.FWPM_FILTER_FLAG_PERSISTENT : FwpmFlags.FWPM_FILTER_FLAG_BOOTTIME)
                    | (_managed && action == FwpActionType.FWP_ACTION_PERMIT ? FwpmFlags.FWPM_FILTER_FLAG_CLEAR_ACTION_RIGHT : 0),
                providerKey = &providerKey,
                layerKey = layer.Key,
                subLayerKey = _managed ? WfpIds.ManagedSubLayerKey : WfpIds.SubLayerKey,
                weight = weight,
                numFilterConditions = conditionCount,
                filterCondition = conditions,
                action = new FWPM_ACTION0 { type = action },
            };

            ulong id;
            Check("FwpmFilterAdd0", Fwpuclnt.FwpmFilterAdd0(_handle, &filter, null, &id));
            return id;
        }
    }

    private void AddBuiltIns(AutoRulePolicy policy)
    {
        var layers = new[] { FilterLayers.ConnectV4, FilterLayers.ConnectV6 };
        if (policy.IsEnabled(AutoRulePolicy.WindowsServices))
        {
            var svchost = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.System), "svchost.exe");
            using var svchostId = AppId.FromFile(svchost);
            if (policy.IsEnabled(AutoRulePolicy.Essential))
            {
                foreach (var needed in AutoRulePolicy.EssentialServices)
                {
                    using var sd = SecurityDescriptor.FromSddl(ServiceSid.Sddl(ServiceSid.For(needed)));
                    var condition = new FWPM_FILTER_CONDITION0
                    {
                        fieldKey = WfpIds.ConditionAleUserId,
                        matchType = FWP_MATCH_TYPE.FWP_MATCH_EQUAL,
                        conditionValue = new FWP_VALUE0 { type = FWP_DATA_TYPE.FWP_SECURITY_DESCRIPTOR_TYPE, value = new FWP_VALUE_UNION { byteBlob = sd.Blob } },
                    };
                    foreach (var layer in layers)
                    {
                        AddFilter(layer, $"CrioFire: allow the Windows service {needed}", FilterDescriptions.BuiltInAllow(AutoRulePolicy.WindowsServices), FwpActionType.FWP_ACTION_PERMIT, BuiltInWeight, &condition, 1);
                    }
                }
            }

            foreach (var layer in policy.IsEnabled(AutoRulePolicy.Essential) ? [] : layers)
            {
                AddAppIdFilter(layer, svchostId, "CrioFire: allow Windows services", FilterDescriptions.BuiltInAllow(AutoRulePolicy.WindowsServices), FwpActionType.FWP_ACTION_PERMIT, BuiltInWeight);
            }
        }

        // CrioFire's own service may reach the company's CrioFire Server, whatever the mode.
        var service = Path.Combine(AppContext.BaseDirectory, KnownApps.CrioFireService);
        if (File.Exists(service))
        {
            using var serviceId = AppId.FromFile(service);
            foreach (var layer in layers)
            {
                AddAppIdFilter(layer, serviceId, "CrioFire: allow CrioFire's own service", FilterDescriptions.BuiltInAllow(KnownApps.CrioFireServiceRule), FwpActionType.FWP_ACTION_PERMIT, BuiltInWeight);
            }
        }

        if (policy.IsEnabled(AutoRulePolicy.WindowsKernel))
        {
            using var systemId = AppId.ForKernel();
            var near = LocalNetwork.KernelRule();
            foreach (var layer in layers)
            {
                var family = layer == FilterLayers.ConnectV6 ? System.Net.Sockets.AddressFamily.InterNetworkV6 : System.Net.Sockets.AddressFamily.InterNetwork;
                AddNetFilter(layer, near, near.AddressList.Where(a => a.Family == family).ToList(), systemId, "CrioFire: allow Windows kernel (local network and VPNs)",
                    FilterDescriptions.BuiltInAllow(AutoRulePolicy.WindowsKernel), FwpActionType.FWP_ACTION_PERMIT, BuiltInWeight);
            }
        }

        // The local network: every program may reach private, link-local, multicast and broadcast
        // addresses, on home and work networks only. At the automatic rules' weight, so a program
        // the user blocked stays blocked here too.
        if (policy.IsEnabled(AutoRulePolicy.LocalNetwork))
        {
            var lan = LocalNetwork.AsRule();
            foreach (var layer in layers)
            {
                var family = layer == FilterLayers.ConnectV6 ? System.Net.Sockets.AddressFamily.InterNetworkV6 : System.Net.Sockets.AddressFamily.InterNetwork;
                AddNetFilter(layer, lan, lan.AddressList.Where(a => a.Family == family).ToList(), null, "CrioFire: allow the local network (home and work networks)",
                    FilterDescriptions.BuiltInAllow(AutoRulePolicy.LocalNetwork), FwpActionType.FWP_ACTION_PERMIT, BuiltInWeight);
            }
        }
    }

    private int RemoveServiceRulesInternal(string serviceName, IReadOnlyList<FilterLayer> layers)
    {
        var removed = 0;
        foreach (var filter in ListFilters())
        {
            if (filter.Service is not null
                && filter.Layer is not null
                && filter.Managed == _managed
                && layers.Contains(filter.Layer)
                && string.Equals(filter.Service.ServiceName, serviceName, StringComparison.OrdinalIgnoreCase))
            {
                DeleteFilter(filter.FilterId, ignoreMissing: true);
                removed++;
            }
        }

        return removed;
    }

    private int RemoveNetRuleInternal(IReadOnlyList<CrioFireFilter> filters, string description)
    {
        var removed = 0;
        foreach (var filter in filters.Where(f => f.Net is not null && f.Managed == _managed && f.Net.Format() == description))
        {
            DeleteFilter(filter.FilterId, ignoreMissing: true);
            removed++;
        }

        return removed;
    }

    /// <summary>
    /// Builds one filter's conditions. WFP ORs conditions on the same field and ANDs different
    /// fields: (app) AND (protocol: tcp OR udp) AND (port: a OR b) AND (address: x OR y).
    /// </summary>
    private ulong AddNetFilter(FilterLayer layer, NetRule rule, List<AddressRange> addresses, AppId? appId, string name, string description, uint action, byte? weight = null, ulong? exactly = null, IReadOnlyList<PortRange>? exactPorts = null)
    {
        var ports = exactPorts ?? rule.PortList;
        if (ports.Count == 0 && (exactPorts is not null || rule.Ports.Trim() is not ("" or "*")))
        {
            throw new ArgumentException($"'{rule.Ports}' is not a list of ports.");   // without the condition the filter would match every port
        }

        byte[] protocols = rule.Protocol switch
        {
            NetProtocol.Tcp => [6],
            NetProtocol.Udp => [17],
            _ when ports.Count > 0 => [6, 17],   // ports only exist for TCP and UDP
            _ => [],
        };
        var count = (appId is null ? 0 : 1) + protocols.Length + ports.Count + addresses.Count;
        var portField = layer.Direction == TrafficDirection.Outbound ? WfpIds.ConditionIpRemotePort : WfpIds.ConditionIpLocalPort;

        // Everything a condition points at must stay put until FwpmFilterAdd0 has copied it.
        var conditions = (FWPM_FILTER_CONDITION0*)NativeMemory.AllocZeroed((nuint)count, (nuint)sizeof(FWPM_FILTER_CONDITION0));
        var ranges = (FWP_RANGE0*)NativeMemory.AllocZeroed((nuint)Math.Max(1, ports.Count + addresses.Count), (nuint)sizeof(FWP_RANGE0));
        var v6Bytes = (byte*)NativeMemory.AllocZeroed((nuint)Math.Max(1, addresses.Count * 32));
        try
        {
            var i = 0;
            var r = 0;
            if (appId is not null)
            {
                conditions[i++] = new FWPM_FILTER_CONDITION0
                {
                    fieldKey = WfpIds.ConditionAleAppId,
                    matchType = FWP_MATCH_TYPE.FWP_MATCH_EQUAL,
                    conditionValue = new FWP_VALUE0 { type = FWP_DATA_TYPE.FWP_BYTE_BLOB_TYPE, value = new FWP_VALUE_UNION { byteBlob = appId.Blob } },
                };
            }

            foreach (var protocol in protocols)
            {
                conditions[i++] = new FWPM_FILTER_CONDITION0
                {
                    fieldKey = WfpIds.ConditionIpProtocol,
                    matchType = FWP_MATCH_TYPE.FWP_MATCH_EQUAL,
                    conditionValue = new FWP_VALUE0 { type = FWP_DATA_TYPE.FWP_UINT8, value = new FWP_VALUE_UNION { uint8 = protocol } },
                };
            }

            foreach (var port in ports)
            {
                var low = new FWP_VALUE0 { type = FWP_DATA_TYPE.FWP_UINT16, value = new FWP_VALUE_UNION { uint16 = port.Low } };
                if (port.Low == port.High)
                {
                    conditions[i++] = new FWPM_FILTER_CONDITION0 { fieldKey = portField, matchType = FWP_MATCH_TYPE.FWP_MATCH_EQUAL, conditionValue = low };
                }
                else
                {
                    ranges[r] = new FWP_RANGE0 { valueLow = low, valueHigh = new FWP_VALUE0 { type = FWP_DATA_TYPE.FWP_UINT16, value = new FWP_VALUE_UNION { uint16 = port.High } } };
                    conditions[i++] = new FWPM_FILTER_CONDITION0
                    {
                        fieldKey = portField,
                        matchType = FWP_MATCH_TYPE.FWP_MATCH_RANGE,
                        conditionValue = new FWP_VALUE0 { type = FWP_DATA_TYPE.FWP_RANGE_TYPE, value = new FWP_VALUE_UNION { rangeValue = &ranges[r] } },
                    };
                    r++;
                }
            }

            var a = 0;
            foreach (var address in addresses)
            {
                FWP_VALUE0 low, high;
                if (address.Family == System.Net.Sockets.AddressFamily.InterNetwork)
                {
                    low = new FWP_VALUE0 { type = FWP_DATA_TYPE.FWP_UINT32, value = new FWP_VALUE_UNION { uint32 = HostOrder(address.Low) } };
                    high = new FWP_VALUE0 { type = FWP_DATA_TYPE.FWP_UINT32, value = new FWP_VALUE_UNION { uint32 = HostOrder(address.High) } };
                }
                else
                {
                    var lowBytes = v6Bytes + (a * 32);
                    var highBytes = lowBytes + 16;
                    address.Low.GetAddressBytes().AsSpan().CopyTo(new Span<byte>(lowBytes, 16));
                    address.High.GetAddressBytes().AsSpan().CopyTo(new Span<byte>(highBytes, 16));
                    low = new FWP_VALUE0 { type = FWP_DATA_TYPE.FWP_BYTE_ARRAY16_TYPE, value = new FWP_VALUE_UNION { byteArray16 = lowBytes } };
                    high = new FWP_VALUE0 { type = FWP_DATA_TYPE.FWP_BYTE_ARRAY16_TYPE, value = new FWP_VALUE_UNION { byteArray16 = highBytes } };
                }

                a++;
                if (address.Low.Equals(address.High))
                {
                    conditions[i++] = new FWPM_FILTER_CONDITION0 { fieldKey = WfpIds.ConditionIpRemoteAddress, matchType = FWP_MATCH_TYPE.FWP_MATCH_EQUAL, conditionValue = low };
                }
                else
                {
                    ranges[r] = new FWP_RANGE0 { valueLow = low, valueHigh = high };
                    conditions[i++] = new FWPM_FILTER_CONDITION0
                    {
                        fieldKey = WfpIds.ConditionIpRemoteAddress,
                        matchType = FWP_MATCH_TYPE.FWP_MATCH_RANGE,
                        conditionValue = new FWP_VALUE0 { type = FWP_DATA_TYPE.FWP_RANGE_TYPE, value = new FWP_VALUE_UNION { rangeValue = &ranges[r] } },
                    };
                    r++;
                }
            }

            if (exactly is { } exact)
            {
                return AddFilter(layer, name, description, action, new FWP_VALUE0 { type = FWP_DATA_TYPE.FWP_UINT64, value = new FWP_VALUE_UNION { uint64 = &exact } }, conditions, (uint)count, rule.Networks);
            }

            return AddFilter(layer, name, description, action, weight ?? rule.Weight, conditions, (uint)count, rule.Networks);
        }
        finally
        {
            NativeMemory.Free(conditions);
            NativeMemory.Free(ranges);
            NativeMemory.Free(v6Bytes);
        }
    }

    /// <summary>IPv4 address as WFP's FWP_UINT32: host byte order.</summary>
    private static uint HostOrder(System.Net.IPAddress address)
    {
        var b = address.GetAddressBytes();
        return ((uint)b[0] << 24) | ((uint)b[1] << 16) | ((uint)b[2] << 8) | b[3];
    }

    private int RemoveAppRulesInternal(string fullPath, IReadOnlyList<FilterLayer> layers)
    {
        var removed = 0;
        foreach (var filter in ListFilters())
        {
            if (filter.Rule is not null
                && filter.Layer is not null
                && filter.Managed == _managed
                && layers.Contains(filter.Layer)
                && string.Equals(filter.Rule.AppPath, fullPath, StringComparison.OrdinalIgnoreCase))
            {
                DeleteFilter(filter.FilterId, ignoreMissing: true);
                removed++;
            }
        }

        return removed;
    }

    private void DeleteFilter(ulong filterId, bool ignoreMissing)
    {
        var result = Fwpuclnt.FwpmFilterDeleteById0(_handle, filterId);
        if (ignoreMissing && result == FwpErrors.FWP_E_FILTER_NOT_FOUND)
        {
            return;
        }

        Check("FwpmFilterDeleteById0", result);
    }

    private Transaction BeginTransaction()
    {
        Check("FwpmTransactionBegin0", Fwpuclnt.FwpmTransactionBegin0(_handle, 0));
        return new Transaction(_handle);
    }

    private void ThrowIfDisposed() => ObjectDisposedException.ThrowIf(_handle == IntPtr.Zero, this);

    private static void Check(string operation, uint result)
    {
        if (result != FwpErrors.ERROR_SUCCESS)
        {
            throw new WfpException(operation, result);
        }
    }

    private static void CheckAllowExisting(string operation, uint result)
    {
        if (result != FwpErrors.FWP_E_ALREADY_EXISTS)
        {
            Check(operation, result);
        }
    }

    /// <summary>A BFE transaction: aborted on Dispose unless <see cref="Commit"/> ran.</summary>
    private sealed class Transaction(IntPtr handle) : IDisposable
    {
        private bool _done;

        public void Commit()
        {
            Check("FwpmTransactionCommit0", Fwpuclnt.FwpmTransactionCommit0(handle));
            _done = true;
        }

        public void Dispose()
        {
            if (!_done)
            {
                _ = Fwpuclnt.FwpmTransactionAbort0(handle);
                _done = true;
            }
        }
    }

    /// <summary>A self-relative security descriptor in an FWP_BYTE_BLOB, made from SDDL; frees itself.</summary>
    private sealed class SecurityDescriptor : IDisposable
    {
        private IntPtr _sd;

        private SecurityDescriptor(IntPtr sd, uint size)
        {
            _sd = sd;
            Blob = (FWP_BYTE_BLOB*)NativeMemory.Alloc((nuint)sizeof(FWP_BYTE_BLOB));
            Blob->size = size;
            Blob->data = (byte*)sd;
        }

        public FWP_BYTE_BLOB* Blob { get; private set; }

        public static SecurityDescriptor FromSddl(string sddl)
        {
            if (!Advapi32.ConvertStringSecurityDescriptorToSecurityDescriptor(sddl, Advapi32.SDDL_REVISION_1, out var sd, out var size))
            {
                throw new WfpException("ConvertStringSecurityDescriptorToSecurityDescriptor", (uint)Marshal.GetLastPInvokeError());
            }

            return new SecurityDescriptor(sd, size);
        }

        public void Dispose()
        {
            if (Blob != null)
            {
                NativeMemory.Free(Blob);
                Blob = null;
            }

            if (_sd != IntPtr.Zero)
            {
                _ = Kernel32.LocalFree(_sd);
                _sd = IntPtr.Zero;
            }
        }
    }

    /// <summary>A WFP application ID (FWP_BYTE_BLOB) that frees itself.</summary>
    private sealed class AppId : IDisposable
    {
        private readonly bool _fromWfp;

        private AppId(FWP_BYTE_BLOB* blob, bool fromWfp)
        {
            Blob = blob;
            _fromWfp = fromWfp;
        }

        public FWP_BYTE_BLOB* Blob { get; private set; }

        /// <summary>The NT-path app ID Windows uses for a program file.</summary>
        public static AppId FromFile(string fullPath)
        {
            FWP_BYTE_BLOB* blob = null;
            fixed (char* pPath = fullPath)
            {
                Check("FwpmGetAppIdFromFileName0", Fwpuclnt.FwpmGetAppIdFromFileName0(pPath, &blob));
            }

            return new AppId(blob, fromWfp: true);
        }

        /// <summary>The app ID of kernel-mode traffic: the UTF-16 string "System" with its terminator.</summary>
        public static AppId ForKernel()
        {
            const string text = "System\0";
            var size = text.Length * sizeof(char);
            var blob = (FWP_BYTE_BLOB*)System.Runtime.InteropServices.NativeMemory.Alloc((nuint)(sizeof(FWP_BYTE_BLOB) + size));
            blob->size = (uint)size;
            blob->data = (byte*)(blob + 1);
            fixed (char* p = text)
            {
                Buffer.MemoryCopy(p, blob->data, size, size);
            }

            return new AppId(blob, fromWfp: false);
        }

        public void Dispose()
        {
            if (Blob == null)
            {
                return;
            }

            if (_fromWfp)
            {
                var p = Blob;
                Fwpuclnt.FwpmFreeMemory0((void**)&p);
            }
            else
            {
                System.Runtime.InteropServices.NativeMemory.Free(Blob);
            }

            Blob = null;
        }
    }
}
