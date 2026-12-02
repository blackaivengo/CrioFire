using System.Runtime.CompilerServices;
using CrioFire.Core;

namespace CrioFire.IntegrationTests;

internal static class TestDefaults
{
    /// <summary>
    /// These tests connect to their own PC, so block rules must stop such connections too. In the
    /// product they don't (WfpEngine.BlockLocal); the tests of that switch it off themselves.
    /// </summary>
#pragma warning disable CA2255 // A module initializer is exactly what is wanted: before any test opens the engine.
    [ModuleInitializer]
    internal static void BlockLocalConnectionsToo() => WfpEngine.BlockLocalByDefault = true;
#pragma warning restore CA2255
}
