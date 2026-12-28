using System.Windows;
using System.Windows.Interop;
using System.Windows.Threading;

namespace CrioFire.App;

/// <summary>
/// Waits for slow work without freezing the window. A click handler that needs an answer from the
/// service stops here until it has it; meanwhile the window goes on drawing, as it does behind a
/// dialog, but takes no clicks or keys. The work itself runs on another thread.
/// </summary>
internal static class UiWait
{
    private const int FirstKeyMessage = 0x0100, LastKeyMessage = 0x0109;
    private const int FirstMouseMessage = 0x0200, LastMouseMessage = 0x020E, MouseMove = 0x0200;
    private const int FirstFrameMouseMessage = 0x00A1, LastFrameMouseMessage = 0x00AD;

    public static T Run<T>(Func<T> work)
    {
        if (Application.Current?.Dispatcher is not { } dispatcher || !dispatcher.CheckAccess() || dispatcher.HasShutdownStarted)
        {
            return work();
        }

        var task = Task.Run(work);
        if (((IAsyncResult)task).AsyncWaitHandle.WaitOne(20))
        {
            return task.GetAwaiter().GetResult();   // most answers take a few milliseconds
        }

        var frame = new DispatcherFrame();
        _ = task.ContinueWith(_ => frame.Continue = false, TaskScheduler.Default);
        ComponentDispatcher.ThreadPreprocessMessage += Swallow;
        try
        {
            Dispatcher.PushFrame(frame);
        }
        catch (InvalidOperationException)
        {
            // In the middle of laying the window out: wait the plain way, below.
        }
        finally
        {
            ComponentDispatcher.ThreadPreprocessMessage -= Swallow;
        }

        return task.GetAwaiter().GetResult();
    }

    private static void Swallow(ref MSG message, ref bool handled) =>
        handled |= message.message is >= FirstKeyMessage and <= LastKeyMessage
            or (>= FirstMouseMessage and <= LastMouseMessage and not MouseMove)
            or (>= FirstFrameMouseMessage and <= LastFrameMouseMessage);
}
