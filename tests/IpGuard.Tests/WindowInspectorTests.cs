using System.Windows;
using System.Windows.Interop;
using System.Windows.Threading;
using IpGuard.Services;
using Xunit;

namespace IpGuard.Tests;

public sealed class WindowInspectorTests
{
    [Fact]
    public void RealWin32Window_DifferentiatesTaskbarMinimizeFromTrayHide_AndRestoresCleanly()
    {
        Exception? threadEx = null;
        string currentExeName = Path.GetFileName(Environment.ProcessPath!);

        Thread staThread = new(() =>
        {
            Window? window = null;
            try
            {
                WindowsWindowInspector inspector = new();
                window = new Window
                {
                    Title = "IpGuard_Win32_Test_Window",
                    Width = 340,
                    Height = 240,
                    ShowInTaskbar = true,
                    ShowActivated = false,
                    WindowStartupLocation = WindowStartupLocation.Manual,
                    Left = 40,
                    Top = 40
                };

                window.Show();
                PumpMessages(80);

                nint hwnd = new WindowInteropHelper(window).Handle;
                Assert.NotEqual(nint.Zero, hwnd);
                Assert.True(WindowsWindowInspector.IsMainAppWindow(hwnd));
                Assert.True(inspector.HasVisibleWindow(currentExeName));
                Assert.True(inspector.HasTaskbarWindow(currentExeName));

                // 1. Minimize to taskbar -> HasTaskbarWindow MUST remain true while HasVisibleWindow is false!
                inspector.MinimizeWindow(hwnd);
                PumpMessages(80);
                Assert.False(inspector.HasVisibleWindow(currentExeName));
                Assert.True(inspector.HasTaskbarWindow(currentExeName));

                // 2. Hide to tray -> BOTH HasVisibleWindow and HasTaskbarWindow MUST be false!
                inspector.HideWindow(hwnd);
                PumpMessages(80);
                Assert.False(inspector.HasVisibleWindow(currentExeName));
                Assert.False(inspector.HasTaskbarWindow(currentExeName));

                // 3. Restore from hidden tray -> restores taskbar + visible window cleanly!
                inspector.RestoreAndFocusWindow(hwnd);
                PumpMessages(80);
                Assert.True(inspector.HasTaskbarWindow(currentExeName));
                Assert.True(inspector.HasVisibleWindow(currentExeName));
            }
            catch (Exception ex)
            {
                threadEx = ex;
            }
            finally
            {
                window?.Close();
                Dispatcher.CurrentDispatcher.InvokeShutdown();
            }
        });

        staThread.SetApartmentState(ApartmentState.STA);
        staThread.Start();
        Assert.True(staThread.Join(10_000), "STA test thread timed out");

        if (threadEx is not null)
        {
            throw threadEx;
        }
    }

    private static void PumpMessages(int milliseconds)
    {
        DispatcherFrame frame = new();
        DispatcherTimer timer = new(TimeSpan.FromMilliseconds(milliseconds), DispatcherPriority.Background, (_, _) =>
        {
            frame.Continue = false;
        }, Dispatcher.CurrentDispatcher);
        timer.Start();
        Dispatcher.PushFrame(frame);
        timer.Stop();
    }
}
