using IpGuard.Services;
using Xunit;

namespace IpGuard.Tests;

public sealed class VpnClickGuardTests
{
    [Theory]
    [InlineData(2, true)]   // HTCAPTION
    [InlineData(3, true)]   // HTSYSMENU
    [InlineData(8, true)]   // HTMINBUTTON
    [InlineData(9, true)]   // HTMAXBUTTON
    [InlineData(10, true)]  // HTLEFT resize
    [InlineData(17, true)]  // HTBOTTOMRIGHT resize
    [InlineData(1, false)]  // HTCLIENT -> must intercept!
    [InlineData(20, false)] // HTCLOSE -> must intercept!
    public void HitTestClassification_AllowsDragAndResize_InterceptsClientAndClose(int hitCode, bool expectedNonInterceptable)
    {
        Assert.Equal(expectedNonInterceptable, VpnClickGuard.IsNonInterceptableHitTest(new nint(hitCode)));
    }

    [Fact]
    public void FramelessHeaderStrip_KeepsTopLeftDragDraggableButInterceptsButtonsAndBody()
    {
        VpnClickGuard.RECT rect = new() { Left = 100, Top = 100, Right = 500, Bottom = 800 };

        // Top-left drag strip -> non-interceptable
        Assert.True(VpnClickGuard.IsFramelessDragHeaderStrip(
            new VpnClickGuard.POINT { X = 220, Y = 112 },
            rect,
            new nint(1)));

        // Top-right close/action zone -> intercepted
        Assert.False(VpnClickGuard.IsFramelessDragHeaderStrip(
            new VpnClickGuard.POINT { X = 480, Y = 112 },
            rect,
            new nint(1)));

        // Main client body / connect button -> intercepted
        Assert.False(VpnClickGuard.IsFramelessDragHeaderStrip(
            new VpnClickGuard.POINT { X = 300, Y = 450 },
            rect,
            new nint(1)));
    }

    [Fact]
    public void VpnClickGuard_DedicatedHookThread_StartsSyncsAndDisposesWithoutHanging()
    {
        bool shouldIntercept = false;
        using VpnClickGuard guard = new(() => shouldIntercept, _ => Task.FromResult(true));

        guard.Install();
        Assert.True(guard.IsInstalled);

        guard.SyncHookState();
        Thread.Sleep(50);
        Assert.False(guard.AreOsHooksActive);

        guard.Dispose();
        Assert.False(guard.IsInstalled);
        Assert.False(guard.AreOsHooksActive);
    }

    [Fact]
    public void VpnClickGuard_NoHooksWhenVpnWindowHidden_ArmsAndUnhooksOnVisibilityTransition()
    {
        bool visible = false;
        using VpnClickGuard guard = new(
            shouldInterceptVpnActions: () => true,
            confirmAndPrepareForVpnActionAsync: _ => Task.FromResult(true),
            hasVisibleVpnWindow: () => visible);

        guard.Enabled = true;
        guard.RefreshVpnClientPids([new IpGuard.Models.VpnClientApp
        {
            Id = "vpn1",
            DisplayName = "CurrentProcess",
            ExeName = System.Diagnostics.Process.GetCurrentProcess().ProcessName + ".exe",
            Enabled = true
        }]);
        guard.Install();

        // VPN window is minimized in tray -> 0 OS hooks installed (no lag or ShareX interference).
        Thread.Sleep(60);
        Assert.False(guard.AreOsHooksActive);

        // VPN window opens -> hooks arm on the dedicated pump thread.
        visible = true;
        guard.NotifyVpnWindowVisibilityChanged(true);
        SpinWait.SpinUntil(() => guard.AreOsHooksActive, 1000);
        Assert.True(guard.AreOsHooksActive);

        // VPN window closes -> hooks unhook cleanly.
        visible = false;
        guard.NotifyVpnWindowVisibilityChanged(false);
        SpinWait.SpinUntil(() => !guard.AreOsHooksActive, 1000);
        Assert.False(guard.AreOsHooksActive);
    }
}
