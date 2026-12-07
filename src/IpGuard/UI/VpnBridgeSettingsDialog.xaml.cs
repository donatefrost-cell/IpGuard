using System.Net;
using System.Net.Sockets;
using System.Windows;
using IpGuard.Models;
using IpGuard.Services;

namespace IpGuard.UI;

public partial class VpnBridgeSettingsDialog : Window
{
    private sealed class DelayChoice
    {
        public int Seconds { get; init; }
        public string Label { get; init; } = string.Empty;
        public override string ToString() => Label;
    }

    private static readonly DelayChoice[] DelayChoices =
    [
        new() { Seconds = 0, Label = "0 сек (сразу)" },
        new() { Seconds = 2, Label = "2 сек" },
        new() { Seconds = 3, Label = "3 сек (реком.)" },
        new() { Seconds = 4, Label = "4 сек" },
        new() { Seconds = 5, Label = "5 сек" },
        new() { Seconds = 7, Label = "7 сек" },
        new() { Seconds = 10, Label = "10 сек" },
        new() { Seconds = 15, Label = "15 сек" }
    ];

    public bool StartWithWindows { get; private set; }
    public bool StartMinimizedToTray { get; private set; }
    public bool BridgeAutoConnectOnStart { get; private set; }
    public bool AutoCheckUpdates { get; private set; }
    public bool EnableFileLogging { get; private set; }
    public bool BridgeSoftKillSwitch { get; private set; }
    public int BridgeDisconnectDelaySeconds { get; private set; }
    public string BridgePrimaryDns { get; private set; } = "1.1.1.1";
    public string BridgeSecondaryDns { get; private set; } = "1.0.0.1";
    public List<string> BridgeDnsBypassIps { get; private set; } = [];

    public VpnBridgeSettingsDialog(GuardConfig cfg)
    {
        ArgumentNullException.ThrowIfNull(cfg);
        InitializeComponent();
        WindowChromeHelper.EnableDarkTitleBar(this);

        DisconnectDelayCombo.ItemsSource = DelayChoices;
        int currentDelay = Math.Clamp(cfg.BridgeDisconnectDelaySeconds, 0, 15);
        DisconnectDelayCombo.SelectedItem = DelayChoices.FirstOrDefault(d => d.Seconds == currentDelay)
            ?? DelayChoices.OrderBy(d => Math.Abs(d.Seconds - currentDelay)).First();

        StartWithWindowsCheck.IsChecked = cfg.StartWithWindows;
        StartMinimizedCheck.IsChecked = cfg.StartMinimizedToTray;
        AutoConnectBridgeCheck.IsChecked = cfg.BridgeAutoConnectOnStart;
        AutoCheckUpdatesCheck.IsChecked = cfg.AutoCheckUpdates;
        EnableFileLoggingCheck.IsChecked = cfg.EnableFileLogging;
        SoftKillSwitchCheck.IsChecked = cfg.BridgeSoftKillSwitch;

        PrimaryDnsBox.Text = string.IsNullOrWhiteSpace(cfg.BridgePrimaryDns) ? "1.1.1.1" : cfg.BridgePrimaryDns.Trim();
        SecondaryDnsBox.Text = string.IsNullOrWhiteSpace(cfg.BridgeSecondaryDns) ? "1.0.0.1" : cfg.BridgeSecondaryDns.Trim();
        DnsBypassBox.Text = string.Join(", ", cfg.BridgeDnsBypassIps);
    }

    private void RestoreDefaultDns_Click(object sender, RoutedEventArgs e)
    {
        PrimaryDnsBox.Text = "1.1.1.1";
        SecondaryDnsBox.Text = "1.0.0.1";
        DnsBypassBox.Text = string.Empty;
        ValidationErrorText.Visibility = Visibility.Collapsed;
    }

    private void Save_Click(object sender, RoutedEventArgs e)
    {
        string rawPrimary = PrimaryDnsBox.Text.Trim();
        if (!TryValidatePublicIpv4(rawPrimary, out string? normalizedPrimary))
        {
            ShowError("Первичный DNS должен быть корректным внешним IPv4-адресом (например, 1.1.1.1 или 8.8.8.8).");
            return;
        }

        string rawSecondary = SecondaryDnsBox.Text.Trim();
        string normalizedSecondary = string.Empty;
        if (!string.IsNullOrWhiteSpace(rawSecondary))
        {
            if (!TryValidatePublicIpv4(rawSecondary, out string? sec))
            {
                ShowError("Вторичный DNS должен быть корректным внешним IPv4-адресом (или оставьте поле пустым).");
                return;
            }

            normalizedSecondary = sec!;
        }

        List<string> bypassList = [];
        string rawBypass = DnsBypassBox.Text.Trim();
        if (!string.IsNullOrWhiteSpace(rawBypass))
        {
            foreach (string token in rawBypass.Split([',', ';', ' '], StringSplitOptions.RemoveEmptyEntries))
            {
                if (!IPAddress.TryParse(token.Trim(), out IPAddress? ip) || ip.AddressFamily != AddressFamily.InterNetwork)
                {
                    ShowError($"Некорректный IPv4 в исключениях DNS: «{token.Trim()}».");
                    return;
                }

                if (!bypassList.Contains(ip.ToString(), StringComparer.OrdinalIgnoreCase))
                {
                    bypassList.Add(ip.ToString());
                }
            }
        }

        StartWithWindows = StartWithWindowsCheck.IsChecked == true;
        StartMinimizedToTray = StartMinimizedCheck.IsChecked == true;
        BridgeAutoConnectOnStart = AutoConnectBridgeCheck.IsChecked == true;
        AutoCheckUpdates = AutoCheckUpdatesCheck.IsChecked == true;
        EnableFileLogging = EnableFileLoggingCheck.IsChecked == true;
        BridgeSoftKillSwitch = SoftKillSwitchCheck.IsChecked == true;
        BridgeDisconnectDelaySeconds = (DisconnectDelayCombo.SelectedItem as DelayChoice)?.Seconds ?? 3;
        BridgePrimaryDns = normalizedPrimary!;
        BridgeSecondaryDns = normalizedSecondary;
        BridgeDnsBypassIps = bypassList;

        DialogResult = true;
        Close();
    }

    private void Cancel_Click(object sender, RoutedEventArgs e)
    {
        DialogResult = false;
        Close();
    }

    private void ShowError(string message)
    {
        ValidationErrorText.Text = message;
        ValidationErrorText.Visibility = Visibility.Visible;
    }

    private static bool TryValidatePublicIpv4(string raw, out string? normalized)
    {
        if (IPAddress.TryParse(raw, out IPAddress? ip) &&
            ip.AddressFamily == AddressFamily.InterNetwork &&
            !ip.Equals(IPAddress.Any) &&
            !IPAddress.IsLoopback(ip))
        {
            normalized = ip.ToString();
            return true;
        }

        normalized = null;
        return false;
    }
}
