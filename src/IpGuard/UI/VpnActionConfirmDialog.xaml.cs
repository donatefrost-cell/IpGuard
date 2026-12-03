using System.Windows;
using System.Windows.Input;
using System.Windows.Media;

namespace IpGuard.UI;

public partial class VpnActionConfirmDialog : Window
{
    public delegate bool VerifyPinCallback(string pin, out string? errorMessage);

    public const int PostCloseSafetyDelaySeconds = 4;

    private readonly bool _requirePin;
    private readonly VerifyPinCallback? _verifyPin;
    private readonly Func<Task> _prepareForVpnActionAsync;
    private readonly int _safetyDelaySeconds;
    private bool _busy;
    private bool _focusedOnce;

    public VpnActionConfirmDialog(
        string vpnAppName,
        IReadOnlyList<string> runningAppNames,
        bool requirePin,
        VerifyPinCallback? verifyPin,
        Func<Task> prepareForVpnActionAsync,
        int safetyDelaySeconds = PostCloseSafetyDelaySeconds)
    {
        InitializeComponent();
        _requirePin = requirePin;
        _verifyPin = verifyPin;
        _prepareForVpnActionAsync = prepareForVpnActionAsync;
        _safetyDelaySeconds = Math.Clamp(safetyDelaySeconds, 0, 15);

        string cleanName = string.IsNullOrWhiteSpace(vpnAppName) ? "VPN" : vpnAppName;
        TitleText.Text = $"Подтвердите действие в {cleanName}";
        AppsListText.Text = runningAppNames.Count > 0
            ? $"Перед переключением будут закрыты: {string.Join(", ", runningAppNames)}"
            : "Перед переключением будут закрыты все защищённые программы.";

        PinSection.Visibility = requirePin ? Visibility.Visible : Visibility.Collapsed;
        UIElement initialTarget = _requirePin ? PinInputBox : CancelButton;
        ContentRendered += (_, _) => WindowChromeHelper.ForceFocusInput(this, initialTarget);
        Activated += (_, _) =>
        {
            if (!_focusedOnce && !_busy)
            {
                _focusedOnce = true;
                WindowChromeHelper.ForceFocusInput(this, initialTarget);
            }
        };
    }

    private async Task TryConfirmAsync()
    {
        if (_busy)
        {
            return;
        }

        if (_requirePin && _verifyPin is not null)
        {
            string pin = PinInputBox.Password;
            if (string.IsNullOrWhiteSpace(pin))
            {
                ShowError("Введите секретный код доступа.");
                PinInputBox.Focus();
                return;
            }

            if (!_verifyPin(pin, out string? error))
            {
                ShowError(error ?? "Неверный код доступа.");
                PinInputBox.SelectAll();
                PinInputBox.Focus();
                return;
            }
        }

        _busy = true;
        CancelButton.IsEnabled = false;
        ConfirmButton.IsEnabled = false;
        StatusErrorText.Foreground = new SolidColorBrush(System.Windows.Media.Color.FromRgb(147, 197, 253));
        StatusErrorText.Text = "Закрываю защищённые программы и освобождаю сеть...";
        StatusErrorText.Visibility = Visibility.Visible;

        try
        {
            await _prepareForVpnActionAsync();

            for (int remaining = _safetyDelaySeconds; remaining > 0; remaining--)
            {
                StatusErrorText.Foreground = new SolidColorBrush(System.Windows.Media.Color.FromRgb(253, 230, 138));
                StatusErrorText.Text = $"Программы и трафик закрыты — пауза {remaining} сек перед нажатием в VPN...";
                StatusErrorText.Visibility = Visibility.Visible;
                await Task.Delay(1000);
            }

            DialogResult = true;
        }
        catch (Exception ex)
        {
            _busy = false;
            CancelButton.IsEnabled = true;
            ConfirmButton.IsEnabled = true;
            ShowError($"Ошибка подготовки: {ex.Message}");
        }
    }

    private void ShowError(string message)
    {
        StatusErrorText.Foreground = new SolidColorBrush(System.Windows.Media.Color.FromRgb(252, 165, 165));
        StatusErrorText.Text = message;
        StatusErrorText.Visibility = Visibility.Visible;
    }

    private async void Confirm_Click(object sender, RoutedEventArgs e)
    {
        await TryConfirmAsync();
    }

    private void Cancel_Click(object sender, RoutedEventArgs e)
    {
        if (!_busy)
        {
            DialogResult = false;
        }
    }

    private async void PinInputBox_KeyDown(object sender, System.Windows.Input.KeyEventArgs e)
    {
        if (e.Key == Key.Enter)
        {
            e.Handled = true;
            await TryConfirmAsync();
        }
        else if (e.Key == Key.Escape && !_busy)
        {
            e.Handled = true;
            DialogResult = false;
        }
    }
}
