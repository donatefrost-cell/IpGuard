using System.Windows;
using System.Windows.Input;
using IpGuard.Services;

namespace IpGuard.UI;

public partial class PinDialog : Window
{
    public delegate bool VerifyPinWithErrorCallback(string pin, out string? errorMessage);

    private readonly bool _isCreateMode;
    private readonly Func<string, bool>? _verifier;
    private readonly VerifyPinWithErrorCallback? _verifierWithError;

    public string EnteredPin { get; private set; } = string.Empty;

    private PinDialog(
        string title,
        string subtitle,
        bool isCreateMode,
        Func<string, bool>? verifier,
        VerifyPinWithErrorCallback? verifierWithError = null)
    {
        InitializeComponent();
        WindowChromeHelper.EnableDarkTitleBar(this);
        _isCreateMode = isCreateMode;
        _verifier = verifier;
        _verifierWithError = verifierWithError;

        TitleText.Text = title;
        SubtitleText.Text = subtitle;
        ConfirmPanel.Visibility = isCreateMode ? Visibility.Visible : Visibility.Collapsed;
        FirstLabel.Text = isCreateMode ? "Придумайте код (минимум 4 символа)" : "Код доступа";
        ConfirmButton.Content = isCreateMode ? "Сохранить код" : "Подтвердить";

        ContentRendered += (_, _) => WindowChromeHelper.ForceFocusInput(this, PinBox);
    }

    public static string? PromptNewPin(Window? owner, string title = "Задайте код доступа", string subtitle = "Этот код понадобится, чтобы выключать IpGuard или менять список приложений и IP.")
    {
        PinDialog dlg = new(title, subtitle, isCreateMode: true, verifier: null)
        {
            Owner = owner,
            WindowStartupLocation = owner is null ? WindowStartupLocation.CenterScreen : WindowStartupLocation.CenterOwner
        };
        return dlg.ShowDialog() == true ? dlg.EnteredPin : null;
    }

    public static bool VerifyPin(Window? owner, Func<string, bool> verifier, string title = "Введите код доступа", string subtitle = "Подтвердите действие своим секретным кодом.")
    {
        PinDialog dlg = new(title, subtitle, isCreateMode: false, verifier: verifier)
        {
            Owner = owner,
            WindowStartupLocation = owner is null ? WindowStartupLocation.CenterScreen : WindowStartupLocation.CenterOwner
        };
        return dlg.ShowDialog() == true;
    }

    public static bool VerifyPin(Window? owner, VerifyPinWithErrorCallback verifier, string title = "Введите код доступа", string subtitle = "Подтвердите действие своим секретным кодом.")
    {
        PinDialog dlg = new(title, subtitle, isCreateMode: false, verifier: null, verifierWithError: verifier)
        {
            Owner = owner,
            WindowStartupLocation = owner is null ? WindowStartupLocation.CenterScreen : WindowStartupLocation.CenterOwner
        };
        return dlg.ShowDialog() == true;
    }

    private void Confirm_Click(object sender, RoutedEventArgs e)
    {
        string pin = PinBox.Password;
        if (_isCreateMode)
        {
            if (string.IsNullOrWhiteSpace(pin) || pin.Trim().Length < PinHasher.MinimumPinLength)
            {
                ShowError($"Код должен содержать минимум {PinHasher.MinimumPinLength} символа.");
                return;
            }

            if (!string.Equals(pin, ConfirmPinBox.Password, StringComparison.Ordinal))
            {
                ShowError("Коды не совпадают.");
                return;
            }

            EnteredPin = pin;
            DialogResult = true;
            return;
        }

        if (_verifierWithError is not null)
        {
            if (!_verifierWithError(pin, out string? errorMsg))
            {
                ShowError(errorMsg ?? "Неверный код доступа.");
                PinBox.SelectAll();
                WindowChromeHelper.ForceFocusInput(this, PinBox);
                return;
            }
        }
        else if (_verifier is not null && !_verifier(pin))
        {
            ShowError("Неверный код доступа.");
            PinBox.SelectAll();
            WindowChromeHelper.ForceFocusInput(this, PinBox);
            return;
        }

        EnteredPin = pin;
        DialogResult = true;
    }

    private void Cancel_Click(object sender, RoutedEventArgs e)
    {
        DialogResult = false;
    }

    private void PinBox_KeyDown(object sender, System.Windows.Input.KeyEventArgs e)
    {
        if (e.Key == Key.Enter)
        {
            Confirm_Click(sender, e);
        }
        else if (e.Key == Key.Escape)
        {
            DialogResult = false;
        }
    }

    private void ShowError(string message)
    {
        ErrorText.Text = message;
        ErrorText.Visibility = Visibility.Visible;
    }
}
