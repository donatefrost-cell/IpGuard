using System.Windows;
using IpGuard.Models;
using IpGuard.Services;

namespace IpGuard.UI;

public partial class AddVpsConfigDialog : Window
{
    private readonly string? _editingProfileId;

    public VpsBridgeProfile? CreatedProfile { get; private set; }

    public AddVpsConfigDialog(VpsBridgeProfile? existingProfile = null)
    {
        InitializeComponent();
        WindowChromeHelper.EnableDarkTitleBar(this);

        if (existingProfile is not null)
        {
            _editingProfileId = existingProfile.Id;
            Title = "IpGuard (by frost) — Редактировать конфиг VPS / VPN";
            DialogTitleText.Text = "Редактировать конфиг VPS / VPN";
            SaveButton.Content = "Сохранить изменения";
            ProfileNameBox.Text = existingProfile.Name;

            try
            {
                string plain = VpsConfigParser.UnprotectSecret(existingProfile.EncryptedPayloadBase64);
                RawPayloadBox.Text = plain;
            }
            catch
            {
                ShowError("Не удалось расшифровать старый конфиг (вставьте новый .conf или ссылку).");
            }
        }
    }

    private void PasteClipboard_Click(object sender, RoutedEventArgs e)
    {
        try
        {
            if (System.Windows.Clipboard.ContainsText())
            {
                RawPayloadBox.Text = System.Windows.Clipboard.GetText().Trim();
            }
        }
        catch (Exception ex)
        {
            ShowError($"Не удалось прочитать буфер обмена: {ex.Message}");
        }
    }

    private void PickConfFile_Click(object sender, RoutedEventArgs e)
    {
        Microsoft.Win32.OpenFileDialog dlg = new()
        {
            Title = "Выберите файл конфигурации AmneziaWG или WireGuard",
            Filter = "Конфиги VPN (*.conf;*.txt)|*.conf;*.txt|Все файлы (*.*)|*.*",
            CheckFileExists = true
        };
        if (dlg.ShowDialog(this) != true)
        {
            return;
        }

        try
        {
            string text = File.ReadAllText(dlg.FileName);
            RawPayloadBox.Text = text;
            if (string.IsNullOrWhiteSpace(ProfileNameBox.Text))
            {
                ProfileNameBox.Text = Path.GetFileNameWithoutExtension(dlg.FileName);
            }
        }
        catch (Exception ex)
        {
            ShowError($"Не удалось прочитать файл: {ex.Message}");
        }
    }

    private void RawPayloadBox_TextChanged(object sender, System.Windows.Controls.TextChangedEventArgs e)
    {
        string raw = RawPayloadBox.Text;
        if (string.IsNullOrWhiteSpace(raw))
        {
            DetectedTypeText.Text = "Ожидание ввода";
            DetectedTypeText.Foreground = System.Windows.Media.Brushes.SlateGray;
            ErrorText.Visibility = Visibility.Collapsed;
            return;
        }

        if (VpsConfigParser.TryParse(raw, out ParsedVpsConfig? parsed, out _) && parsed is not null)
        {
            DetectedTypeText.Text = $"{VpsConfigParser.GetKindBadgeLabel(parsed.Kind)} • {parsed.EndpointSummary}";
            DetectedTypeText.Foreground = System.Windows.Media.Brushes.MediumAquamarine;
            ErrorText.Visibility = Visibility.Collapsed;
        }
        else
        {
            DetectedTypeText.Text = "Формат не распознан";
            DetectedTypeText.Foreground = System.Windows.Media.Brushes.SandyBrown;
        }
    }

    private void Save_Click(object sender, RoutedEventArgs e)
    {
        if (!VpsConfigParser.TryParse(RawPayloadBox.Text, out ParsedVpsConfig? parsed, out string? error) || parsed is null)
        {
            ShowError(error ?? "Проверьте правильность конфига или ссылки.");
            return;
        }

        string name = string.IsNullOrWhiteSpace(ProfileNameBox.Text)
            ? parsed.SuggestedName
            : ProfileNameBox.Text.Trim();

        CreatedProfile = new VpsBridgeProfile
        {
            Id = _editingProfileId ?? Guid.NewGuid().ToString("N"),
            Name = name,
            Kind = parsed.Kind,
            EndpointSummary = parsed.EndpointSummary,
            EncryptedPayloadBase64 = VpsConfigParser.ProtectSecret(parsed.NormalizedRawPayload)
        };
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
        ErrorText.Text = message;
        ErrorText.Visibility = Visibility.Visible;
    }
}
