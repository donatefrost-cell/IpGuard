using System.Windows;
using System.Windows.Controls;
using System.Windows.Input;
using System.Windows.Media;
using IpGuard.Models;
using IpGuard.Services;

namespace IpGuard.UI;

public partial class AddAppDialog : Window
{
    public sealed class AppCandidateItem
    {
        public GuardedApp? App { get; init; }
        public VpnClientApp? VpnClient { get; init; }
        public required bool AlreadyAdded { get; init; }
        public ImageSource? IconSource { get; init; }
        public string DisplayName => App?.DisplayName ?? VpnClient?.DisplayName ?? string.Empty;
        public string ExeName => App?.ExeName ?? VpnClient?.ExeName ?? string.Empty;
        public string ExecutablePath => App?.ExecutablePath ?? VpnClient?.ExecutablePath ?? string.Empty;
        public string Subtitle => string.IsNullOrWhiteSpace(ExecutablePath) ? ExeName : $"{ExeName} • {ExecutablePath}";
        public string Badge => AlreadyAdded ? "Уже добавлено" : (VpnClient is not null ? "VPN-клиент" : (App?.IsMsix == true ? "Store / MSIX" : "Win32"));
    }

    private readonly bool _isVpnPickerMode;
    private readonly HashSet<string> _existingExes;
    private List<AppCandidateItem> _allItems = [];

    public GuardedApp? SelectedApp { get; private set; }
    public VpnClientApp? SelectedVpnClient { get; private set; }

    public AddAppDialog(IEnumerable<GuardedApp> existingApps)
    {
        InitializeComponent();
        WindowChromeHelper.EnableDarkTitleBar(this);
        _isVpnPickerMode = false;
        _existingExes = new HashSet<string>(
            existingApps.Select(a => a.ExeName),
            StringComparer.OrdinalIgnoreCase);

        Loaded += AddAppDialog_Loaded;
        ContentRendered += (_, _) => WindowChromeHelper.ForceFocusInput(this, SearchBox);
    }

    private AddAppDialog(IEnumerable<VpnClientApp> existingClients, bool isVpnPickerMode)
    {
        InitializeComponent();
        WindowChromeHelper.EnableDarkTitleBar(this);
        _isVpnPickerMode = isVpnPickerMode;
        _existingExes = new HashSet<string>(
            existingClients.Select(c => c.ExeName),
            StringComparer.OrdinalIgnoreCase);

        Title = "IpGuard (by frost) — Добавить VPN-клиент";
        HeaderTitleText.Text = "Выберите VPN-приложение";
        HeaderSubtitleText.Text = "При клике внутри выбранного VPN IpGuard мгновенно закроет защищённые программы до смены IP.";
        SearchPlaceholder.Text = "Поиск VPN (например: AmneziaVPN, Happ, WireGuard)...";
        AddButton.Content = "Добавить VPN";

        Loaded += AddAppDialog_Loaded;
        ContentRendered += (_, _) => WindowChromeHelper.ForceFocusInput(this, SearchBox);
    }

    public static AddAppDialog ForVpnClients(IEnumerable<VpnClientApp> existingClients) =>
        new(existingClients, isVpnPickerMode: true);

    private async void AddAppDialog_Loaded(object sender, RoutedEventArgs e)
    {
        List<AppCandidateItem> items;
        if (_isVpnPickerMode)
        {
            List<VpnClientApp> discoveredVpns = await AppCatalog.DiscoverVpnClientsAsync();
            items = await Task.Run(() => discoveredVpns.Select(v => new AppCandidateItem
            {
                VpnClient = v,
                AlreadyAdded = _existingExes.Contains(v.ExeName),
                IconSource = AppIconExtractor.GetIcon(v)
            }).ToList());
        }
        else
        {
            List<GuardedApp> discovered = await AppCatalog.DiscoverAppsAsync();
            items = await Task.Run(() => discovered.Select(a => new AppCandidateItem
            {
                App = a,
                AlreadyAdded = _existingExes.Contains(a.ExeName),
                IconSource = AppIconExtractor.GetIcon(a)
            }).ToList());
        }

        _allItems = items;
        LoadingText.Visibility = Visibility.Collapsed;
        ApplyFilter();

        string? screenshotPath = Environment.GetEnvironmentVariable("IPGUARD_ADD_DIALOG_SCREENSHOT_PATH");
        if (!string.IsNullOrWhiteSpace(screenshotPath))
        {
            await Task.Delay(250);
            UpdateLayout();
            SaveClientScreenshot(screenshotPath);
            DialogResult = false;
        }
    }

    private void SaveClientScreenshot(string path)
    {
        if (Content is not FrameworkElement root)
        {
            return;
        }

        int width = Math.Max(1, (int)Math.Ceiling(root.ActualWidth));
        int height = Math.Max(1, (int)Math.Ceiling(root.ActualHeight));
        System.Windows.Media.Imaging.RenderTargetBitmap rtb = new(width, height, 96, 96, PixelFormats.Pbgra32);

        DrawingVisual dv = new();
        using (DrawingContext ctx = dv.RenderOpen())
        {
            ctx.DrawRectangle(Background, null, new Rect(0, 0, width, height));
            ctx.DrawRectangle(new VisualBrush(root), null, new Rect(0, 0, width, height));
        }
        rtb.Render(dv);

        System.Windows.Media.Imaging.PngBitmapEncoder encoder = new();
        encoder.Frames.Add(System.Windows.Media.Imaging.BitmapFrame.Create(rtb));
        Directory.CreateDirectory(Path.GetDirectoryName(path) ?? ".");
        using FileStream fs = File.Create(path);
        encoder.Save(fs);
    }

    private void SearchBox_TextChanged(object sender, TextChangedEventArgs e)
    {
        SearchPlaceholder.Visibility = string.IsNullOrEmpty(SearchBox.Text)
            ? Visibility.Visible
            : Visibility.Collapsed;
        ApplyFilter();
    }

    private void ApplyFilter()
    {
        string query = SearchBox.Text.Trim();
        IEnumerable<AppCandidateItem> filtered = string.IsNullOrEmpty(query)
            ? _allItems
            : _allItems.Where(i =>
                i.DisplayName.Contains(query, StringComparison.OrdinalIgnoreCase) ||
                i.ExeName.Contains(query, StringComparison.OrdinalIgnoreCase) ||
                i.ExecutablePath.Contains(query, StringComparison.OrdinalIgnoreCase));

        AppsList.ItemsSource = filtered.ToList();
    }

    private void BrowseExe_Click(object sender, RoutedEventArgs e)
    {
        Microsoft.Win32.OpenFileDialog dialog = new()
        {
            Title = _isVpnPickerMode ? "Выберите исполняемый файл VPN-клиента (.exe)" : "Выберите исполняемый файл приложения (.exe)",
            Filter = "Приложения (*.exe)|*.exe",
            CheckFileExists = true
        };

        if (dialog.ShowDialog(this) != true)
        {
            return;
        }

        string path = dialog.FileName;
        string exeName = Path.GetFileName(path);

        if (_isVpnPickerMode)
        {
            if (string.Equals(exeName, "IpGuard.exe", StringComparison.OrdinalIgnoreCase))
            {
                ErrorText.Text = "Нельзя привязать IpGuard.exe к самому себе.";
                return;
            }
        }
        else if (IfeoManager.IsProtectedSystemExe(exeName))
        {
            ErrorText.Text = $"Процесс {exeName} защищён: системные программы и AmneziaVPN добавлять нельзя.";
            return;
        }

        if (_existingExes.Contains(exeName))
        {
            ErrorText.Text = $"Приложение {exeName} уже добавлено в список.";
            return;
        }

        if (_isVpnPickerMode)
        {
            SelectedVpnClient = new VpnClientApp
            {
                Id = Guid.NewGuid().ToString("N"),
                DisplayName = Path.GetFileNameWithoutExtension(path),
                ExeName = exeName,
                ExecutablePath = path,
                Enabled = true
            };
        }
        else
        {
            SelectedApp = new GuardedApp
            {
                Id = Guid.NewGuid().ToString("N"),
                DisplayName = Path.GetFileNameWithoutExtension(path),
                ExeName = exeName,
                ExecutablePath = path,
                Enabled = true
            };
        }

        DialogResult = true;
    }

    private void AppsList_MouseDoubleClick(object sender, MouseButtonEventArgs e)
    {
        AddSelectedCandidate();
    }

    private void Add_Click(object sender, RoutedEventArgs e)
    {
        AddSelectedCandidate();
    }

    private void AddSelectedCandidate()
    {
        if (AppsList.SelectedItem is not AppCandidateItem item)
        {
            ErrorText.Text = "Выберите приложение из списка или через «Выбрать .exe...».";
            return;
        }

        if (item.AlreadyAdded)
        {
            ErrorText.Text = $"{item.DisplayName} уже есть в списке.";
            return;
        }

        if (_isVpnPickerMode)
        {
            if (item.VpnClient is null || string.Equals(item.ExeName, "IpGuard.exe", StringComparison.OrdinalIgnoreCase))
            {
                ErrorText.Text = "Недопустимый VPN-клиент.";
                return;
            }

            SelectedVpnClient = new VpnClientApp
            {
                Id = Guid.NewGuid().ToString("N"),
                DisplayName = item.VpnClient.DisplayName,
                ExeName = item.VpnClient.ExeName,
                ExecutablePath = item.VpnClient.ExecutablePath,
                Enabled = true
            };
            DialogResult = true;
            return;
        }

        if (item.App is null || IfeoManager.IsProtectedSystemExe(item.App.ExeName))
        {
            ErrorText.Text = $"Процесс {item.ExeName} является системным и не может быть добавлен.";
            return;
        }

        SelectedApp = new GuardedApp
        {
            Id = Guid.NewGuid().ToString("N"),
            DisplayName = item.App.DisplayName,
            ExeName = item.App.ExeName,
            ExecutablePath = item.App.ExecutablePath,
            Aumid = item.App.Aumid,
            IconPath = item.App.IconPath,
            Enabled = true
        };
        DialogResult = true;
    }

    private void Cancel_Click(object sender, RoutedEventArgs e)
    {
        DialogResult = false;
    }
}
