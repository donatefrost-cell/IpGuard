using System.ComponentModel;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Input;
using System.Windows.Media;
using IpGuard.Models;
using IpGuard.Services;

namespace IpGuard.UI;

public partial class AddAppDialog : Window
{
    public sealed class AppCandidateItem : INotifyPropertyChanged
    {
        private bool _isSelected;

        public GuardedApp? App { get; init; }
        public VpnClientApp? VpnClient { get; init; }
        public required bool AlreadyAdded { get; init; }
        public ImageSource? IconSource { get; init; }
        public string DisplayName => App?.DisplayName ?? VpnClient?.DisplayName ?? string.Empty;
        public string ExeName => App?.ExeName ?? VpnClient?.ExeName ?? string.Empty;
        public string ExecutablePath => App?.ExecutablePath ?? VpnClient?.ExecutablePath ?? string.Empty;
        public string Subtitle => string.IsNullOrWhiteSpace(ExecutablePath) ? ExeName : $"{ExeName} • {ExecutablePath}";
        public string Badge => AlreadyAdded ? "Уже добавлено" : (VpnClient is not null ? "VPN-клиент" : (App?.IsMsix == true ? "Store / MSIX" : "Win32"));
        public bool IsSelectable => !AlreadyAdded;
        public double RowOpacity => AlreadyAdded ? 0.58 : 1.0;

        public bool IsSelected
        {
            get => _isSelected;
            set
            {
                bool effective = !AlreadyAdded && value;
                if (_isSelected == effective)
                {
                    return;
                }

                _isSelected = effective;
                PropertyChanged?.Invoke(this, new PropertyChangedEventArgs(nameof(IsSelected)));
            }
        }

        public event PropertyChangedEventHandler? PropertyChanged;
    }

    private readonly bool _isVpnPickerMode;
    private readonly HashSet<string> _existingExes;
    private List<AppCandidateItem> _allItems = [];

    public IReadOnlyList<GuardedApp> SelectedApps { get; private set; } = [];
    public IReadOnlyList<VpnClientApp> SelectedVpnClients { get; private set; } = [];
    public GuardedApp? SelectedApp => SelectedApps.Count > 0 ? SelectedApps[0] : null;
    public VpnClientApp? SelectedVpnClient => SelectedVpnClients.Count > 0 ? SelectedVpnClients[0] : null;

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
        UpdateSelectionUi();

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
            Title = _isVpnPickerMode ? "Выберите файлы VPN-клиента (.exe)" : "Выберите файлы приложений (.exe)",
            Filter = "Приложения (*.exe)|*.exe",
            CheckFileExists = true,
            Multiselect = true
        };

        if (dialog.ShowDialog(this) != true || dialog.FileNames.Length == 0)
        {
            return;
        }

        List<GuardedApp> apps = [];
        List<VpnClientApp> vpns = [];
        HashSet<string> batchExes = new(StringComparer.OrdinalIgnoreCase);
        string? skippedMessage = null;

        foreach (string path in dialog.FileNames)
        {
            string exeName = Path.GetFileName(path);
            if (_isVpnPickerMode)
            {
                if (string.Equals(exeName, "IpGuard.exe", StringComparison.OrdinalIgnoreCase))
                {
                    skippedMessage ??= "Нельзя привязать IpGuard.exe к самому себе.";
                    continue;
                }
            }
            else if (IfeoManager.IsProtectedSystemExe(exeName))
            {
                skippedMessage ??= $"Процесс {exeName} защищён: системные программы и VPN-клиенты добавлять нельзя.";
                continue;
            }

            if (_existingExes.Contains(exeName) || !batchExes.Add(exeName))
            {
                skippedMessage ??= $"Приложение {exeName} уже добавлено в список.";
                continue;
            }

            if (_isVpnPickerMode)
            {
                vpns.Add(new VpnClientApp
                {
                    Id = Guid.NewGuid().ToString("N"),
                    DisplayName = Path.GetFileNameWithoutExtension(path),
                    ExeName = exeName,
                    ExecutablePath = path,
                    Enabled = true
                });
            }
            else
            {
                apps.Add(new GuardedApp
                {
                    Id = Guid.NewGuid().ToString("N"),
                    DisplayName = Path.GetFileNameWithoutExtension(path),
                    ExeName = exeName,
                    ExecutablePath = path,
                    Enabled = true
                });
            }
        }

        if (_isVpnPickerMode)
        {
            if (vpns.Count == 0)
            {
                ErrorText.Text = skippedMessage ?? "Не выбрано ни одного подходящего VPN-клиента.";
                return;
            }

            SelectedVpnClients = vpns;
            DialogResult = true;
            return;
        }

        if (apps.Count == 0)
        {
            ErrorText.Text = skippedMessage ?? "Не выбрано ни одного подходящего приложения.";
            return;
        }

        SelectedApps = apps;
        DialogResult = true;
    }

    private void CandidateCheckBox_Click(object sender, RoutedEventArgs e)
    {
        ErrorText.Text = string.Empty;
        UpdateSelectionUi();
    }

    private void CandidateRow_MouseLeftButtonUp(object sender, MouseButtonEventArgs e)
    {
        if (IsInsideCheckBox(e.OriginalSource as DependencyObject))
        {
            return;
        }

        if ((sender as FrameworkElement)?.DataContext is not AppCandidateItem item)
        {
            return;
        }

        if (!item.IsSelectable)
        {
            ErrorText.Text = $"{item.DisplayName} уже есть в списке.";
            return;
        }

        item.IsSelected = !item.IsSelected;
        ErrorText.Text = string.Empty;
        UpdateSelectionUi();
    }

    private void ClearSelection_Click(object sender, RoutedEventArgs e)
    {
        foreach (AppCandidateItem item in _allItems)
        {
            item.IsSelected = false;
        }

        ErrorText.Text = string.Empty;
        UpdateSelectionUi();
    }

    private void UpdateSelectionUi()
    {
        int count = _allItems.Count(i => i.IsSelected && !i.AlreadyAdded);
        if (count > 0)
        {
            AddButton.Content = _isVpnPickerMode ? $"Добавить VPN ({count})" : $"Добавить выбранные ({count})";
            ClearSelectionButton.Visibility = Visibility.Visible;
        }
        else
        {
            AddButton.Content = _isVpnPickerMode ? "Добавить VPN" : "Добавить под защиту";
            ClearSelectionButton.Visibility = Visibility.Collapsed;
        }
    }

    private static bool IsInsideCheckBox(DependencyObject? source)
    {
        DependencyObject? current = source;
        while (current is not null)
        {
            if (current is System.Windows.Controls.CheckBox)
            {
                return true;
            }

            current = VisualTreeHelper.GetParent(current);
        }

        return false;
    }

    private void AppsList_MouseDoubleClick(object sender, MouseButtonEventArgs e)
    {
        int checkedCount = _allItems.Count(i => i.IsSelected && !i.AlreadyAdded);
        if (checkedCount == 0 && AppsList.SelectedItem is AppCandidateItem clicked && clicked.IsSelectable)
        {
            clicked.IsSelected = true;
            UpdateSelectionUi();
            AddSelectedCandidates();
        }
    }

    private void Add_Click(object sender, RoutedEventArgs e)
    {
        AddSelectedCandidates();
    }

    private void AddSelectedCandidates()
    {
        List<AppCandidateItem> checkedItems = _allItems
            .Where(i => i.IsSelected && !i.AlreadyAdded)
            .ToList();

        if (checkedItems.Count == 0 && AppsList.SelectedItem is AppCandidateItem focused)
        {
            if (focused.AlreadyAdded)
            {
                ErrorText.Text = $"{focused.DisplayName} уже есть в списке.";
                return;
            }

            checkedItems.Add(focused);
        }

        if (checkedItems.Count == 0)
        {
            ErrorText.Text = "Отметьте хотя бы одно приложение или выберите файлы через «Выбрать .exe...».";
            return;
        }

        if (_isVpnPickerMode)
        {
            List<VpnClientApp> vpns = [];
            foreach (AppCandidateItem item in checkedItems)
            {
                if (item.VpnClient is null || string.Equals(item.ExeName, "IpGuard.exe", StringComparison.OrdinalIgnoreCase))
                {
                    continue;
                }

                vpns.Add(new VpnClientApp
                {
                    Id = Guid.NewGuid().ToString("N"),
                    DisplayName = item.VpnClient.DisplayName,
                    ExeName = item.VpnClient.ExeName,
                    ExecutablePath = item.VpnClient.ExecutablePath,
                    Enabled = true
                });
            }

            if (vpns.Count == 0)
            {
                ErrorText.Text = "Недопустимый VPN-клиент.";
                return;
            }

            SelectedVpnClients = vpns;
            DialogResult = true;
            return;
        }

        List<GuardedApp> apps = [];
        string? skippedMsg = null;
        foreach (AppCandidateItem item in checkedItems)
        {
            if (item.App is null || IfeoManager.IsProtectedSystemExe(item.App.ExeName))
            {
                skippedMsg ??= $"Процесс {item.ExeName} является системным и не может быть добавлен.";
                continue;
            }

            apps.Add(new GuardedApp
            {
                Id = Guid.NewGuid().ToString("N"),
                DisplayName = item.App.DisplayName,
                ExeName = item.App.ExeName,
                ExecutablePath = item.App.ExecutablePath,
                Aumid = item.App.Aumid,
                IconPath = item.App.IconPath,
                Enabled = true
            });
        }

        if (apps.Count == 0)
        {
            ErrorText.Text = skippedMsg ?? "Нельзя добавить выбранные системные процессы.";
            return;
        }

        SelectedApps = apps;
        DialogResult = true;
    }

    private void Cancel_Click(object sender, RoutedEventArgs e)
    {
        DialogResult = false;
    }
}
