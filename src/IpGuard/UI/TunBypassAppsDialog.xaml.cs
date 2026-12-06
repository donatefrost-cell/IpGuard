using System.ComponentModel;
using System.Diagnostics;
using System.Windows;
using IpGuard.Models;
using IpGuard.Services;
using Microsoft.Win32;

namespace IpGuard.UI;

public partial class TunBypassAppsDialog : Window
{
    public sealed class TunBypassAppOption : INotifyPropertyChanged
    {
        private bool _isSelected;

        public required string DisplayName { get; init; }
        public required string ExeName { get; init; }
        public required System.Windows.Media.ImageSource IconSource { get; init; }

        public bool IsSelected
        {
            get => _isSelected;
            set
            {
                if (_isSelected != value)
                {
                    _isSelected = value;
                    PropertyChanged?.Invoke(this, new PropertyChangedEventArgs(nameof(IsSelected)));
                }
            }
        }

        public event PropertyChangedEventHandler? PropertyChanged;
    }

    private readonly List<TunBypassAppOption> _allOptions = [];
    private readonly HashSet<string> _blockedGuardedExes;
    private readonly HashSet<string> _seenExes = new(StringComparer.OrdinalIgnoreCase);

    public IReadOnlyList<string> SelectedExeNames { get; private set; } = [];

    public TunBypassAppsDialog(IEnumerable<string> currentBypassExes, IEnumerable<GuardedApp> guardedApps)
    {
        InitializeComponent();
        WindowChromeHelper.EnableDarkTitleBar(this);

        _blockedGuardedExes = guardedApps
            .Where(a => a.Enabled && !string.IsNullOrWhiteSpace(a.ExeName))
            .Select(a => Path.GetFileName(a.ExeName.Trim()))
            .ToHashSet(StringComparer.OrdinalIgnoreCase);

        foreach (string exe in VpsConfigParser.SanitizeBypassProcessNames(currentBypassExes))
        {
            TryAddOption(Path.GetFileNameWithoutExtension(exe), exe, exePath: null, selected: true);
        }

        foreach (GuardedApp g in guardedApps.Where(a => !a.Enabled))
        {
            TryAddOption(g.DisplayName, g.ExeName, g.ExecutablePath, selected: false);
        }

        SeedRunningApps();
        SortOptions();
        ApplyFilter();
        UpdateCountLabel();

        Loaded += async (_, _) => await LoadCatalogAppsAsync();
    }

    private bool IsDisallowedExe(string exeFile) =>
        string.IsNullOrWhiteSpace(exeFile) ||
        _blockedGuardedExes.Contains(exeFile) ||
        IfeoManager.IsProtectedSystemExe(exeFile) ||
        string.Equals(exeFile, "IpGuard.exe", StringComparison.OrdinalIgnoreCase) ||
        string.Equals(exeFile, "sing-box.exe", StringComparison.OrdinalIgnoreCase) ||
        string.Equals(exeFile, "awg-wireproxy.exe", StringComparison.OrdinalIgnoreCase) ||
        string.Equals(exeFile, "ssh.exe", StringComparison.OrdinalIgnoreCase);

    private void TryAddOption(string? displayName, string rawExe, string? exePath, bool selected)
    {
        IReadOnlyList<string> cleanList = VpsConfigParser.SanitizeBypassProcessNames([rawExe]);
        if (cleanList.Count == 0)
        {
            return;
        }

        string exeFile = cleanList[0];
        if (IsDisallowedExe(exeFile) || !_seenExes.Add(exeFile))
        {
            return;
        }

        GuardedApp pseudo = new()
        {
            DisplayName = string.IsNullOrWhiteSpace(displayName) ? Path.GetFileNameWithoutExtension(exeFile) : displayName.Trim(),
            ExeName = exeFile,
            ExecutablePath = exePath ?? string.Empty
        };

        _allOptions.Add(new TunBypassAppOption
        {
            DisplayName = pseudo.DisplayName,
            ExeName = exeFile,
            IconSource = AppIconExtractor.GetIcon(pseudo),
            IsSelected = selected
        });
    }

    private void SeedRunningApps()
    {
        try
        {
            foreach (Process p in Process.GetProcesses())
            {
                try
                {
                    if (p.MainWindowHandle == nint.Zero)
                    {
                        continue;
                    }

                    string? filePath = p.MainModule?.FileName;
                    string exeName = !string.IsNullOrWhiteSpace(filePath)
                        ? Path.GetFileName(filePath)
                        : $"{p.ProcessName}.exe";
                    string title = !string.IsNullOrWhiteSpace(p.MainWindowTitle)
                        ? p.ProcessName
                        : Path.GetFileNameWithoutExtension(exeName);
                    TryAddOption(title, exeName, filePath, selected: false);
                }
                catch
                {
                    // Skip access-denied processes.
                }
                finally
                {
                    p.Dispose();
                }
            }
        }
        catch
        {
            // Ignore process enumeration failures.
        }
    }

    private async Task LoadCatalogAppsAsync()
    {
        try
        {
            List<GuardedApp> discovered = await AppCatalog.DiscoverAppsAsync();
            foreach (GuardedApp app in discovered)
            {
                TryAddOption(app.DisplayName, app.ExeName, app.ExecutablePath, selected: false);
            }

            SortOptions();
            ApplyFilter();
        }
        catch
        {
            // Catalog discovery is best-effort.
        }
    }

    private void SortOptions()
    {
        _allOptions.Sort((a, b) =>
        {
            int selCmp = b.IsSelected.CompareTo(a.IsSelected);
            return selCmp != 0 ? selCmp : string.Compare(a.DisplayName, b.DisplayName, StringComparison.OrdinalIgnoreCase);
        });
    }

    private void SearchBox_TextChanged(object sender, System.Windows.Controls.TextChangedEventArgs e)
    {
        SearchPlaceholder.Visibility = string.IsNullOrEmpty(SearchBox.Text) ? Visibility.Visible : Visibility.Collapsed;
        ApplyFilter();
    }

    private void ApplyFilter()
    {
        string q = SearchBox.Text.Trim();
        IEnumerable<TunBypassAppOption> filtered = string.IsNullOrWhiteSpace(q)
            ? _allOptions
            : _allOptions.Where(o =>
                o.DisplayName.Contains(q, StringComparison.OrdinalIgnoreCase) ||
                o.ExeName.Contains(q, StringComparison.OrdinalIgnoreCase));
        AppsListBox.ItemsSource = filtered.ToList();
    }

    private void AddExe_Click(object sender, RoutedEventArgs e)
    {
        Microsoft.Win32.OpenFileDialog dlg = new()
        {
            Title = "Выберите .exe приложения для прямого выхода без VPN",
            Filter = "Приложения (*.exe)|*.exe"
        };
        if (dlg.ShowDialog(this) != true || string.IsNullOrWhiteSpace(dlg.FileName))
        {
            return;
        }

        string exeName = Path.GetFileName(dlg.FileName);
        if (_blockedGuardedExes.Contains(exeName))
        {
            System.Windows.MessageBox.Show(
                this,
                $"{exeName} защищён на вкладке «Защита и приложения» — его нельзя пускать мимо VPN.",
                "IpGuard",
                MessageBoxButton.OK,
                MessageBoxImage.Warning);
            return;
        }

        TunBypassAppOption? existing = _allOptions.FirstOrDefault(o =>
            string.Equals(o.ExeName, exeName, StringComparison.OrdinalIgnoreCase));
        if (existing is not null)
        {
            existing.IsSelected = true;
        }
        else
        {
            TryAddOption(Path.GetFileNameWithoutExtension(exeName), exeName, dlg.FileName, selected: true);
        }

        SortOptions();
        ApplyFilter();
        UpdateCountLabel();
    }

    private void UnselectAll_Click(object sender, RoutedEventArgs e)
    {
        foreach (TunBypassAppOption opt in _allOptions)
        {
            opt.IsSelected = false;
        }

        UpdateCountLabel();
    }

    private void ItemToggle_Click(object sender, RoutedEventArgs e) => UpdateCountLabel();

    private void UpdateCountLabel()
    {
        int selected = _allOptions.Count(o => o.IsSelected);
        SelectionCountText.Text = $"Исключено: {selected}";
    }

    private void Save_Click(object sender, RoutedEventArgs e)
    {
        SelectedExeNames = _allOptions
            .Where(o => o.IsSelected)
            .Select(o => o.ExeName)
            .ToList();
        DialogResult = true;
        Close();
    }

    private void Cancel_Click(object sender, RoutedEventArgs e)
    {
        DialogResult = false;
        Close();
    }
}
