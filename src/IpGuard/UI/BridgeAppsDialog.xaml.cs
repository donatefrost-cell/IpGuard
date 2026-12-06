using System.ComponentModel;
using System.Windows;
using IpGuard.Models;
using IpGuard.Services;

namespace IpGuard.UI;

public partial class BridgeAppsDialog : Window
{
    public sealed class BridgeAppOption : INotifyPropertyChanged
    {
        private bool _isSelected;

        public required string AppId { get; init; }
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

    private readonly List<BridgeAppOption> _allOptions;

    public bool ApplyToAllApps { get; private set; }
    public HashSet<string> SelectedAppIds { get; private set; } = new(StringComparer.OrdinalIgnoreCase);

    public BridgeAppsDialog(IEnumerable<GuardedApp> apps, bool currentApplyToAll)
    {
        InitializeComponent();
        WindowChromeHelper.EnableDarkTitleBar(this);

        _allOptions = apps.Select(a => new BridgeAppOption
        {
            AppId = a.Id,
            DisplayName = a.DisplayName,
            ExeName = a.ExeName,
            IconSource = AppIconExtractor.GetIcon(a),
            IsSelected = currentApplyToAll || a.UseVpsBridge
        }).ToList();

        ApplyFilter();
        UpdateCountLabel();
    }

    private void SearchBox_TextChanged(object sender, System.Windows.Controls.TextChangedEventArgs e)
    {
        SearchPlaceholder.Visibility = string.IsNullOrEmpty(SearchBox.Text) ? Visibility.Visible : Visibility.Collapsed;
        ApplyFilter();
    }

    private void ApplyFilter()
    {
        string q = SearchBox.Text.Trim();
        IEnumerable<BridgeAppOption> filtered = string.IsNullOrWhiteSpace(q)
            ? _allOptions
            : _allOptions.Where(o =>
                o.DisplayName.Contains(q, StringComparison.OrdinalIgnoreCase) ||
                o.ExeName.Contains(q, StringComparison.OrdinalIgnoreCase));
        AppsListBox.ItemsSource = filtered.ToList();
    }

    private void SelectAll_Click(object sender, RoutedEventArgs e)
    {
        foreach (BridgeAppOption opt in _allOptions)
        {
            opt.IsSelected = true;
        }

        UpdateCountLabel();
    }

    private void UnselectAll_Click(object sender, RoutedEventArgs e)
    {
        foreach (BridgeAppOption opt in _allOptions)
        {
            opt.IsSelected = false;
        }

        UpdateCountLabel();
    }

    private void ItemToggle_Click(object sender, RoutedEventArgs e) => UpdateCountLabel();

    private void UpdateCountLabel()
    {
        int selected = _allOptions.Count(o => o.IsSelected);
        int total = _allOptions.Count;
        SelectionCountText.Text = total > 0 && selected == total
            ? $"Выбраны все ({total})"
            : $"Выбрано: {selected} из {total}";
    }

    private void Save_Click(object sender, RoutedEventArgs e)
    {
        int total = _allOptions.Count;
        int selected = _allOptions.Count(o => o.IsSelected);
        ApplyToAllApps = total > 0 && selected == total;
        SelectedAppIds = _allOptions
            .Where(o => o.IsSelected)
            .Select(o => o.AppId)
            .ToHashSet(StringComparer.OrdinalIgnoreCase);
        DialogResult = true;
        Close();
    }

    private void Cancel_Click(object sender, RoutedEventArgs e)
    {
        DialogResult = false;
        Close();
    }
}
