using System.Text;
using System.Windows;
using System.Windows.Media;
using IpGuard.Services;

namespace IpGuard.UI;

public partial class DiagnosticsLogWindow : Window
{
    private sealed class LogRowVm
    {
        public string TimeLabel { get; init; } = string.Empty;
        public string SeverityLabel { get; init; } = string.Empty;
        public string CategoryLabel { get; init; } = string.Empty;
        public string Message { get; init; } = string.Empty;
        public System.Windows.Media.Brush SeverityBg { get; init; } = System.Windows.Media.Brushes.Transparent;
        public System.Windows.Media.Brush SeverityBorder { get; init; } = System.Windows.Media.Brushes.Transparent;
        public System.Windows.Media.Brush SeverityFg { get; init; } = System.Windows.Media.Brushes.White;
        public System.Windows.Media.Brush MessageFg { get; init; } = System.Windows.Media.Brushes.White;
    }

    private readonly GuardDaemon _daemon;
    private readonly Action<DiagnosticLogEntry> _entryHandler;

    public DiagnosticsLogWindow(GuardDaemon daemon)
    {
        ArgumentNullException.ThrowIfNull(daemon);
        _daemon = daemon;
        InitializeComponent();
        WindowChromeHelper.EnableDarkTitleBar(this);

        _entryHandler = _ => Dispatcher.BeginInvoke(RefreshLogs);
        AppDiagnosticsLog.EntryAdded += _entryHandler;
        Closed += (_, _) => AppDiagnosticsLog.EntryAdded -= _entryHandler;
        Loaded += (_, _) => RefreshLogs();
    }

    private void Filter_Changed(object sender, RoutedEventArgs e)
    {
        if (IsLoaded)
        {
            RefreshLogs();
        }
    }

    private void SearchBox_TextChanged(object sender, System.Windows.Controls.TextChangedEventArgs e)
    {
        if (IsLoaded)
        {
            RefreshLogs();
        }
    }

    private void RefreshLogs()
    {
        IReadOnlyList<DiagnosticLogEntry> all = AppDiagnosticsLog.Snapshot();
        int errs = all.Count(e => e.Severity == DiagnosticSeverity.Error);
        int warns = all.Count(e => e.Severity == DiagnosticSeverity.Warning);
        SummaryCountersText.Text = $"Записей: {all.Count} • Ошибок: {errs} • Предупреждений: {warns}";

        IEnumerable<DiagnosticLogEntry> filtered = all.AsEnumerable().Reverse();
        if (FilterErrorRadio.IsChecked == true)
        {
            filtered = filtered.Where(e => e.Severity == DiagnosticSeverity.Error);
        }
        else if (FilterWarnRadio.IsChecked == true)
        {
            filtered = filtered.Where(e => e.Severity is DiagnosticSeverity.Warning or DiagnosticSeverity.Error);
        }
        else if (FilterBridgeRadio.IsChecked == true)
        {
            filtered = filtered.Where(e => string.Equals(e.Category, "Bridge", StringComparison.OrdinalIgnoreCase));
        }
        else if (FilterProtectionRadio.IsChecked == true)
        {
            filtered = filtered.Where(e => string.Equals(e.Category, "Protection", StringComparison.OrdinalIgnoreCase));
        }

        string q = SearchBox.Text.Trim();
        if (!string.IsNullOrWhiteSpace(q))
        {
            filtered = filtered.Where(e =>
                e.Message.Contains(q, StringComparison.OrdinalIgnoreCase) ||
                e.Category.Contains(q, StringComparison.OrdinalIgnoreCase));
        }

        LogsListBox.ItemsSource = filtered.Select(e =>
        {
            (System.Windows.Media.Color bg, System.Windows.Media.Color border, System.Windows.Media.Color fg, System.Windows.Media.Color msgFg) = e.Severity switch
            {
                DiagnosticSeverity.Error => (
                    System.Windows.Media.Color.FromRgb(56, 21, 27),
                    System.Windows.Media.Color.FromRgb(105, 34, 45),
                    System.Windows.Media.Color.FromRgb(254, 202, 202),
                    System.Windows.Media.Color.FromRgb(252, 165, 165)),
                DiagnosticSeverity.Warning => (
                    System.Windows.Media.Color.FromRgb(54, 34, 14),
                    System.Windows.Media.Color.FromRgb(102, 62, 21),
                    System.Windows.Media.Color.FromRgb(253, 230, 138),
                    System.Windows.Media.Color.FromRgb(253, 230, 138)),
                _ => (
                    System.Windows.Media.Color.FromRgb(23, 32, 51),
                    System.Windows.Media.Color.FromRgb(39, 52, 79),
                    System.Windows.Media.Color.FromRgb(147, 197, 253),
                    System.Windows.Media.Color.FromRgb(226, 232, 240))
            };

            return new LogRowVm
            {
                TimeLabel = e.TimestampLocal.ToString("HH:mm:ss"),
                SeverityLabel = e.SeverityLabel,
                CategoryLabel = $"[{e.Category}]",
                Message = e.Message,
                SeverityBg = new SolidColorBrush(bg),
                SeverityBorder = new SolidColorBrush(border),
                SeverityFg = new SolidColorBrush(fg),
                MessageFg = new SolidColorBrush(msgFg)
            };
        }).ToList();
    }

    private void CopyAll_Click(object sender, RoutedEventArgs e)
    {
        try
        {
            string txt = AppDiagnosticsLog.ExportText();
            System.Windows.Clipboard.SetText(string.IsNullOrEmpty(txt) ? "(журнал пуст)" : txt);
            SummaryCountersText.Text = "Журнал скопирован в буфер обмена (секреты скрыты).";
        }
        catch (Exception ex)
        {
            SummaryCountersText.Text = $"Ошибка копирования: {ex.Message}";
        }
    }

    private void SaveLog_Click(object sender, RoutedEventArgs e)
    {
        Microsoft.Win32.SaveFileDialog dlg = new()
        {
            Title = "Сохранить журнал диагностики IpGuard",
            Filter = "Лог-файлы (*.log)|*.log|Текстовые файлы (*.txt)|*.txt",
            FileName = $"ipguard-diagnostics-{DateTime.Now:yyyyMMdd-HHmm}.log"
        };
        if (dlg.ShowDialog(this) != true)
        {
            return;
        }

        try
        {
            File.WriteAllText(dlg.FileName, AppDiagnosticsLog.ExportText(), new UTF8Encoding(false));
            SummaryCountersText.Text = $"Сохранено: {dlg.FileName}";
        }
        catch (Exception ex)
        {
            SummaryCountersText.Text = $"Не удалось сохранить: {ex.Message}";
        }
    }

    private void Clear_Click(object sender, RoutedEventArgs e)
    {
        AppDiagnosticsLog.Clear();
        RefreshLogs();
    }

    private void OpenBenchmark_Click(object sender, RoutedEventArgs e)
    {
        ClaudeBenchmarkWindow win = new(_daemon) { Owner = Owner ?? this };
        win.Show();
    }

    private void Close_Click(object sender, RoutedEventArgs e) => Close();
}
