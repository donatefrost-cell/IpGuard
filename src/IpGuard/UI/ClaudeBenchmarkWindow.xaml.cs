using System.Globalization;
using System.Windows;
using System.Windows.Media;
using IpGuard.Services;

namespace IpGuard.UI;

public partial class ClaudeBenchmarkWindow : Window
{
    private sealed class BenchmarkRowVm
    {
        public string Header { get; init; } = string.Empty;
        public string Value { get; init; } = string.Empty;
        public string Details { get; init; } = string.Empty;
        public string FixHintText { get; init; } = string.Empty;
        public Visibility FixHintVisibility { get; init; }
        public string BadgeText { get; init; } = string.Empty;
        public System.Windows.Media.Brush BadgeBg { get; init; } = System.Windows.Media.Brushes.Transparent;
        public System.Windows.Media.Brush BadgeBorder { get; init; } = System.Windows.Media.Brushes.Transparent;
        public System.Windows.Media.Brush BadgeFg { get; init; } = System.Windows.Media.Brushes.White;
        public System.Windows.Media.Brush RowBorder { get; init; } = System.Windows.Media.Brushes.Transparent;
    }

    private readonly GuardDaemon _daemon;
    private CancellationTokenSource? _runCts;
    private ClaudeReadinessReport? _lastReport;

    public ClaudeBenchmarkWindow(GuardDaemon daemon)
    {
        ArgumentNullException.ThrowIfNull(daemon);
        _daemon = daemon;
        InitializeComponent();
        WindowChromeHelper.EnableDarkTitleBar(this);

        Loaded += (_, _) => _ = RunBenchmarkAsync();
        Closed += (_, _) =>
        {
            try { _runCts?.Cancel(); } catch { }
            try { _runCts?.Dispose(); } catch { }
        };
    }

    private async void RunBenchmark_Click(object sender, RoutedEventArgs e) => await RunBenchmarkAsync();

    private async Task RunBenchmarkAsync()
    {
        try { _runCts?.Cancel(); } catch { }
        try { _runCts?.Dispose(); } catch { }
        _runCts = new CancellationTokenSource();
        CancellationToken ct = _runCts.Token;

        RunBenchmarkButton.IsEnabled = false;
        CopyReportButton.IsEnabled = false;
        ScoreValueText.Text = "...";
        GradeValueText.Text = "проверка";
        ProgressText.Text = "Запуск бенчмарка...";

        try
        {
            ClaudeReadinessReport report = await ClaudeReadinessBenchmarkService.RunAsync(
                _daemon,
                status => Dispatcher.BeginInvoke(() => ProgressText.Text = status),
                ct);

            _lastReport = report;
            BindReport(report);
        }
        catch (OperationCanceledException)
        {
            ProgressText.Text = "Проверка отменена.";
        }
        catch (Exception ex)
        {
            AppDiagnosticsLog.LogException("Bridge", ex, "Ошибка бенчмарка Claude");
            ProgressText.Text = $"Ошибка проверки: {ex.Message}";
        }
        finally
        {
            RunBenchmarkButton.IsEnabled = true;
            CopyReportButton.IsEnabled = _lastReport is not null;
        }
    }

    private void BindReport(ClaudeReadinessReport report)
    {
        ScoreValueText.Text = report.Score.ToString(CultureInfo.InvariantCulture);
        GradeValueText.Text = $"{report.Grade} • / 100";
        VerdictText.Text = report.Verdict;
        ProgressText.Text = $"Обновлено в {report.GeneratedAtLocal:HH:mm:ss} • проверок: {report.Checks.Count}";

        (System.Windows.Media.Color stroke, System.Windows.Media.Color bg) = report.Score switch
        {
            >= 85 => (System.Windows.Media.Color.FromRgb(16, 185, 129), System.Windows.Media.Color.FromRgb(13, 38, 30)),
            >= 65 => (System.Windows.Media.Color.FromRgb(245, 158, 11), System.Windows.Media.Color.FromRgb(45, 31, 13)),
            _ => (System.Windows.Media.Color.FromRgb(239, 68, 68), System.Windows.Media.Color.FromRgb(56, 21, 27))
        };
        ScoreCircleBorder.BorderBrush = new SolidColorBrush(stroke);
        ScoreCircleBorder.Background = new SolidColorBrush(bg);

        MetricDownloadText.Text = report.DownloadMbps.HasValue ? $"{report.DownloadMbps.Value:F1} Mbps" : "—";
        MetricUploadText.Text = report.UploadMbps.HasValue ? $"{report.UploadMbps.Value:F1} Mbps" : "—";
        MetricPingText.Text = report.AvgPingMs.HasValue
            ? $"{report.AvgPingMs.Value} мс / {report.JitterMs ?? 0} мс"
            : "—";
        MetricLossText.Text = $"Потери: {report.PacketLossPercent}%";
        MetricIpText.Text = !string.IsNullOrWhiteSpace(report.ExternalIp)
            ? $"{report.ExternalIp} ({report.CountryCode ?? "?"})"
            : "Не определён";
        MetricDnsText.Text = $"DNS: {report.DnsResolverIp ?? "—"}";

        ChecksListBox.ItemsSource = report.Checks.Select(c =>
        {
            (string bText, System.Windows.Media.Color bBg, System.Windows.Media.Color bBorder, System.Windows.Media.Color bFg, System.Windows.Media.Color rowBorder) = c.Status switch
            {
                BenchmarkCheckStatus.Pass => (
                    "OK",
                    System.Windows.Media.Color.FromRgb(13, 38, 30),
                    System.Windows.Media.Color.FromRgb(25, 74, 59),
                    System.Windows.Media.Color.FromRgb(110, 231, 183),
                    System.Windows.Media.Color.FromRgb(30, 41, 59)),
                BenchmarkCheckStatus.Warn => (
                    "ВНИМ",
                    System.Windows.Media.Color.FromRgb(54, 34, 14),
                    System.Windows.Media.Color.FromRgb(102, 62, 21),
                    System.Windows.Media.Color.FromRgb(253, 230, 138),
                    System.Windows.Media.Color.FromRgb(85, 56, 22)),
                _ => (
                    "РИСК",
                    System.Windows.Media.Color.FromRgb(56, 21, 27),
                    System.Windows.Media.Color.FromRgb(105, 34, 45),
                    System.Windows.Media.Color.FromRgb(254, 202, 202),
                    System.Windows.Media.Color.FromRgb(105, 34, 45))
            };

            return new BenchmarkRowVm
            {
                Header = $"{c.Category} — {c.Title}",
                Value = c.Value,
                Details = c.Details,
                FixHintText = string.IsNullOrWhiteSpace(c.FixHint) ? string.Empty : $"Совет: {c.FixHint}",
                FixHintVisibility = string.IsNullOrWhiteSpace(c.FixHint) ? Visibility.Collapsed : Visibility.Visible,
                BadgeText = bText,
                BadgeBg = new SolidColorBrush(bBg),
                BadgeBorder = new SolidColorBrush(bBorder),
                BadgeFg = new SolidColorBrush(bFg),
                RowBorder = new SolidColorBrush(rowBorder)
            };
        }).ToList();
    }

    private void CopyReport_Click(object sender, RoutedEventArgs e)
    {
        if (_lastReport is null)
        {
            return;
        }

        try
        {
            System.Windows.Clipboard.SetText(ClaudeReadinessBenchmarkService.FormatTextReport(_lastReport));
            ProgressText.Text = "Отчёт скопирован в буфер обмена (секреты не включены).";
        }
        catch (Exception ex)
        {
            ProgressText.Text = $"Не удалось скопировать: {ex.Message}";
        }
    }

    private void Close_Click(object sender, RoutedEventArgs e) => Close();
}
