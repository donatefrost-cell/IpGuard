using System.Diagnostics;
using System.Security;
using System.Security.Principal;
using System.Text;

namespace IpGuard.Services;

public static class ElevationHelper
{
    public const string AutoStartTaskName = "IpGuardAutoStart";

    public static bool IsAdministrator()
    {
        using WindowsIdentity identity = WindowsIdentity.GetCurrent();
        WindowsPrincipal principal = new(identity);
        return principal.IsInRole(WindowsBuiltInRole.Administrator);
    }

    public static bool RelaunchElevated(string arguments)
    {
        string? exePath = Environment.ProcessPath;
        if (string.IsNullOrWhiteSpace(exePath))
        {
            return false;
        }

        try
        {
            ProcessStartInfo psi = new()
            {
                FileName = exePath,
                Arguments = arguments,
                UseShellExecute = true,
                Verb = "runas",
                WorkingDirectory = Path.GetDirectoryName(exePath) ?? Environment.CurrentDirectory
            };
            Process.Start(psi);
            return true;
        }
        catch
        {
            return false;
        }
    }

    public static bool SetAutoStartScheduledTask(bool enabled, string exePath, out string? errorMessage, bool startMinimized = true)
    {
        try
        {
            if (!enabled)
            {
                (int code, string output) = RunSchtasks($"/Delete /TN \"{AutoStartTaskName}\" /F");
                // Exit code 1 can mean task doesn't exist yet, which is fine.
                if (code != 0 && !output.Contains("cannot find", StringComparison.OrdinalIgnoreCase) && !output.Contains("не удается найти", StringComparison.OrdinalIgnoreCase))
                {
                    errorMessage = output.Trim();
                    return false;
                }

                errorMessage = null;
                return true;
            }

            // Use an XML task definition so Unicode/Cyrillic paths and spaces are preserved cleanly.
            string userId = WindowsIdentity.GetCurrent().Name;
            string escapedUser = SecurityElement.Escape(userId);
            string escapedExe = SecurityElement.Escape(exePath);
            string escapedWorkDir = SecurityElement.Escape(Path.GetDirectoryName(exePath) ?? string.Empty);

            string argsElement = startMinimized
                ? "\n      <Arguments>--minimized</Arguments>"
                : string.Empty;

            string xml = $"""
<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.3" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <Triggers>
    <LogonTrigger>
      <Enabled>true</Enabled>
      <UserId>{escapedUser}</UserId>
    </LogonTrigger>
  </Triggers>
  <Principals>
    <Principal id="Author">
      <UserId>{escapedUser}</UserId>
      <LogonType>InteractiveToken</LogonType>
      <RunLevel>HighestAvailable</RunLevel>
    </Principal>
  </Principals>
  <Settings>
    <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>
    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>
    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>
    <AllowHardTerminate>true</AllowHardTerminate>
    <StartWhenAvailable>true</StartWhenAvailable>
    <RunOnlyIfNetworkAvailable>false</RunOnlyIfNetworkAvailable>
    <AllowStartOnDemand>true</AllowStartOnDemand>
    <Enabled>true</Enabled>
    <ExecutionTimeLimit>PT0S</ExecutionTimeLimit>
    <Priority>5</Priority>
  </Settings>
  <Actions Context="Author">
    <Exec>
      <Command>{escapedExe}</Command>{argsElement}
      <WorkingDirectory>{escapedWorkDir}</WorkingDirectory>
    </Exec>
  </Actions>
</Task>
""";

            string tempXml = Path.Combine(Path.GetTempPath(), $"ipguard_task_{Guid.NewGuid():N}.xml");
            File.WriteAllText(tempXml, xml, Encoding.Unicode);

            try
            {
                (int code, string output) = RunSchtasks($"/Create /TN \"{AutoStartTaskName}\" /XML \"{tempXml}\" /F");
                if (code != 0)
                {
                    errorMessage = string.IsNullOrWhiteSpace(output)
                        ? $"schtasks завершился с кодом {code}"
                        : output.Trim();
                    return false;
                }

                errorMessage = null;
                return true;
            }
            finally
            {
                try { File.Delete(tempXml); } catch { }
            }
        }
        catch (Exception ex)
        {
            errorMessage = ex.Message;
            return false;
        }
    }

    private static (int ExitCode, string Output) RunSchtasks(string arguments)
    {
        ProcessStartInfo psi = new()
        {
            FileName = "schtasks.exe",
            Arguments = arguments,
            UseShellExecute = false,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            CreateNoWindow = true
        };

        using Process? proc = Process.Start(psi);
        if (proc is null)
        {
            return (-1, "Не удалось запустить schtasks.exe");
        }

        string stdout = proc.StandardOutput.ReadToEnd();
        string stderr = proc.StandardError.ReadToEnd();
        proc.WaitForExit(5000);
        return (proc.ExitCode, string.IsNullOrWhiteSpace(stderr) ? stdout : $"{stdout}\n{stderr}".Trim());
    }
}
