using System.Diagnostics;
using System.Runtime.InteropServices;
using IpGuard.Models;

namespace IpGuard.Services;

public enum LiveTimezoneMaskState
{
    NotRunning,
    Verified,
    UnmaskedLeak,
    StaleTimezone,
    AccessDenied
}

public sealed record AppLiveTimezoneStatus(
    string AppId,
    string DisplayName,
    string ExeName,
    LiveTimezoneMaskState State,
    string? ActualTz,
    string? ExpectedTz,
    bool HasMatchingIcuDir,
    int RunningPidCount);

public interface IProcessEnvironmentInspector
{
    AppLiveTimezoneStatus InspectProcessTimezone(GuardedApp app, string? expectedIanaTz, string? expectedIcuDir);
}

public sealed class NullProcessEnvironmentInspector : IProcessEnvironmentInspector
{
    public static readonly NullProcessEnvironmentInspector Instance = new();

    private NullProcessEnvironmentInspector()
    {
    }

    public AppLiveTimezoneStatus InspectProcessTimezone(GuardedApp app, string? expectedIanaTz, string? expectedIcuDir) =>
        new(app.Id, app.DisplayName, app.ExeName, LiveTimezoneMaskState.NotRunning, null, expectedIanaTz, false, 0);
}

/// <summary>
/// Safely inspects the live Windows PEB Unicode environment block of running Chromium/Electron
/// processes to verify whether <c>TZ</c> and <c>ICU_TIMEZONE_FILES_DIR</c> are actually active
/// inside the running process (no DLL injection required).
/// </summary>
public sealed class WindowsProcessEnvironmentInspector : IProcessEnvironmentInspector
{
    private const uint ProcessQueryInformation = 0x0400;
    private const uint ProcessVmRead = 0x0010;
    private const int ProcessBasicInformationClass = 0;

    // x64 PEB & RTL_USER_PROCESS_PARAMETERS offsets (Windows 10/11)
    private const int PebProcessParametersOffsetX64 = 0x20;
    private const int ProcParamsEnvironmentOffsetX64 = 0x80;
    private const int ProcParamsEnvironmentSizeOffsetX64 = 0x3F0;
    private const int MaxEnvironmentBytes = 512 * 1024;
    private const int FallbackChunkBytes = 4096;
    private const int FallbackMaxBytes = 65536;

    private static readonly HashSet<string> WantedEnvKeys = new(StringComparer.OrdinalIgnoreCase)
    {
        "TZ",
        "ICU_TIMEZONE_FILES_DIR"
    };

    public AppLiveTimezoneStatus InspectProcessTimezone(GuardedApp app, string? expectedIanaTz, string? expectedIcuDir)
    {
        ArgumentNullException.ThrowIfNull(app);

        string procName = Path.GetFileNameWithoutExtension(app.ExeName?.Trim() ?? string.Empty);
        if (string.IsNullOrWhiteSpace(procName))
        {
            return new AppLiveTimezoneStatus(app.Id, app.DisplayName, app.ExeName ?? string.Empty, LiveTimezoneMaskState.NotRunning, null, expectedIanaTz, false, 0);
        }

        Process[] processes;
        try
        {
            processes = Process.GetProcessesByName(procName);
        }
        catch
        {
            return new AppLiveTimezoneStatus(app.Id, app.DisplayName, app.ExeName ?? string.Empty, LiveTimezoneMaskState.NotRunning, null, expectedIanaTz, false, 0);
        }

        try
        {
            if (processes.Length == 0)
            {
                return new AppLiveTimezoneStatus(app.Id, app.DisplayName, app.ExeName ?? string.Empty, LiveTimezoneMaskState.NotRunning, null, expectedIanaTz, false, 0);
            }

            int readableCount = 0;
            bool sawVerified = false;
            bool sawStale = false;
            bool sawUnmasked = false;
            string? firstActualTz = null;
            string? staleTz = null;
            bool allReadableHaveIcu = true;

            foreach (Process p in processes)
            {
                int pid;
                try
                {
                    if (p.HasExited)
                    {
                        continue;
                    }

                    pid = p.Id;
                }
                catch
                {
                    continue;
                }

                Dictionary<string, string>? env = TryReadProcessEnvVars(pid, WantedEnvKeys);
                if (env is null)
                {
                    continue;
                }

                readableCount++;
                env.TryGetValue("TZ", out string? actualTz);
                env.TryGetValue("ICU_TIMEZONE_FILES_DIR", out string? actualIcuDir);
                firstActualTz ??= actualTz;

                bool tzMatches = !string.IsNullOrWhiteSpace(expectedIanaTz) &&
                                 string.Equals(actualTz?.Trim(), expectedIanaTz.Trim(), StringComparison.OrdinalIgnoreCase);

                bool icuMatches = !string.IsNullOrWhiteSpace(expectedIcuDir) &&
                                  !string.IsNullOrWhiteSpace(actualIcuDir) &&
                                  string.Equals(
                                      NormalizeDirPath(actualIcuDir),
                                      NormalizeDirPath(expectedIcuDir),
                                      StringComparison.OrdinalIgnoreCase);

                if (!icuMatches)
                {
                    allReadableHaveIcu = false;
                }

                if (tzMatches && icuMatches)
                {
                    sawVerified = true;
                }
                else if (!string.IsNullOrWhiteSpace(actualTz))
                {
                    sawStale = true;
                    staleTz ??= actualTz;
                }
                else
                {
                    sawUnmasked = true;
                }
            }

            if (readableCount == 0)
            {
                return new AppLiveTimezoneStatus(
                    app.Id,
                    app.DisplayName,
                    app.ExeName ?? string.Empty,
                    LiveTimezoneMaskState.AccessDenied,
                    null,
                    expectedIanaTz,
                    false,
                    processes.Length);
            }

            if (sawStale)
            {
                return new AppLiveTimezoneStatus(
                    app.Id,
                    app.DisplayName,
                    app.ExeName ?? string.Empty,
                    LiveTimezoneMaskState.StaleTimezone,
                    staleTz ?? firstActualTz,
                    expectedIanaTz,
                    allReadableHaveIcu,
                    processes.Length);
            }

            if (sawUnmasked)
            {
                return new AppLiveTimezoneStatus(
                    app.Id,
                    app.DisplayName,
                    app.ExeName ?? string.Empty,
                    LiveTimezoneMaskState.UnmaskedLeak,
                    firstActualTz,
                    expectedIanaTz,
                    allReadableHaveIcu,
                    processes.Length);
            }

            LiveTimezoneMaskState state = sawVerified
                ? LiveTimezoneMaskState.Verified
                : LiveTimezoneMaskState.UnmaskedLeak;

            return new AppLiveTimezoneStatus(
                app.Id,
                app.DisplayName,
                app.ExeName ?? string.Empty,
                state,
                firstActualTz,
                expectedIanaTz,
                allReadableHaveIcu,
                processes.Length);
        }
        finally
        {
            foreach (Process p in processes)
            {
                p.Dispose();
            }
        }
    }

    internal static Dictionary<string, string> ParseUnicodeEnvironmentBlock(
        ReadOnlySpan<char> chars,
        IReadOnlySet<string> wantedKeys)
    {
        Dictionary<string, string> result = new(StringComparer.OrdinalIgnoreCase);
        int pos = 0;

        while (pos < chars.Length)
        {
            if (chars[pos] == '\0')
            {
                break;
            }

            int end = pos;
            while (end < chars.Length && chars[end] != '\0')
            {
                end++;
            }

            ReadOnlySpan<char> entry = chars[pos..end];
            int eq = entry.IndexOf('=');
            if (eq > 0)
            {
                string key = entry[..eq].ToString();
                if (wantedKeys.Contains(key))
                {
                    result[key] = entry[(eq + 1)..].ToString();
                }
            }

            pos = end + 1;
        }

        return result;
    }

    private static string NormalizeDirPath(string path) =>
        path.Trim().TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar);

    internal static Dictionary<string, string>? TryReadProcessEnvVars(int pid, IReadOnlySet<string> wantedKeys)
    {
        if (!Environment.Is64BitProcess || nint.Size != 8)
        {
            return null;
        }

        nint hProcess = nint.Zero;
        try
        {
            hProcess = OpenProcess(ProcessQueryInformation | ProcessVmRead, false, (uint)pid);
            if (hProcess == nint.Zero)
            {
                return null;
            }

            PROCESS_BASIC_INFORMATION pbi = default;
            int status = NtQueryInformationProcess(
                hProcess,
                ProcessBasicInformationClass,
                ref pbi,
                Marshal.SizeOf<PROCESS_BASIC_INFORMATION>(),
                out _);
            if (status != 0 || pbi.PebBaseAddress == nint.Zero)
            {
                return null;
            }

            if (!TryReadIntPtr(hProcess, nint.Add(pbi.PebBaseAddress, PebProcessParametersOffsetX64), out nint procParams) ||
                procParams == nint.Zero)
            {
                return null;
            }

            if (!TryReadIntPtr(hProcess, nint.Add(procParams, ProcParamsEnvironmentOffsetX64), out nint envPtr) ||
                envPtr == nint.Zero)
            {
                return null;
            }

            byte[]? envBytes = null;
            if (TryReadUInt64(hProcess, nint.Add(procParams, ProcParamsEnvironmentSizeOffsetX64), out ulong envSize) &&
                envSize >= 4 &&
                envSize <= MaxEnvironmentBytes &&
                (envSize & 1) == 0)
            {
                byte[] buf = new byte[(int)envSize];
                if (ReadProcessMemory(hProcess, envPtr, buf, buf.Length, out nint bytesRead) && bytesRead > 0)
                {
                    envBytes = bytesRead == buf.Length ? buf : buf.AsSpan(0, (int)bytesRead).ToArray();
                }
            }

            envBytes ??= ReadUnicodeBlockFallback(hProcess, envPtr);
            if (envBytes is null || envBytes.Length < 2)
            {
                return null;
            }

            ReadOnlySpan<char> chars = MemoryMarshal.Cast<byte, char>(envBytes.AsSpan(0, envBytes.Length & ~1));
            return ParseUnicodeEnvironmentBlock(chars, wantedKeys);
        }
        catch
        {
            return null;
        }
        finally
        {
            if (hProcess != nint.Zero)
            {
                _ = CloseHandle(hProcess);
            }
        }
    }

    private static byte[]? ReadUnicodeBlockFallback(nint hProcess, nint envPtr)
    {
        using MemoryStream ms = new();
        byte[] chunk = new byte[FallbackChunkBytes];
        bool prevWasNullChar = false;

        for (int offset = 0; offset < FallbackMaxBytes; offset += FallbackChunkBytes)
        {
            if (!ReadProcessMemory(hProcess, nint.Add(envPtr, offset), chunk, chunk.Length, out nint read) || read <= 0)
            {
                break;
            }

            int count = (int)read & ~1;
            ms.Write(chunk, 0, count);

            for (int i = 0; i + 1 < count; i += 2)
            {
                bool isNullChar = chunk[i] == 0 && chunk[i + 1] == 0;
                if (isNullChar && prevWasNullChar)
                {
                    return ms.ToArray();
                }

                prevWasNullChar = isNullChar;
            }
        }

        return ms.Length >= 2 ? ms.ToArray() : null;
    }

    private static bool TryReadIntPtr(nint hProcess, nint address, out nint value)
    {
        byte[] buf = new byte[nint.Size];
        if (ReadProcessMemory(hProcess, address, buf, buf.Length, out nint read) && read == buf.Length)
        {
            value = new nint(BitConverter.ToInt64(buf, 0));
            return true;
        }

        value = nint.Zero;
        return false;
    }

    private static bool TryReadUInt64(nint hProcess, nint address, out ulong value)
    {
        byte[] buf = new byte[8];
        if (ReadProcessMemory(hProcess, address, buf, buf.Length, out nint read) && read == buf.Length)
        {
            value = BitConverter.ToUInt64(buf, 0);
            return true;
        }

        value = 0;
        return false;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct PROCESS_BASIC_INFORMATION
    {
        public nint Reserved1;
        public nint PebBaseAddress;
        public nint Reserved2_0;
        public nint Reserved2_1;
        public nint UniqueProcessId;
        public nint Reserved3;
    }

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern nint OpenProcess(uint dwDesiredAccess, [MarshalAs(UnmanagedType.Bool)] bool bInheritHandle, uint dwProcessId);

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool ReadProcessMemory(nint hProcess, nint lpBaseAddress, [Out] byte[] lpBuffer, int dwSize, out nint lpNumberOfBytesRead);

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool CloseHandle(nint hObject);

    [DllImport("ntdll.dll")]
    private static extern int NtQueryInformationProcess(
        nint processHandle,
        int processInformationClass,
        ref PROCESS_BASIC_INFORMATION processInformation,
        int processInformationLength,
        out int returnLength);
}
