using System.Security.AccessControl;
using System.Security.Principal;
using System.Text;

namespace IpGuard.Services;

/// <summary>
/// Builds and caches a minimal ICU ResB (format 2.0) <c>windowsZones.res</c> bundle that maps
/// every Windows timezone ID to a target IANA timezone (e.g. <c>Europe/Amsterdam</c>), allowing
/// Chromium and Electron renderers on Windows to override their reported timezone via
/// <c>ICU_TIMEZONE_FILES_DIR</c> without touching the host OS clock or registry.
/// </summary>
public static class IcuTimezoneOverride
{
    public const string DefaultRootDirectoryName = "IpGuardTz";
    public const string WindowsZonesFileName = "windowsZones.res";

    private static readonly object FileSync = new();

    public static bool IsValidIanaTimezone(string? tz)
    {
        if (string.IsNullOrWhiteSpace(tz))
        {
            return false;
        }

        string trimmed = tz.Trim();
        if (trimmed.Length < 2 || trimmed.Length > 128)
        {
            return false;
        }

        if (trimmed.StartsWith('/') || trimmed.EndsWith('/') || trimmed.Contains("..", StringComparison.Ordinal))
        {
            return false;
        }

        foreach (char c in trimmed)
        {
            bool valid = (c >= 'A' && c <= 'Z')
                || (c >= 'a' && c <= 'z')
                || (c >= '0' && c <= '9')
                || c is '/' or '_' or '-' or '+' or '.';
            if (!valid)
            {
                return false;
            }
        }

        return true;
    }

    public static string SanitizeFolderKey(string ianaTimezone)
    {
        string trimmed = ianaTimezone.Trim();
        HashSet<char> invalid = [.. Path.GetInvalidFileNameChars(), '/', '\\'];
        StringBuilder sb = new(trimmed.Length);
        foreach (char c in trimmed)
        {
            sb.Append(invalid.Contains(c) ? '_' : c);
        }

        return sb.ToString();
    }

    public static byte[] BuildWindowsZonesRes(string ianaTimezone, IEnumerable<string>? windowsTimezoneIds = null)
    {
        if (!IsValidIanaTimezone(ianaTimezone))
        {
            throw new ArgumentException($"Invalid IANA timezone identifier: '{ianaTimezone}'.", nameof(ianaTimezone));
        }

        string tz = ianaTimezone.Trim();
        IEnumerable<string> rawIds = windowsTimezoneIds ??
            TimeZoneInfo.GetSystemTimeZones().Select(t => t.Id).Append(TimeZoneInfo.Local.Id);

        List<string> winIds = rawIds
            .Where(s => !string.IsNullOrWhiteSpace(s))
            .Select(s => s.Trim())
            .Where(IsPureAscii)
            .Distinct(StringComparer.Ordinal)
            .ToList();

        if (winIds.Count == 0)
        {
            winIds.Add("Russian Standard Time");
            winIds.Add("UTC");
        }

        // ICU performs binary search over table keys using unsigned byte / ordinal ASCII order.
        winIds.Sort(StringComparer.Ordinal);

        // Key strings begin immediately after the 8 int32 payload header words (offset 32).
        using MemoryStream keyBytes = new();
        Dictionary<string, ushort> keyOffsets = new(StringComparer.Ordinal);

        ushort AddKey(string key)
        {
            if (keyOffsets.TryGetValue(key, out ushort existing))
            {
                return existing;
            }

            int offset = 32 + (int)keyBytes.Length;
            if (offset >= ushort.MaxValue)
            {
                throw new InvalidOperationException("ICU ResB key offset exceeded 16-bit limit.");
            }

            byte[] ascii = Encoding.ASCII.GetBytes(key);
            keyBytes.Write(ascii, 0, ascii.Length);
            keyBytes.WriteByte(0);
            ushort typed = (ushort)offset;
            keyOffsets[key] = typed;
            return typed;
        }

        ushort mapTzKeyOff = AddKey("mapTimezones");
        ushort worldKeyOff = AddKey("001");
        foreach (string id in winIds)
        {
            _ = AddKey(id);
        }

        while ((32 + keyBytes.Length) % 4 != 0)
        {
            keyBytes.WriteByte(0xAA);
        }

        int keysTopWord = (32 + (int)keyBytes.Length) / 4;

        List<uint> resWords = [];
        int CurrentWord() => keysTopWord + resWords.Count;

        // 1. Target IANA timezone string (URES_STRING, type 0): int32 length, UTF-16LE chars + NUL, padded to 4 bytes.
        int strWord = CurrentWord();
        uint strRes = (uint)strWord;
        resWords.Add((uint)tz.Length);

        List<ushort> utf16 = new(tz.Length + 2);
        foreach (char c in tz)
        {
            utf16.Add(c);
        }

        utf16.Add(0);
        if ((utf16.Count & 1) != 0)
        {
            utf16.Add(0);
        }

        for (int i = 0; i < utf16.Count; i += 2)
        {
            resWords.Add((uint)utf16[i] | ((uint)utf16[i + 1] << 16));
        }

        // 2. Shared inner URES_TABLE { "001": strRes } (type 2).
        int innerTableWord = CurrentWord();
        uint innerTableRes = 0x20000000u | (uint)innerTableWord;
        resWords.Add(1u | ((uint)worldKeyOff << 16));
        resWords.Add(strRes);

        // 3. mapTimezones URES_TABLE mapping every sorted Windows TZ ID -> innerTableRes (type 2).
        int mapTableWord = CurrentWord();
        uint mapTableRes = 0x20000000u | (uint)mapTableWord;
        List<ushort> mapHeader = new(1 + winIds.Count + 1) { (ushort)winIds.Count };
        foreach (string id in winIds)
        {
            mapHeader.Add(keyOffsets[id]);
        }

        if ((mapHeader.Count & 1) != 0)
        {
            mapHeader.Add(0);
        }

        for (int i = 0; i < mapHeader.Count; i += 2)
        {
            resWords.Add((uint)mapHeader[i] | ((uint)mapHeader[i + 1] << 16));
        }

        for (int i = 0; i < winIds.Count; i++)
        {
            resWords.Add(innerTableRes);
        }

        // 4. Root URES_TABLE { "mapTimezones": mapTableRes } (type 2).
        int rootTableWord = CurrentWord();
        uint rootRes = 0x20000000u | (uint)rootTableWord;
        resWords.Add(1u | ((uint)mapTzKeyOff << 16));
        resWords.Add(mapTableRes);

        int bundleTopWord = CurrentWord();

        using MemoryStream ms = new();
        using BinaryWriter bw = new(ms);

        // 32-byte ICU DataHeader
        bw.Write((ushort)32);              // headerSize
        bw.Write((byte)0xDA);              // magic1
        bw.Write((byte)0x27);              // magic2
        bw.Write((ushort)20);              // UDataInfo.size
        bw.Write((ushort)0);               // reservedWord
        bw.Write((byte)0);                 // isBigEndian = false
        bw.Write((byte)0);                 // charsetFamily = ASCII
        bw.Write((byte)2);                 // sizeofUChar = 2
        bw.Write((byte)0);                 // reservedByte
        bw.Write(Encoding.ASCII.GetBytes("ResB"));
        bw.Write(new byte[] { 2, 0, 0, 0 }); // formatVersion 2.0.0.0
        bw.Write(new byte[] { 1, 4, 0, 0 }); // dataVersion 1.4.0.0
        bw.Write(new byte[8]);               // pad header to 32 bytes

        // 32-byte ResB payload header (8 int32 words)
        bw.Write(rootRes);
        bw.Write(7);                         // indexes[0] = URES_INDEX_LENGTH
        bw.Write(keysTopWord);               // indexes[1] = URES_INDEX_KEYS_TOP
        bw.Write(bundleTopWord);             // indexes[2] = URES_INDEX_RESOURCES_TOP
        bw.Write(bundleTopWord);             // indexes[3] = URES_INDEX_BUNDLE_TOP
        bw.Write(Math.Max(1, winIds.Count)); // indexes[4] = URES_INDEX_MAX_TABLE_LENGTH
        bw.Write(1);                         // indexes[5] = URES_ATT_NO_FALLBACK
        bw.Write(keysTopWord);               // indexes[6] = URES_INDEX_16BIT_TOP

        bw.Write(keyBytes.ToArray());
        foreach (uint word in resWords)
        {
            bw.Write(word);
        }

        while (ms.Length % 16 != 0)
        {
            bw.Write((byte)0);
        }

        return ms.ToArray();
    }

    public static string? EnsureOverrideDirectory(string? ianaTimezone, string? customRootDirectory = null)
    {
        if (!IsValidIanaTimezone(ianaTimezone))
        {
            return null;
        }

        string tz = ianaTimezone!.Trim();
        string safeKey = SanitizeFolderKey(tz);
        byte[] desiredBytes = BuildWindowsZonesRes(tz);

        List<string> candidateRoots = [];
        if (!string.IsNullOrWhiteSpace(customRootDirectory))
        {
            candidateRoots.Add(customRootDirectory);
        }
        else
        {
            string commonAppData = Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData);
            if (!string.IsNullOrWhiteSpace(commonAppData))
            {
                candidateRoots.Add(Path.Combine(commonAppData, DefaultRootDirectoryName));
            }

            string localAppData = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
            if (!string.IsNullOrWhiteSpace(localAppData))
            {
                candidateRoots.Add(Path.Combine(localAppData, "IpGuard", "tz"));
            }
        }

        lock (FileSync)
        {
            foreach (string root in candidateRoots)
            {
                string dir = Path.Combine(root, safeKey);
                string filePath = Path.Combine(dir, WindowsZonesFileName);

                try
                {
                    if (File.Exists(filePath))
                    {
                        byte[] existing = File.ReadAllBytes(filePath);
                        if (existing.AsSpan().SequenceEqual(desiredBytes))
                        {
                            return dir;
                        }
                    }

                    Directory.CreateDirectory(root);
                    Directory.CreateDirectory(dir);
                    GrantAppReadAccess(root);
                    GrantAppReadAccess(dir);

                    string tmpPath = filePath + ".tmp";
                    File.WriteAllBytes(tmpPath, desiredBytes);
                    File.Move(tmpPath, filePath, overwrite: true);
                    GrantFileReadAccess(filePath);
                    return dir;
                }
                catch (UnauthorizedAccessException)
                {
                    // Non-elevated IFEO child can still reuse an already-prepared elevated directory.
                    if (File.Exists(filePath) && new FileInfo(filePath).Length > 0)
                    {
                        return dir;
                    }
                }
                catch
                {
                    if (File.Exists(filePath) && new FileInfo(filePath).Length > 0)
                    {
                        return dir;
                    }
                }
            }
        }

        return null;
    }

    private static bool IsPureAscii(string value)
    {
        foreach (char c in value)
        {
            if (c > 0x7F)
            {
                return false;
            }
        }

        return true;
    }

    private static void GrantAppReadAccess(string directoryPath)
    {
        try
        {
            DirectoryInfo info = new(directoryPath);
            DirectorySecurity security = info.GetAccessControl();
            SecurityIdentifier allApps = new("S-1-15-2-1"); // ALL APPLICATION PACKAGES
            SecurityIdentifier users = new(WellKnownSidType.BuiltinUsersSid, null);

            security.AddAccessRule(new FileSystemAccessRule(
                allApps,
                FileSystemRights.ReadAndExecute,
                InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit,
                PropagationFlags.None,
                AccessControlType.Allow));
            security.AddAccessRule(new FileSystemAccessRule(
                users,
                FileSystemRights.ReadAndExecute,
                InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit,
                PropagationFlags.None,
                AccessControlType.Allow));

            info.SetAccessControl(security);
        }
        catch
        {
            // Non-fatal in non-elevated or restricted ACL environments.
        }
    }

    private static void GrantFileReadAccess(string filePath)
    {
        try
        {
            FileInfo info = new(filePath);
            FileSecurity security = info.GetAccessControl();
            security.AddAccessRule(new FileSystemAccessRule(
                new SecurityIdentifier("S-1-15-2-1"),
                FileSystemRights.ReadAndExecute,
                AccessControlType.Allow));
            security.AddAccessRule(new FileSystemAccessRule(
                new SecurityIdentifier(WellKnownSidType.BuiltinUsersSid, null),
                FileSystemRights.ReadAndExecute,
                AccessControlType.Allow));
            info.SetAccessControl(security);
        }
        catch
        {
            // Non-fatal.
        }
    }
}
