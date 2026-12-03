using IpGuard.Models;
using IpGuard.Services;
using Xunit;

namespace IpGuard.Tests;

public sealed class PrivacyIsolationTests
{
    private sealed class FakeConsentBackend : IPrivacyConsentBackend
    {
        public Dictionary<(string Cap, string Key), string> Packaged { get; } = new();
        public Dictionary<(string Cap, string Key), string> NonPackaged { get; } = new();

        public void SetPackagedConsent(string capability, string packageFamilyName, string value) =>
            Packaged[(capability, packageFamilyName)] = value;

        public void DeletePackagedConsent(string capability, string packageFamilyName) =>
            Packaged.Remove((capability, packageFamilyName));

        public void SetNonPackagedConsent(string capability, string encodedExePath, string value) =>
            NonPackaged[(capability, encodedExePath)] = value;

        public void DeleteNonPackagedConsent(string capability, string encodedExePath) =>
            NonPackaged.Remove((capability, encodedExePath));
    }

    [Fact]
    public void ApplyAndRemoveIsolation_DeniesSensorsAndTelemetryButPreservesFilesPhotosVideosMicCam()
    {
        FakeConsentBackend backend = new();
        PrivacyIsolationManager mgr = new(backend);

        GuardedApp app = new()
        {
            Id = "test1",
            DisplayName = "Test App",
            ExeName = "TestApp.exe",
            ExecutablePath = @"C:\Apps\TestApp.exe",
            Aumid = "FakeVendor.TestApp_abc123!App",
            Enabled = true
        };

        mgr.ApplyIsolation(app);

        Assert.Equal("Deny", backend.Packaged[("location", "FakeVendor.TestApp_abc123")]);
        Assert.Equal("Deny", backend.Packaged[("bluetoothSync", "FakeVendor.TestApp_abc123")]);
        Assert.Equal("Deny", backend.NonPackaged[("location", "C:#Apps#TestApp.exe")]);
        Assert.Equal("Deny", backend.NonPackaged[("activity", "C:#Apps#TestApp.exe")]);

        // Critical: file system, photos, videos, mic and camera must remain untouched!
        Assert.DoesNotContain(backend.Packaged.Keys, k => k.Cap is "broadFileSystemAccess" or "documentsLibrary" or "picturesLibrary" or "videosLibrary" or "webcam" or "microphone");
        Assert.DoesNotContain(backend.NonPackaged.Keys, k => k.Cap is "broadFileSystemAccess" or "documentsLibrary" or "picturesLibrary" or "videosLibrary" or "webcam" or "microphone");

        mgr.RemoveIsolation(app);

        Assert.Empty(backend.Packaged);
        Assert.Empty(backend.NonPackaged);
    }
}
