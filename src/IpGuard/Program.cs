using IpGuard.Services;

namespace IpGuard;

public static class Program
{
    [STAThread]
    public static int Main(string[] args)
    {
        if (args.Length >= 2 &&
            string.Equals(args[0], "--cleanup-guardian", StringComparison.OrdinalIgnoreCase) &&
            int.TryParse(args[1], out int parentPid) &&
            parentPid > 0)
        {
            return CleanupGuardian.RunGuardianLoop(parentPid);
        }

        UI.App app = new();
        app.InitializeComponent();
        return app.Run();
    }
}
