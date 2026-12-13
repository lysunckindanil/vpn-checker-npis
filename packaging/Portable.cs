// Windows 11 portable launcher. Elevate before extracting any application files.
using System;
using System.ComponentModel;
using System.Diagnostics;
using System.IO;
using System.IO.Compression;
using System.Reflection;
using System.Security.Principal;
using System.Threading;
using System.Windows.Forms;

[assembly: AssemblyTitle("VPN Check")]
[assembly: AssemblyProduct("VPN Check")]
[assembly: AssemblyVersion("0.1.0.0")]

static class Portable
{
    [STAThread]
    static int Main(string[] args)
    {
        bool smoke = Array.IndexOf(args, "--smoke-test") >= 0;
        bool admin = new WindowsPrincipal(WindowsIdentity.GetCurrent())
            .IsInRole(WindowsBuiltInRole.Administrator);
        string launcher = Assembly.GetExecutingAssembly().Location;
        try
        {
            if (!admin && !smoke && Array.IndexOf(args, "--no-admin") < 0)
            {
                try
                {
                    Process.Start(new ProcessStartInfo(launcher) { UseShellExecute = true, Verb = "runas" });
                    return 0;
                }
                catch (Win32Exception e)
                {
                    if (e.NativeErrorCode != 1223) throw; // User declined UAC. IPv4 still works.
                }
            }
            // Never run elevated libraries out of the user's writable TEMP directory.
            string parent = admin
                ? Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows), "SystemTemp")
                : Path.GetTempPath();
            string dir = Path.Combine(parent, "VPNCheck-" + Guid.NewGuid().ToString("N"));
            Directory.CreateDirectory(dir);
            try
            {
                using (Stream data = Assembly.GetExecutingAssembly().GetManifestResourceStream("app.zip"))
                using (ZipArchive archive = new ZipArchive(data))
                    archive.ExtractToDirectory(dir);
                var app = new ProcessStartInfo(Path.Combine(dir, "VPN-Check.exe"), smoke ? "--smoke-test" : "");
                app.UseShellExecute = false;
                app.WorkingDirectory = dir;
                app.EnvironmentVariables["VPNCHECK_LAUNCHER"] = launcher;
                using (Process child = Process.Start(app))
                {
                    child.WaitForExit();
                    return child.ExitCode;
                }
            }
            finally
            {
                for (int i = 0; i < 5; ++i)
                {
                    try { Directory.Delete(dir, true); break; }
                    catch (IOException) { Thread.Sleep(200); }
                    catch (UnauthorizedAccessException) { Thread.Sleep(200); }
                }
            }
        }
        catch (Exception e)
        {
            if (!smoke) MessageBox.Show(e.Message, "VPN Check", MessageBoxButtons.OK, MessageBoxIcon.Error);
            return 2;
        }
    }
}
