// D:\recovery\engine\launcher\StudioLauncher.cs
// Native Windows Desktop Launcher (WinExe, zero console flash, automatic UAC Administrator elevation)
// for NTFS Data Recovery Studio v3.0.
using System;
using System.Diagnostics;
using System.IO;
using System.Reflection;
using System.Security.Principal;
using System.Windows.Forms;

[assembly: AssemblyTitle("NTFS Data Recovery Studio")]
[assembly: AssemblyDescription("Read-Only NTFS Forensics & Data Recovery Desktop Workbench")]
[assembly: AssemblyProduct("NTFS Data Recovery Studio v3.0")]
[assembly: AssemblyVersion("3.0.0.0")]
[assembly: AssemblyFileVersion("3.0.0.0")]

namespace NtfsRecoveryStudio
{
    internal static class Program
    {
        private static bool IsAdministrator()
        {
            using (WindowsIdentity id = WindowsIdentity.GetCurrent())
            {
                WindowsPrincipal principal = new WindowsPrincipal(id);
                return principal.IsInRole(WindowsBuiltInRole.Administrator);
            }
        }

        private static string FindNodeExe(string baseDir)
        {
            // 1. Check local gitignored `.node-runtime.path` written at build time or NODE_EXE env var
            string hintFile = Path.Combine(baseDir, ".node-runtime.path");
            if (File.Exists(hintFile))
            {
                try
                {
                    string hinted = File.ReadAllText(hintFile).Trim();
                    if (!string.IsNullOrEmpty(hinted) && File.Exists(hinted)) return hinted;
                }
                catch { }
            }

            string envNode = Environment.GetEnvironmentVariable("NODE_EXE");
            if (!string.IsNullOrEmpty(envNode) && File.Exists(envNode)) return envNode;

            // 2. Standard Windows Node.js locations
            string[] candidates = new string[]
            {
                Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), "nodejs", "node.exe"),
                Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "Programs", "nodejs", "node.exe"),
                @"C:\Program Files\nodejs\node.exe"
            };

            foreach (string c in candidates)
            {
                if (!string.IsNullOrEmpty(c) && File.Exists(c)) return c;
            }

            // 3. Search system/user PATH
            string pathEnv = Environment.GetEnvironmentVariable("PATH") ?? "";
            foreach (string dir in pathEnv.Split(';'))
            {
                if (string.IsNullOrWhiteSpace(dir)) continue;
                try
                {
                    string p = Path.Combine(dir.Trim(), "node.exe");
                    if (File.Exists(p)) return p;
                }
                catch { }
            }

            return null;
        }

        [STAThread]
        private static int Main(string[] args)
        {
            string exeDir = AppDomain.CurrentDomain.BaseDirectory;
            string[] serverCandidates = new string[]
            {
                Path.GetFullPath(Path.Combine(exeDir, "..", "src", "server.mjs")),
                Path.Combine(exeDir, "src", "server.mjs"),
                Path.Combine(exeDir, "engine", "src", "server.mjs")
            };
            string serverScript = serverCandidates[0];
            foreach (string sc in serverCandidates)
            {
                if (File.Exists(sc)) { serverScript = sc; break; }
            }

            string nodeExe = FindNodeExe(exeDir);

            // Self-check CLI mode (--check) for automated CI verification without popping UI
            foreach (string a in args)
            {
                if (a == "--check")
                {
                    Console.WriteLine("LAUNCHER_OK node=" + (nodeExe ?? "MISSING") + " server=" + serverScript + " admin=" + IsAdministrator());
                    return (nodeExe != null && File.Exists(serverScript)) ? 0 : 2;
                }
            }

            if (!File.Exists(serverScript))
            {
                MessageBox.Show(
                    "未找到恢复引擎脚本：\n" + serverScript,
                    "NTFS 数据恢复工作台",
                    MessageBoxButtons.OK,
                    MessageBoxIcon.Error
                );
                return 1;
            }

            if (nodeExe == null)
            {
                MessageBox.Show(
                    "未检测到 Node.js (>= 18) 运行时，请安装 Node.js 或设置 NODE_EXE 环境变量。",
                    "NTFS 数据恢复工作台",
                    MessageBoxButtons.OK,
                    MessageBoxIcon.Error
                );
                return 1;
            }

            // Auto-elevate to Administrator via UAC so raw volumes (\\.\C:) open without EACCES
            bool noElevate = false;
            foreach (string a in args) if (a == "--no-elevate") noElevate = true;

            if (!IsAdministrator() && !noElevate)
            {
                try
                {
                    ProcessStartInfo elevatePsi = new ProcessStartInfo
                    {
                        FileName = Application.ExecutablePath,
                        Arguments = string.Join(" ", args),
                        UseShellExecute = true,
                        Verb = "runas",
                        WorkingDirectory = exeDir
                    };
                    Process.Start(elevatePsi);
                    return 0;
                }
                catch
                {
                    // User canceled UAC prompt
                    return 0;
                }
            }

            // Launch hidden Node.js Workbench Server (which opens dedicated Edge --app window & auto-exits when window closes)
            string extraArgs = args.Length > 0 ? (" " + string.Join(" ", args)) : "";
            ProcessStartInfo psi = new ProcessStartInfo
            {
                FileName = nodeExe,
                Arguments = "\"" + serverScript + "\" --app-window --exit-on-close" + extraArgs,
                WorkingDirectory = Path.GetDirectoryName(Path.GetDirectoryName(serverScript)),
                UseShellExecute = false,
                CreateNoWindow = true,
                WindowStyle = ProcessWindowStyle.Hidden
            };

            Process.Start(psi);
            return 0;
        }
    }
}
