using System;
using System.IO;
using System.Text;
using System.Diagnostics;
using System.Reflection;
using System.Security.Cryptography;

class LmdxLauncher
{
    const int ConfigDataSize = 65536;
    const int ConfigTotalSize = 12 + ConfigDataSize;
    const string ConfigMagic = "LMDXCFG2";

    static int Main(string[] args)
    {
        try
        {
            string self = Process.GetCurrentProcess().MainModule.FileName;
            string config = ReadConfig(self);
            if (config == null)
            {
                Console.WriteLine("错误：程序配置区损坏，请重新生成。");
                Pause();
                return 2;
            }
            string runtime = EnsureRuntime();
            var psi = new ProcessStartInfo();
            psi.FileName = runtime;
            psi.Arguments = QuoteArgs(args);
            psi.UseShellExecute = false;
            psi.EnvironmentVariables["LMDX_RUNTIME_CONFIG_B64"] = Convert.ToBase64String(Encoding.UTF8.GetBytes(config));
            psi.EnvironmentVariables["LMDX_PROGRAM_DIR"] = Path.GetDirectoryName(self);
            psi.EnvironmentVariables["LMDX_PROGRAM_FILE"] = self;
            Process proc = Process.Start(psi);
            if (proc == null)
            {
                Console.WriteLine("错误：无法启动运行时。");
                Pause();
                return 1;
            }
            proc.WaitForExit();
            int code = proc.ExitCode;
            Pause();
            return code;
        }
        catch (Exception ex)
        {
            Console.WriteLine("启动失败：" + ex.Message);
            Pause();
            return 1;
        }
    }

    static void Pause()
    {
        if (Environment.GetEnvironmentVariable("LMDX_NO_PAUSE") != null) return;
        try
        {
            Console.WriteLine();
            Console.Write("按回车键退出...");
            Console.ReadLine();
        }
        catch
        {
        }
    }

    static string ReadConfig(string self)
    {
        using (var fs = new FileStream(self, FileMode.Open, FileAccess.Read, FileShare.ReadWrite))
        {
            if (fs.Length < ConfigTotalSize) return null;
            fs.Seek(-ConfigTotalSize, SeekOrigin.End);
            byte[] header = new byte[12];
            if (fs.Read(header, 0, 12) != 12) return null;
            string magic = Encoding.ASCII.GetString(header, 0, 8);
            if (magic != ConfigMagic) return null;
            int len = BitConverter.ToInt32(header, 8);
            if (len <= 0 || len > ConfigDataSize) return null;
            byte[] data = new byte[len];
            if (fs.Read(data, 0, len) != len) return null;
            return Encoding.UTF8.GetString(data);
        }
    }

    static string EnsureRuntime()
    {
        byte[] runtimeBytes;
        var asm = Assembly.GetExecutingAssembly();
        using (Stream s = asm.GetManifestResourceStream("LMDX_RUNTIME"))
        {
            if (s == null) throw new Exception("缺少运行时资源");
            using (var ms = new MemoryStream())
            {
                s.CopyTo(ms);
                runtimeBytes = ms.ToArray();
            }
        }
        string hash;
        using (var sha = SHA256.Create())
        {
            byte[] digest = sha.ComputeHash(runtimeBytes);
            var sb = new StringBuilder();
            for (int i = 0; i < 8; i++) sb.Append(digest[i].ToString("x2"));
            hash = sb.ToString();
        }
        string baseDir = Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
            "LMDX", "runtime");
        Directory.CreateDirectory(baseDir);
        string target = Path.Combine(baseDir, "lmdx_runtime_" + hash + ".exe");
        if (File.Exists(target))
        {
            var fi = new FileInfo(target);
            if (fi.Length == runtimeBytes.Length) return target;
        }
        string tmp = target + "." + Process.GetCurrentProcess().Id + ".tmp";
        File.WriteAllBytes(tmp, runtimeBytes);
        try
        {
            if (File.Exists(target)) File.Delete(target);
            File.Move(tmp, target);
        }
        catch
        {
            try { File.Delete(tmp); } catch { }
            return target;
        }
        return target;
    }

    static string QuoteArgs(string[] args)
    {
        if (args == null || args.Length == 0) return "";
        var sb = new StringBuilder();
        for (int i = 0; i < args.Length; i++)
        {
            if (i > 0) sb.Append(' ');
            string a = args[i] ?? "";
            if (a.Length == 0) { sb.Append("\"\""); continue; }
            bool need = a.IndexOfAny(new char[] { ' ', '\t', '\n', '\v', '"' }) >= 0;
            if (!need) { sb.Append(a); continue; }
            sb.Append('"');
            int backslashes = 0;
            foreach (char c in a)
            {
                if (c == '\\') { backslashes++; continue; }
                if (c == '"')
                {
                    sb.Append('\\', backslashes * 2 + 1);
                    sb.Append('"');
                    backslashes = 0;
                    continue;
                }
                if (backslashes > 0) { sb.Append('\\', backslashes); backslashes = 0; }
                sb.Append(c);
            }
            if (backslashes > 0) sb.Append('\\', backslashes * 2);
            sb.Append('"');
        }
        return sb.ToString();
    }
}
