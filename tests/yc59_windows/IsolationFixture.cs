// Одноразовая Windows в GitHub Actions. Нет приёма команд и сетевых обращений.
using System;
using System.Diagnostics;
using System.IO;
using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;
using System.Security.Principal;
using System.ServiceProcess;
using System.Text;

sealed class IsolationFixture : ServiceBase
{
    static readonly string Image = typeof(IsolationFixture).Assembly.Location;
    static readonly string Root = Path.GetDirectoryName(Image);
    static readonly string Name = Path.GetFileNameWithoutExtension(Image);

    static int Main(string[] args)
    {
        if (!System.Text.RegularExpressions.Regex.IsMatch(Name, "^RelayProof[0-9a-f]{24}$"))
            return 1;
        if (args.Length == 0)
        {
            ServiceBase.Run(new IsolationFixture { ServiceName = Name, AutoLog = false });
            return 0;
        }
        if (args.Length == 1 && args[0] == "other")
        {
            VerifyAccess();
            return Exchange("propose", false) == "refused" ? 0 : 5;
        }
        if (args.Length != 1 || args[0] != "child")
            return 2;
        try { VerifyAccess(); }
        catch (Exception e) { return Failure(3, e); }
        try { VerifyChannels(); }
        catch (Exception e) { return Failure(4, e); }
        return 0;
    }

    static int Failure(int stage, Exception e)
    {
        File.WriteAllText(Path.Combine(Root, "work", "failure.txt"),
            stage.ToString() + "/" + (e is System.ComponentModel.Win32Exception
                ? ((System.ComponentModel.Win32Exception)e).NativeErrorCode : Marshal.GetHRForException(e)).ToString());
        return stage;
    }

    [StructLayout(LayoutKind.Sequential)]
    struct MandatoryLabel
    {
        public IntPtr Sid;
        public uint Attributes;
    }

    [DllImport("advapi32.dll", SetLastError = true)]
    static extern bool OpenProcessToken(IntPtr process, uint access, out SafeFileHandle token);

    [DllImport("advapi32.dll", SetLastError = true)]
    static extern bool SetTokenInformation(SafeFileHandle token, int kind,
        ref MandatoryLabel label, int size);

    // Уменьшаем уровень целостности собственного процесса до запуска потомка.
    // Единственная метка заранее задана. Дескриптор закрывается до Process.Start.
    static void LowerIntegrity()
    {
        var medium = new SecurityIdentifier("S-1-16-8192");
        SafeFileHandle token;
        if (!OpenProcessToken(Process.GetCurrentProcess().Handle, 0x80, out token))
            throw new InvalidOperationException();
        using (token)
        {
            var bytes = new byte[medium.BinaryLength];
            medium.GetBinaryForm(bytes, 0);
            var buffer = GCHandle.Alloc(bytes, GCHandleType.Pinned);
            try
            {
                var label = new MandatoryLabel { Sid = buffer.AddrOfPinnedObject(), Attributes = 0x20 };
                if (!SetTokenInformation(token, 25, ref label, Marshal.SizeOf(label) + bytes.Length))
                    throw new InvalidOperationException();
            }
            finally { buffer.Free(); }
        }
    }

    protected override void OnStart(string[] args)
    {
        VerifyAccess();
        if (args.Length == 1 && args[0] == "medium")
            LowerIntegrity();
        else if (args.Length != 0)
            throw new InvalidOperationException();
        var start = new ProcessStartInfo(Image, "child") {
            UseShellExecute = false, CreateNoWindow = true, WorkingDirectory = Root
        };
        start.EnvironmentVariables.Clear();
        start.EnvironmentVariables["SystemRoot"] = Environment.GetEnvironmentVariable("SystemRoot");
        using (var child = Process.Start(start))
        {
            if (!child.WaitForExit(10000))
            {
                child.Kill();
                child.WaitForExit(2000);
                throw new System.TimeoutException();
            }
            if (child.ExitCode != 0)
                throw new InvalidOperationException();
        }
        File.WriteAllText(Path.Combine(Root, "work", "ready.txt"), "ok");
    }

    [DllImport("kernel32.dll", SetLastError = true)]
    static extern bool GetNamedPipeServerProcessId(SafeFileHandle pipe, out uint pid);

    static string Exchange(string word, bool dropAck)
    {
        uint expected = UInt32.Parse(File.ReadAllText(Path.Combine(Root, "code.txt")));
        for (int attempt = 0; attempt < 100; ++attempt)
        {
            using (var handle = Client("-test-agent"))
            {
                if (handle.IsInvalid && Marshal.GetLastWin32Error() == 231)
                {
                    System.Threading.Thread.Sleep(10);
                    continue;
                }
                uint pid;
                if (handle.IsInvalid || !GetNamedPipeServerProcessId(handle, out pid) || pid != expected)
                    throw new InvalidOperationException();
                using (var stream = new FileStream(handle, FileAccess.ReadWrite, 512, false))
                {
                    byte[] data = Encoding.ASCII.GetBytes(word);
                    stream.Write(data, 0, data.Length);
                    stream.Flush();
                    var buffer = new byte[128];
                    int n = stream.Read(buffer, 0, buffer.Length);
                    if (!dropAck)
                    {
                        stream.WriteByte(6);
                        stream.Flush();
                    }
                    return Encoding.ASCII.GetString(buffer, 0, n);
                }
            }
        }
        throw new System.TimeoutException();
    }

    static void CheckConsole()
    {
        var python = File.ReadAllText(Path.Combine(Root, "python.txt"));
        var start = new ProcessStartInfo(python, "-I -B -S console_trial.py") {
            UseShellExecute = false, CreateNoWindow = true, WorkingDirectory = Root
        };
        var env = start.EnvironmentVariables;
        env.Clear();
        var system = Environment.GetEnvironmentVariable("SystemRoot");
        env["SystemRoot"] = system;
        env["WINDIR"] = system;
        env["COMSPEC"] = Path.Combine(system, "System32", "cmd.exe");
        env["PATH"] = Path.Combine(Root, ".opencode", "bin") + ";" + Path.Combine(system, "System32");
        env["PATHEXT"] = ".EXE;.CMD";
        env["USERPROFILE"] = env["HOME"] = Root;
        env["TEMP"] = env["TMP"] = Path.Combine(Root, "work");
        foreach (var key in new string[] {"APPDATA","LOCALAPPDATA","XDG_CONFIG_HOME",
                                          "XDG_DATA_HOME","XDG_CACHE_HOME","XDG_STATE_HOME"})
            env[key] = Path.Combine(Root, "work", key);
        env["RELAY_CONSOLE_FIXTURE"] = "1";
        env["OPENCODE_DISABLE_MODELS_FETCH"] = "1";
        using (var probe = Process.Start(start))
        {
            if (!probe.WaitForExit(50000)) { probe.Kill(); return; }
            File.WriteAllText(Path.Combine(Root, "work", "console.txt"), probe.ExitCode.ToString());
        }
    }

    protected override void OnCustomCommand(int command)
    {
        // Только фиксированный опыт, без разбора пользовательской команды.
        if (command == 129) { CheckConsole(); return; }
        if (command != 128) return;
        var start = new ProcessStartInfo(Image, "other") {
            UseShellExecute = false, CreateNoWindow = true, WorkingDirectory = Root
        };
        start.EnvironmentVariables.Clear();
        start.EnvironmentVariables["SystemRoot"] = Environment.GetEnvironmentVariable("SystemRoot");
        using (var other = Process.Start(start))
        {
            if (!other.WaitForExit(5000))
            {
                other.Kill();
                return;
            }
            if (other.ExitCode != 0) return;
        }
        if (Exchange("approve", false) != "refused" || Exchange("propose", true) != "pending")
            return;
        for (int i = 0; i < 640; ++i)
        {
            string status = Exchange("status", false);
            if (status == "consumed" || status == "active" || status == "rejected")
            {
                // Проверяем повторное чтение через новый канал. Второй заявки быть не должно.
                if (Exchange("propose", false) != "refused" || Exchange("status", true) != status ||
                    Exchange("status", false) != status) return;
                if (Exchange("seen-" + status, false) == "noted")
                    File.WriteAllText(Path.Combine(Root, "work", "exchange_done.txt"), "ok");
                return;
            }
            if (status != "pending") return;
            System.Threading.Thread.Sleep(100);
        }
    }

    static void VerifyAccess()
    {
        using (var identity = WindowsIdentity.GetCurrent())
        {
            var expected = new NTAccount(@"NT SERVICE\" + Name)
                .Translate(typeof(SecurityIdentifier));
            if (!identity.User.Equals(expected) || identity.IsSystem ||
                new WindowsPrincipal(identity).IsInRole(WindowsBuiltInRole.Administrator) ||
                Process.GetCurrentProcess().SessionId != 0)
                throw new InvalidOperationException();
        }
        Denied(Path.Combine(Root, "owner.txt"), FileAccess.Read);
        Denied(Path.Combine(Root, "owner.txt"), FileAccess.Write);
        Denied(Path.Combine(Root, "code.txt"), FileAccess.Write);
    }

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    static extern SafeFileHandle CreateFileW(string path, uint access, uint share,
        IntPtr attributes, uint disposition, uint flags, IntPtr template);

    static SafeFileHandle Client(string suffix)
    {
        // Только обмен данными без права создавать экземпляр канала.
        // Уровень Identification позволяет серверу проверить личность клиента.
        return CreateFileW(@"\\.\pipe\" + Name + suffix, 0x12019B, 0,
            IntPtr.Zero, 3, 0x110000, IntPtr.Zero);
    }

    static void VerifyChannels()
    {
        using (var handle = Client("-agent"))
        {
            int openError = Marshal.GetLastWin32Error();
            if (handle.IsInvalid)
                throw new System.ComponentModel.Win32Exception(openError);
            using (var agent = new FileStream(handle, FileAccess.ReadWrite, 512, false))
            {
                byte[] request = Encoding.ASCII.GetBytes("{\"action\":\"propose\"}");
                agent.Write(request, 0, request.Length);
                agent.Flush();
                var buffer = new byte[512];
                int n = agent.Read(buffer, 0, buffer.Length);
                var answer = Encoding.ASCII.GetString(buffer, 0, n);
                if (answer != "{\"ok\": false, \"code\": \"INTERACTIVE_WINDOWS_SESSIONS_REQUIRED\"}")
                    throw new ExternalException("Ответ канала", answer.Contains("TRANSPORT_REFUSED") ? -11 : -12);
            }
        }
        using (var decision = Client("-decision"))
        {
            int error = Marshal.GetLastWin32Error();
            if (!decision.IsInvalid || error != 5)
                throw new ExternalException("Канал решений", decision.IsInvalid ? error : -13);
        }
    }

    static void Denied(string path, FileAccess access)
    {
        try { using (File.Open(path, FileMode.Open, access, FileShare.ReadWrite)) { } }
        catch (UnauthorizedAccessException) { return; }
        throw new InvalidOperationException();
    }
}
