// Одноразовая Windows в GitHub Actions. Только фиксированный опыт, без приёма команд.
using System;
using System.Diagnostics;
using System.IO;
using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;
using System.Security.Principal;
using System.ServiceProcess;
using System.Text;

sealed class ParallelTrial : ServiceBase
{
    static readonly string Image = typeof(ParallelTrial).Assembly.Location;
    static readonly string Root = Path.GetDirectoryName(Image);
    static readonly string Name = Path.GetFileNameWithoutExtension(Image);


    static int Main()
    {
        if (!System.Text.RegularExpressions.Regex.IsMatch(Name, "^PairTest[0-9a-f]{24}$"))
            return 1;
        ServiceBase.Run(new ParallelTrial { ServiceName = Name, AutoLog = false });
        return 0;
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


#if DEDICATED || SHARED
    [DllImport("advapi32.dll", CharSet = CharSet.Unicode)]
    static extern bool ConvertStringSecurityDescriptorToSecurityDescriptor(
        string text, int revision, out IntPtr descriptor, IntPtr size);
    [DllImport("kernel32.dll")]
    static extern IntPtr LocalFree(IntPtr pointer);
    [DllImport("advapi32.dll")]
    static extern bool SetKernelObjectSecurity(IntPtr handle, int information, IntPtr descriptor);

    static void IsolateController()
    {
        // Отдельно исключаем неявное право владельца менять DACL.
        IntPtr descriptor;
        string acl = "D:P(D;;GA;;;RC)(D;;WDWO;;;OW)(A;;GA;;;SY)(A;;GA;;;BA)";
        if (!ConvertStringSecurityDescriptorToSecurityDescriptor(acl, 1, out descriptor, IntPtr.Zero))
            throw new InvalidOperationException();
        try
        {
            if (!SetKernelObjectSecurity(new IntPtr(-1), 4, descriptor))
                throw new InvalidOperationException();
        }
        finally { LocalFree(descriptor); }
    }
#endif

#if WITNESS
    static void CheckDenial(string file)
    {
        try
        {
            using (var stream = File.OpenRead(Path.Combine(Root, file))) {}
        }
        catch (UnauthorizedAccessException) { return; }
        throw new InvalidOperationException();
    }
#endif

    Process probe;
    protected override void OnStart(string[] args)
    {
        var sid = (SecurityIdentifier)new NTAccount("NT SERVICE", Name).Translate(typeof(SecurityIdentifier));
        using (var identity = WindowsIdentity.GetCurrent())
#if SHARED
        if (!identity.User.IsAccountSid() || !new WindowsPrincipal(identity).IsInRole(sid)
                || new WindowsPrincipal(identity).IsInRole(WindowsBuiltInRole.Administrator))
#else
        if (identity.User != sid)
#endif
            throw new InvalidOperationException();
        LowerIntegrity();
#if SHARED
        var proof = WindowsIdentity.GetCurrent().User.Value + "|" + sid.Value;
#endif
#if WITNESS
        if (File.ReadAllText(Path.Combine(Root, "witness.txt")) != "sample")
            throw new InvalidOperationException();
        CheckDenial(@"solo\common.txt");
        CheckDenial(@"one\data\secret");
        CheckDenial(@"control\events");
        File.WriteAllText(Path.Combine(Root, "witness.proof"), proof);
#else
#if SHARED
        File.WriteAllText(Path.Combine(Root, "control", "service.proof"), proof);
#endif
#if DEDICATED || SHARED
        var controller = Process.GetCurrentProcess().Id.ToString();
        IsolateController();
#endif
        var start = new ProcessStartInfo(File.ReadAllText(Path.Combine(Root, "python.txt")),
            "-I -B -S host.py") {
            UseShellExecute = false, CreateNoWindow = true, WorkingDirectory = Root
        };
        start.EnvironmentVariables.Clear();
        foreach (var k in new string[] {"SystemRoot","WINDIR","SYSTEMDRIVE","USERPROFILE","APPDATA",
                                      "LOCALAPPDATA","TEMP","TMP","PROGRAMDATA","ProgramFiles","ProgramFiles(x86)"})
        {
            var v = Environment.GetEnvironmentVariable(k);
            if (!String.IsNullOrEmpty(v)) start.EnvironmentVariables[k] = v;
        }
        start.EnvironmentVariables["PAIR_TEST"] = Name;
#if DEDICATED || SHARED
        start.EnvironmentVariables["PAIR_CONTROLLER"] = controller;
#endif
        probe = Process.Start(start);
#endif
    }

    protected override void OnStop()
    {
        if (probe != null && !probe.WaitForExit(3000)) probe.Kill();
    }
}
