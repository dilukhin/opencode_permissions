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


#if SCOPED
    // Одноразовая станция, принадлежащая только службе опыта. Любое совпадение имени — отказ.
    [StructLayout(LayoutKind.Sequential)]
    struct Attributes
    {
        public int Size;
        public IntPtr Descriptor;
        public int Inherit;
    }

    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    static extern bool ConvertStringSecurityDescriptorToSecurityDescriptor(
        string text, int revision, out IntPtr descriptor, IntPtr size);
    [DllImport("kernel32.dll")]
    static extern IntPtr LocalFree(IntPtr pointer);
    [DllImport("user32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    static extern IntPtr CreateWindowStation(string name, uint flags, uint access, ref Attributes attributes);
    [DllImport("user32.dll")]
    static extern bool CloseWindowStation(IntPtr station);

    IntPtr station;

    void PrepareStation(SecurityIdentifier sid)
    {
        var attrs = new Attributes { Size = Marshal.SizeOf(typeof(Attributes)) };
        var sddl = "D:P(A;;GA;;;SY)(A;;0xa0000008;;;" + sid.Value + ")S:(ML;;NW;;;ME)";
        if (!ConvertStringSecurityDescriptorToSecurityDescriptor(sddl, 1, out attrs.Descriptor, IntPtr.Zero))
            throw new InvalidOperationException();
        try
        {
            station = CreateWindowStation(Name, 1, 0xa0000008, ref attrs);
            if (station == IntPtr.Zero)
                throw new System.ComponentModel.Win32Exception(Marshal.GetLastWin32Error());
        }
        finally { LocalFree(attrs.Descriptor); }
    }
#endif

    Process probe;
    protected override void OnStart(string[] args)
    {
        var sid = (SecurityIdentifier)new NTAccount("NT SERVICE", Name).Translate(typeof(SecurityIdentifier));
        using (var identity = WindowsIdentity.GetCurrent())
#if SCOPED
        if (!identity.User.IsWellKnown(WellKnownSidType.LocalServiceSid) ||
            !new WindowsPrincipal(identity).IsInRole(sid))
#else
        if (identity.User != sid)
#endif
            throw new InvalidOperationException();
#if SCOPED
        try { PrepareStation(sid); }
        catch (System.ComponentModel.Win32Exception error)
        {
            File.WriteAllText(Path.Combine(Root, "control", "station-error"), error.NativeErrorCode.ToString());
            throw;
        }
#endif
        LowerIntegrity();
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
        probe = Process.Start(start);
    }

    protected override void OnStop()
    {
        if (probe != null && !probe.WaitForExit(3000)) probe.Kill();
#if SCOPED
        if (station != IntPtr.Zero) CloseWindowStation(station);
#endif
    }
}
