// Измерение только собственной временной службы. Сетевых команд и рабочего исполнителя нет.
using System;
using System.IO;
using System.Diagnostics;
using System.Threading;
using System.ServiceProcess;
using System.Security.Principal;
using System.Security.AccessControl;
using System.ComponentModel;
using System.Runtime.InteropServices;
using Microsoft.Win32;

sealed partial class RelayMeasure : ServiceBase
{
    static readonly string Image = typeof(RelayMeasure).Assembly.Location;
    static readonly string Root = Path.GetDirectoryName(Image);
#if RELAY_CYCLE
    static string Label = Path.GetFileName(Root);
#else
    static readonly string Label = Path.GetFileName(Root);
#endif
    static readonly string Account = @"NT SERVICE\" + Label;
    static readonly string Private = Path.Combine(Root, "owner.dat");
    static SecurityIdentifier Sid() { return (SecurityIdentifier)new NTAccount(Account).Translate(typeof(SecurityIdentifier)); }
    static void Check(bool valid) { if (!valid) throw new InvalidOperationException(); }
    static void Native(bool valid) { if (!valid) throw new Win32Exception(Marshal.GetLastWin32Error()); }
    static void Emit(string key, long val) { Console.WriteLine(key + "=" + val.ToString(System.Globalization.CultureInfo.InvariantCulture)); }
    static int stage;
    static int Main(string[] args)
    {
        if (!System.Text.RegularExpressions.Regex.IsMatch(Label, @"\ARelayMeasure[0-9a-f]{24}\z") ||
            !String.Equals(Path.GetDirectoryName(Root), Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles),
                           StringComparison.OrdinalIgnoreCase) || !Environment.Is64BitProcess) return 11;
        if (args.Length == 0) {
            ServiceBase.Run(new RelayMeasure { ServiceName = Label, AutoLog = false });
            return 0;
        }
        if (args.Length != 1) return 12;
        if (args[0] == "child") {
            try { Verify(); return 0; } catch { return 13; }
        }
        if (args[0] != "measure" && args[0] != "short" && args[0] != "fault" && args[0] != "inspect") return 14;
        try {
            Check(new WindowsPrincipal(WindowsIdentity.GetCurrent()).IsInRole(WindowsBuiltInRole.Administrator));
            Check(Process.GetCurrentProcess().SessionId != 0 || args[0] != "measure");
            if (args[0] == "inspect") return InspectRecord();
            stage = 10;
            long template = TemplateBytes();
            Emit("template_bytes", template);
            if (args[0] == "measure" && (template < 0 || template > 100L * 1024 * 1024)) return 16;
            RunTrial(args[0]);
            return 0;
        } catch (Exception ex) {
            Emit("stage", stage);
            Emit("error", ex is Win32Exception ? ((Win32Exception)ex).NativeErrorCode : ex.HResult);
            return 15;
        }
    }

    [StructLayout(LayoutKind.Sequential)]
    struct Mandatory { public IntPtr Sid; public uint Attributes; }
    [DllImport("advapi32", SetLastError=true)]
    static extern bool SetTokenInformation(IntPtr token, int kind, ref Mandatory label, int size);
    [DllImport("advapi32", SetLastError=true)]
    static extern bool GetTokenInformation(IntPtr token, int kind, IntPtr info, int size, out int used);
    [DllImport("advapi32", SetLastError=true)]
    static extern bool OpenProcessToken(IntPtr process, int access, out IntPtr token);
    [DllImport("kernel32")] static extern bool CloseHandle(IntPtr handle);

    static void Lower()
    {
        var medium = new SecurityIdentifier("S-1-16-8192");
        var data = new byte[medium.BinaryLength];
        medium.GetBinaryForm(data, 0);
        IntPtr token;
        Native(OpenProcessToken(Process.GetCurrentProcess().Handle, 0x80, out token));
        var pin = GCHandle.Alloc(data, GCHandleType.Pinned);
        try {
            var label = new Mandatory { Sid = pin.AddrOfPinnedObject(), Attributes = 0x20 };
            Native(SetTokenInformation(token, 25, ref label, Marshal.SizeOf(label) + data.Length));
        } finally { pin.Free(); CloseHandle(token); }
    }

    static void Verify()
    {
        using (var id = WindowsIdentity.GetCurrent()) {
            Check(id.User.Equals(Sid()) && !id.IsSystem && Process.GetCurrentProcess().SessionId == 0);
            Check(!new WindowsPrincipal(id).IsInRole(WindowsBuiltInRole.Administrator));
            var buffer = Marshal.AllocHGlobal(256);
            try {
                int used;
                Native(GetTokenInformation(id.Token, 25, buffer, 256, out used));
                Check(new SecurityIdentifier(Marshal.ReadIntPtr(buffer)).Value == "S-1-16-8192");
                Native(GetTokenInformation(id.Token, 20, buffer, 4, out used));
                Check(Marshal.ReadInt32(buffer) == 0);
            } finally { Marshal.FreeHGlobal(buffer); }
        }
        // Если запись уже существует, служба и потомок не должны иметь к ней доступа.
        if (File.Exists(Record)) {
            Denied(Record, FileAccess.Read);
            Denied(Record, FileAccess.Write);
        }
        Denied(Private, FileAccess.Read);
        Denied(Private, FileAccess.Write);
        Denied(Path.Combine(Root, "code.dat"), FileAccess.Write);
        Check(File.ReadAllText(Path.Combine(Root, "code.dat")) == "noop");
    }

    static void Denied(string file, FileAccess access)
    {
        try { using (File.Open(file, FileMode.Open, access, FileShare.ReadWrite)) { } }
        catch (UnauthorizedAccessException) { return; }
        throw new InvalidOperationException();
    }

    System.Threading.Timer limit;
    protected override void OnStart(string[] args)
    {
        Check(args.Length == 0);
        Lower();
        Verify();
        var start = new ProcessStartInfo(Image, "child") {
            UseShellExecute = false, CreateNoWindow = true, WorkingDirectory = Root
        };
        start.EnvironmentVariables.Clear();
        start.EnvironmentVariables["SystemRoot"] = Path.GetDirectoryName(Environment.SystemDirectory);
        using (var child = Process.Start(start))
            Check(child.WaitForExit(10000) && child.ExitCode == 0);
        // Страховка при потере контроллера. Служба не принимает задания.
        limit = new System.Threading.Timer(delegate { Stop(); }, null, 720000, Timeout.Infinite);
    }
    protected override void OnStop() { if (limit != null) limit.Dispose(); }

    [DllImport("advapi32", CharSet=CharSet.Unicode, SetLastError=true)]
    static extern IntPtr OpenSCManager(string host, string db, int access);
    [DllImport("advapi32", CharSet=CharSet.Unicode, SetLastError=true)]
    static extern IntPtr CreateService(IntPtr scm, string name, string title, int access, int type, int start,
        int error, string path, string group, IntPtr tag, string deps, string user, string password);
    [DllImport("advapi32", CharSet=CharSet.Unicode, SetLastError=true)]
    static extern IntPtr OpenService(IntPtr scm, string name, int access);
    [DllImport("advapi32", CharSet=CharSet.Unicode, SetLastError=true)]
    static extern bool ChangeServiceConfig2(IntPtr svc, int kind, ref IntPtr value);
    [DllImport("advapi32", SetLastError=true)] static extern bool DeleteService(IntPtr service);
    [DllImport("advapi32")] static extern bool CloseServiceHandle(IntPtr service);
    [DllImport("advapi32", SetLastError=true)]
    static extern bool QueryServiceStatusEx(IntPtr svc, int kind, [Out] int[] data, int length, out int used);
    [DllImport("advapi32", SetLastError=true)]
    static extern bool ControlService(IntPtr svc, int command, [Out] int[] status);
    [DllImport("advapi32", CharSet=CharSet.Unicode, SetLastError=true)]
    static extern bool StartService(IntPtr svc, int argc, IntPtr args);

    static int State(IntPtr service, out int pid)
    {
        int used;
        int[] data = new int[9];
        Native(QueryServiceStatusEx(service, 0, data, 36, out used));
        pid = data[7];
        return data[1];
    }
    static int AwaitState(IntPtr service, bool stop)
    {
        var watch = Stopwatch.StartNew();
        bool sent = false;
        while (watch.ElapsedMilliseconds < 25000) {
            int pid;
            int state = State(service, out pid);
            if (state == 1) { Check(stop); return 0; }
            if (state == 4) {
                if (!stop) { Check(pid > 0); return pid; }
                if (!sent) { Native(ControlService(service, 1, new int[7])); sent = true; }
            }
            Thread.Sleep(100);
        }
        throw new System.TimeoutException();
    }
    static bool Gone(IntPtr manager)
    {
        for (int n = 0; n < 100; ++n) {
            IntPtr service = OpenService(manager, Label, 4);
            if (service != IntPtr.Zero) { CloseServiceHandle(service); return false; }
            int error = Marshal.GetLastWin32Error();
            if (error == 1060) return true;
            if (error != 1072) return false;
            Thread.Sleep(100);
        }
        return false;
    }

    [DllImport("kernel32", SetLastError=true)]
    static extern bool K32QueryWorkingSet(IntPtr process, [Out] ulong[] info, int size);
    static long Resident(Process process)
    {
        var data = new ulong[131073];
        if (!K32QueryWorkingSet(process.Handle, data, data.Length * 8) || data[0] == 0 ||
            data[0] >= (ulong)data.Length) return -1;
        long count = 0;
        for (int i = 1; i <= (int)data[0]; i++) if ((data[i] & 256) == 0) count++;
        return count == 0 ? -1 : count * Environment.SystemPageSize;
    }

#if DISPOSABLE_PROFILE
    static string Parent = Path.Combine(Path.GetDirectoryName(Environment.SystemDirectory), "ServiceProfiles");
    static string Profile = Path.Combine(Parent, Label);
#else
    static readonly string Parent = Path.Combine(Path.GetDirectoryName(Environment.SystemDirectory), "ServiceProfiles");
#if RELAY_CYCLE
    static string Profile = Path.Combine(Parent, Label);
#else
    static readonly string Profile = Path.Combine(Parent, Label);
#endif
#endif
    static string Reg(string sid) { return @"SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList\" + sid; }

    [DllImport("kernel32", CharSet=CharSet.Unicode, SetLastError=true)]
    static extern uint GetCompressedFileSize(string path, out uint high);
    [DllImport("userenv", CharSet=CharSet.Unicode, SetLastError=true)]
    static extern bool DeleteProfile(string sid, string path, string computer);

    static bool Missing()
    {
        Check((File.GetAttributes(Parent) & FileAttributes.ReparsePoint) == 0);
        try { File.GetAttributes(Profile); return false; }
        catch (FileNotFoundException) { return true; }
        catch (DirectoryNotFoundException) { return true; }
    }

    static bool Unloaded(string sid)
    {
        using (var user = Registry.Users.OpenSubKey(sid))
        using (var classes = Registry.Users.OpenSubKey(sid + "_Classes"))
            return user == null && classes == null;
    }

    static bool Absent(string sid)
    {
        using (var key = Registry.LocalMachine.OpenSubKey(Reg(sid)))
            return key == null && Missing() && Unloaded(sid);
    }

    static bool Matches(string sid)
    {
        if (Missing() || (File.GetAttributes(Profile) & (FileAttributes.Directory | FileAttributes.ReparsePoint))
                != FileAttributes.Directory) return false;
        using (var key = Registry.LocalMachine.OpenSubKey(Reg(sid))) {
            if (key == null) return false;
            var path = key.GetValue("ProfileImagePath") as string;
            return String.Equals(path, Profile, StringComparison.OrdinalIgnoreCase);
        }
    }

    static void Size(string path, int depth, ref int remaining, ref long total, ref long storage)
    {
        Check(depth <= 24 && --remaining >= 0);
        var attrs = File.GetAttributes(path);
        if ((attrs & FileAttributes.ReparsePoint) != 0) return;
        if ((attrs & FileAttributes.Directory) == 0) {
            total = checked(total + new FileInfo(path).Length);
            uint high;
            uint low = GetCompressedFileSize(path, out high);
            if (low == UInt32.MaxValue) storage = -1;
            else if (storage >= 0) storage = checked(storage + ((long)high << 32) + low);
            return;
        }
        foreach (var child in Directory.EnumerateFileSystemEntries(path))
            Size(child, depth + 1, ref remaining, ref total, ref storage);
    }

    [DllImport("userenv", CharSet=CharSet.Unicode, SetLastError=true)]
    static extern bool GetDefaultUserProfileDirectory(System.Text.StringBuilder path, ref int length);

    static long TemplateBytes()
    {
        int position = 1;
        try {
            int length = 32768;
            var buffer = new System.Text.StringBuilder(length);
            Native(GetDefaultUserProfileDirectory(buffer, ref length));
            position = 2;
            string source = buffer.ToString().TrimEnd(Path.DirectorySeparatorChar);
            string users = Path.Combine(Path.GetPathRoot(Environment.SystemDirectory), "Users");
            Check(String.Equals(source, Path.Combine(users, "Default"), StringComparison.OrdinalIgnoreCase));
            position = 3;
            foreach (string part in new string[] { users, source })
                Check((File.GetAttributes(part) & (FileAttributes.Directory | FileAttributes.ReparsePoint))
                      == FileAttributes.Directory);
            int remaining = 20000;
            long total = 0, storage = 0;
            position = 4;
            Size(source, 0, ref remaining, ref total, ref storage);
            return total;
        } catch (Exception ex) {
            Emit("template_step", position);
            Emit("template_error", ex is Win32Exception ? ((Win32Exception)ex).NativeErrorCode : ex.HResult);
            return -1;
        }
    }

    static void ProfileBytes(string sid, string tag)
    {
        long total = 0, storage = 0;
        try {
            if (!Absent(sid)) {
                Check(Matches(sid));
                int remaining = 20000;
                Size(Profile, 0, ref remaining, ref total, ref storage);
            }
        } catch { total = storage = -1; }
        Emit("profile_bytes_" + tag, total);
        Emit("profile_storage_" + tag, storage);
    }

    // Связываем первый запуск с конкретным каталогом. Путь берём только из Label.
    // Данные остаются внутри закрытого каталога контроллера до конца испытания.
    static readonly string Record = Path.Combine(Root, "profile.dat");
    static string original;

    [StructLayout(LayoutKind.Sequential)]
    struct FileInfoNative {
        public uint attributes;
        public System.Runtime.InteropServices.ComTypes.FILETIME created, accessed, written;
        public uint volume, sizeHi, sizeLo, links, indexHi, indexLo;
    }
    [DllImport("kernel32", CharSet=CharSet.Unicode, SetLastError=true)]
    static extern Microsoft.Win32.SafeHandles.SafeFileHandle CreateFile(
        string path, uint access, uint share, IntPtr security, uint disposition, uint flags, IntPtr template);
    [DllImport("kernel32", SetLastError=true)]
    static extern bool GetFileInformationByHandle(Microsoft.Win32.SafeHandles.SafeFileHandle file,
                                                  out FileInfoNative data);

    static string Identity(string sid)
    {
        Check(Matches(sid));
        // FILE_READ_ATTRIBUTES, OPEN_EXISTING, BACKUP_SEMANTICS | OPEN_REPARSE_POINT.
        using (var h = CreateFile(Profile, 0x80, 7, IntPtr.Zero, 3, 0x02200000, IntPtr.Zero)) {
            Native(!h.IsInvalid);
            FileInfoNative info;
            Native(GetFileInformationByHandle(h, out info));
            Check((info.attributes & 0x410) == 0x10 && (info.indexHi != 0 || info.indexLo != 0));
            return String.Format(System.Globalization.CultureInfo.InvariantCulture,
                "1|{0}|{1}|{2:X8}|{3:X8}{4:X8}|{5:X8}{6:X8}", Label, sid, info.volume,
                info.indexHi, info.indexLo, info.created.dwHighDateTime, info.created.dwLowDateTime);
        }
    }

    static void Capture(string sid)
    {
        Check(original == null);
        string value = Identity(sid);
        byte[] bytes = System.Text.Encoding.ASCII.GetBytes(value);
        using (var stream = new FileStream(Record, FileMode.CreateNew, FileAccess.Write, FileShare.None)) {
            stream.Write(bytes, 0, bytes.Length);
            stream.Flush(true);
        }
        Check(ReadRecord() == value && value == Identity(sid));
        original = value;
    }

    static string ReadRecord()
    {
        Check((File.GetAttributes(Root) & FileAttributes.ReparsePoint) == 0);
        var info = new FileInfo(Record);
        Check((info.Attributes & FileAttributes.ReparsePoint) == 0 && info.Length > 0 && info.Length <= 256);
        return File.ReadAllText(Record, System.Text.Encoding.ASCII);
    }

    // Повторная сверка в отдельном процессе. В этом режиме нет вызова DeleteProfile.
    static int InspectRecord()
    {
        string record = ReadRecord();
        string[] fields = record.Split('|');
        Check(fields.Length == 6 && fields[0] == "1" && fields[1] == Label);
        string sid = fields[2];
        Check(System.Text.RegularExpressions.Regex.IsMatch(sid, @"\AS-1-5-80(-[0-9]{1,10}){5}\z"));
        Check(new SecurityIdentifier(sid).Value == sid);
        var manager = OpenSCManager(null, null, 1);
        Native(manager != IntPtr.Zero);
        try {
            Check(Gone(manager));
            bool absent = Absent(sid);
            bool unloaded = Unloaded(sid);
            if (!absent) Check(Identity(sid) == record);
            Check(Gone(manager) && ReadRecord() == record && Absent(sid) == absent && Unloaded(sid) == unloaded);
            if (!absent) Check(Identity(sid) == record);
            Emit("record_state", absent ? 0 : unloaded ? 2 : 1);
            return 0;
        } finally { CloseServiceHandle(manager); }
    }

    static bool ReleaseProfile(IntPtr manager, string sid, int maxWait)
    {
        // Вызывается только после подтверждения удаления нашей службы и исходного отсутствия профиля.
        var waiting = Stopwatch.StartNew();
        while (!Unloaded(sid) && waiting.ElapsedMilliseconds < maxWait) Thread.Sleep(1000);
        Emit("unload_wait_ms", waiting.ElapsedMilliseconds);
        bool unloaded = Unloaded(sid);
        Emit("profile_unloaded", unloaded ? 1 : 0);
        if (!unloaded) return false;
        if (Absent(sid)) return true;
        if (!Unloaded(sid) || original == null || !Gone(manager)) return false;
        Check(original == ReadRecord() && Identity(sid) == original && Unloaded(sid) && Gone(manager));
        Emit("profile_matched", 1);
        if (!DeleteProfile(sid, Profile, null)) {
            Emit("profile_error", Marshal.GetLastWin32Error());
            return false;
        }
        Emit("profile_api_success", 1);
        for (int i = 0; i < 50; ++i) {
            if (Absent(sid)) return true;
            Thread.Sleep(100);
        }
        return false;
    }

    static void Measure(IntPtr service, string sid, string mode)
    {
        var snapshot = Stopwatch.StartNew();
        int cycles = mode == "cycle" ? 1 : 10;
        for (int i = 1; i <= cycles; ++i) {
            stage = 20 + i;
            var watch = Stopwatch.StartNew();
            Native(StartService(service, 0, IntPtr.Zero));
            int pid = AwaitState(service, false);
            long start = watch.ElapsedMilliseconds;
            using (var proc = Process.GetProcessById(pid)) {
                Check(String.Equals(proc.MainModule.FileName, Image, StringComparison.OrdinalIgnoreCase));
                int actual;
                Check(State(service, out actual) == 4 && actual == pid && !proc.HasExited);
                if (i == 1) Capture(sid);
                else Check(original == Identity(sid) && original == ReadRecord());
                if (mode == "fault") { stage = 90; throw new InvalidOperationException(); }
                Emit("start_ms_" + i, start);
                if (i == 10) {
                    Thread.Sleep(1500);
                    var cpu = proc.TotalProcessorTime;
                    watch.Restart();
                    Thread.Sleep(mode == "measure" ? 600010 : 3010);
                    Emit("idle_ms", watch.ElapsedMilliseconds);
                    proc.Refresh();
                    Emit("idle_cpu_100ns", (proc.TotalProcessorTime - cpu).Ticks);
                    Emit("resident_bytes", Resident(proc));
                    Emit("commit_bytes", proc.PrivateMemorySize64);
                    Emit("peak_working_set_bytes", proc.PeakWorkingSet64);
                    Check(!proc.HasExited && State(service, out actual) == 4 && actual == pid);
                }
                watch.Restart();
                AwaitState(service, true);
                Check(proc.WaitForExit(15000));
                Emit("stop_ms_" + i, watch.ElapsedMilliseconds);
            }
            if (i == 1 || i == 10) ProfileBytes(sid, i.ToString(System.Globalization.CultureInfo.InvariantCulture));
        }
        Check(File.ReadAllText(Private) == "fixture");
        Emit("cycles", cycles);
        Emit("total_ms", snapshot.ElapsedMilliseconds);
    }

    static void RunTrial(string mode)
    {
        stage = 1;
        var manager = OpenSCManager(null, null, 3);
        Native(manager != IntPtr.Zero);
        try {
            // Отдельная запись без автозапуска. Дескриптор остаётся у нас до удаления.
            stage = 2;
            IntPtr svc = CreateService(manager, Label, Label, 0x10036, 16, 3, 1,
                "\"" + Image + "\"", null, IntPtr.Zero, null, Account, null);
            Native(svc != IntPtr.Zero);
            string sid = null;
            bool stopped = false, deleted = false, fresh = false;
            try {
                Emit("created", 1);
                stage = 3;
                sid = Sid().Value;
                Check(sid.StartsWith("S-1-5-80-", StringComparison.Ordinal) && Absent(sid));
                fresh = true;
                var rights = Marshal.StringToHGlobalUni("SeChangeNotifyPrivilege\0\0");
                try { Native(ChangeServiceConfig2(svc, 6, ref rights)); }
                finally { Marshal.FreeHGlobal(rights); }
                stage = 4;
                var access = new FileSystemAccessRule(Sid(), FileSystemRights.ReadAndExecute, AccessControlType.Allow);
                var dir = Directory.GetAccessControl(Root);
                dir.AddAccessRule(access);
                Directory.SetAccessControl(Root, dir);
                File.WriteAllText(Private, "fixture");
                File.WriteAllText(Path.Combine(Root, "code.dat"), "noop");
                foreach (string file in new string[] { Image, Path.Combine(Root, "code.dat") }) {
                    var acl = File.GetAccessControl(file);
                    acl.AddAccessRule(access);
                    File.SetAccessControl(file, acl);
                }
                Emit("payload_bytes", new FileInfo(Image).Length + new FileInfo(Private).Length + 4);
                Measure(svc, sid, mode);
            } finally {
                try { AwaitState(svc, true); stopped = true; }
                finally {
                    try { deleted = DeleteService(svc); }
                    finally { CloseServiceHandle(svc); }
                    bool gone = deleted && Gone(manager);
                    Emit("stopped", stopped ? 1 : 0);
                    Emit("removed", gone ? 1 : 0);
                    if (fresh && stopped && gone && mode != "cycle") {
                        bool cleared = false;
                        try { cleared = ReleaseProfile(manager, sid, mode == "measure" ? 90000 : 10000); } catch (Exception e) { Emit("profile_exception", e.HResult); }
                        Emit("profile_clear", cleared ? 1 : 0);
                        ProfileBytes(sid, "after");
                    }
                    Check(stopped && gone);
                }
            }
        } finally { CloseServiceHandle(manager); }
    }
}
