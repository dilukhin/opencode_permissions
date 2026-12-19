#if DISPOSABLE_PROFILE
// Только для одноразовой виртуальной машины GitHub. Локальный комплект этот файл не включает.
// Профиль создаётся штатным API без входа пользователя и без старта службы.
using System;
using System.IO;
using System.Runtime.InteropServices;
using System.Security.Principal;
using System.Text;
using System.Threading;

static class DeferredFixture
{
    static int Main(string[] args) { return RelayMeasure.Exercise(args); }
}

sealed partial class RelayMeasure
{
    [DllImport("userenv", CharSet=CharSet.Unicode, ExactSpelling=true)]
    static extern int CreateProfile(string sid, string name, StringBuilder path, uint length);

    static string Spent { get { return Path.Combine(Root, "spent.dat"); } }
    static readonly string Users = Path.Combine(Path.GetPathRoot(Environment.SystemDirectory), "Users");

    static void CheckRoot()
    {
        Check(Environment.GetEnvironmentVariable("GITHUB_ACTIONS") == "true" &&
              Environment.GetEnvironmentVariable("RUNNER_ENVIRONMENT") == "github-hosted");
        Check(new WindowsPrincipal(WindowsIdentity.GetCurrent()).IsInRole(WindowsBuiltInRole.Administrator));
        Check(Environment.Is64BitProcess && System.Text.RegularExpressions.Regex.IsMatch(
              Label, @"\ARelayMeasure[0-9a-f]{24}\z"));
        Check(String.Equals(Path.GetDirectoryName(Root), Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles),
                            StringComparison.OrdinalIgnoreCase));
        Check((File.GetAttributes(Root) & FileAttributes.ReparsePoint) == 0);
        var acl = Directory.GetAccessControl(Root);
        Check(acl.AreAccessRulesProtected);
        foreach (System.Security.AccessControl.FileSystemAccessRule rule in
                 acl.GetAccessRules(true, true, typeof(SecurityIdentifier))) {
            var owner = (SecurityIdentifier)rule.IdentityReference;
            Check(owner.IsWellKnown(WellKnownSidType.BuiltinAdministratorsSid) ||
                  owner.IsWellKnown(WellKnownSidType.LocalSystemSid));
        }
    }

    // CreateProfile может выбрать Users вместо ServiceProfiles. Разрешены только два
    // канонических пути с точной случайной меткой, не переданные извне строки.
    static void SelectRoot(string sid)
    {
        using (var key = Microsoft.Win32.Registry.LocalMachine.OpenSubKey(Reg(sid))) {
            Check(key != null);
            var path = key.GetValue("ProfileImagePath") as string;
            if (String.Equals(path, Path.Combine(Users, Label), StringComparison.OrdinalIgnoreCase)) {
                if (Parent != Users) Check(Missing());
                Parent = Users;
                Profile = Path.Combine(Parent, Label);
            }
            Check(String.Equals(Profile, path, StringComparison.OrdinalIgnoreCase));
        }
    }

    static void PrepareFixture(IntPtr manager)
    {
        stage = 1;
        Check(!File.Exists(Record) && !File.Exists(Spent) && Gone(manager));
        var service = CreateService(manager, Label, Label, 0x10004, 16, 4, 1, "\"" + Image + "\"",
                                    null, IntPtr.Zero, null, Account, null);
        Native(service != IntPtr.Zero);
        try {
            stage = 2;
            string sid = Sid().Value;
            Check(sid.StartsWith("S-1-5-80-", StringComparison.Ordinal) && Absent(sid));
            Check((File.GetAttributes(Users) & FileAttributes.ReparsePoint) == 0);
            try { File.GetAttributes(Path.Combine(Users, Label)); throw new InvalidOperationException(); }
            catch (FileNotFoundException) {}
            catch (DirectoryNotFoundException) {}
            stage = 3;
            // CreateProfile отклоняет буфер больше MAX_PATH на Windows Server 2022.
            var path = new StringBuilder(260);
            int hr = CreateProfile(sid, Label, path, (uint)path.Capacity);
            if (hr != 0) { Emit("create_hr", hr); throw new InvalidOperationException(); }
            stage = 4;
            SelectRoot(sid);
            Check(String.Equals(path.ToString(), Profile, StringComparison.OrdinalIgnoreCase));
            Check(Unloaded(sid));
            Capture(sid);
            Check(!Gone(manager));
            Emit("created_unloaded", 1);
        } finally {
            // Удаление запрашиваем один раз. Внешний дескриптор может задержать исчезновение записи.
            stage = 41;
            try { Native(DeleteService(service)); }
            finally { CloseServiceHandle(service); }
            stage = 42;
            for (int i = 0; i < 150; ++i) {
                var current = OpenService(manager, Label, 4);
                if (current != IntPtr.Zero) CloseServiceHandle(current);
                else {
                    int error = Marshal.GetLastWin32Error();
                    if (error == 1060) break;
                    if (error != 1072) throw new System.ComponentModel.Win32Exception(error);
                }
                Thread.Sleep(100);
            }
            stage = 43;
            Check(Gone(manager));
            Emit("fixture_service_removed", 1);
        }
    }

    static string BoundSid(string record)
    {
        var fields = record.Split('|');
        Check(fields.Length == 6 && fields[0] == "1" && fields[1] == Label);
        Check(System.Text.RegularExpressions.Regex.IsMatch(fields[2], @"\AS-1-5-80(-[0-9]{1,10}){5}\z"));
        Check(new SecurityIdentifier(fields[2]).Value == fields[2]);
        return fields[2];
    }

    static bool Ready(IntPtr manager, string sid, string record)
    {
        return Gone(manager) && Unloaded(sid) && Matches(sid) && Identity(sid) == record;
    }

    static void ResumeFixture(IntPtr manager)
    {
        stage = 5;
        Check(!File.Exists(Spent));
        string record = ReadRecord(), sid = BoundSid(record);
        SelectRoot(sid);
        Check(!Ready(manager, sid, record + "0"));
        Emit("mismatch_refused", 1);
        Check(Ready(manager, sid, record) && ReadRecord() == record);
        // Переименование без замены. При потере результата возможна только сверка.
        stage = 6;
        File.Move(Record, Spent);
        Check(File.ReadAllText(Spent) == record && Ready(manager, sid, record));
        stage = 7;
        Native(DeleteProfile(sid, Profile, null));
        for (int i = 0; i < 50 && !Absent(sid); ++i) Thread.Sleep(100);
        Check(Absent(sid) && Gone(manager));
        Emit("verified_removed", 1);
    }

    internal static int Exercise(string[] args)
    {
        try {
            CheckRoot();
            Check(args.Length == 1);
            IntPtr manager = OpenSCManager(null, null, args[0] == "prepare" ? 3 : 1);
            Native(manager != IntPtr.Zero);
            try {
                if (args[0] == "prepare") PrepareFixture(manager);
                else if (args[0] == "resume") {
                    if (File.Exists(Spent) && !File.Exists(Record)) return 23;
                    ResumeFixture(manager);
                }
                else if (args[0] == "verify") {
                    stage = 8;
                    Check(!File.Exists(Record) && File.Exists(Spent));
                    string sid = BoundSid(File.ReadAllText(Spent));
                    Check(Gone(manager) && Absent(sid));
                    Parent = Users;
                    Profile = Path.Combine(Parent, Label);
                    Check(Absent(sid));
                    Emit("absence_rechecked", 1);
                } else return 21;
                return 0;
            } finally { CloseServiceHandle(manager); }
        } catch (Exception e) {
            Emit("fixture_stage", stage);
            Emit("fixture_error", e is System.ComponentModel.Win32Exception ?
                 ((System.ComponentModel.Win32Exception)e).NativeErrorCode : e.HResult);
            return 22;
        }
    }
}
#endif
