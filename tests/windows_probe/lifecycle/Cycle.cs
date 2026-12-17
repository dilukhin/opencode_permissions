#if DISPOSABLE_PROFILE
// На стенде этот модуль передаётся компилятору отдельным файлом.
using System;
using System.IO;
using System.ComponentModel;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Threading;
#endif

// Единственный запуск от имени владельца. Второй этап не принимает путь, SID или имя цели.
sealed partial class RelayMeasure
{
    static string Pending { get { return Path.Combine(Environment.GetFolderPath(
        Environment.SpecialFolder.ProgramFiles), "RelayCycle-20261218-R1.pending"); } }
    static string Used { get { return Pending + ".used"; } }

    static long Boot()
    {
        long answer = 0;
        using (var query = new System.Management.ManagementObjectSearcher(
                    "SELECT LastBootUpTime FROM Win32_OperatingSystem"))
        using (var rows = query.Get()) {
            foreach (System.Management.ManagementObject row in rows) {
                Check(answer == 0);
                answer = System.Management.ManagementDateTimeConverter.ToDateTime(
                    (string)row["LastBootUpTime"]).ToUniversalTime().Ticks;
            }
        }
        Check(answer > 0 && answer < DateTime.UtcNow.Ticks);
        return answer;
    }

    static string OperatorSid()
    {
        using (var id = WindowsIdentity.GetCurrent()) {
            Check(new WindowsPrincipal(id).IsInRole(WindowsBuiltInRole.Administrator));
            return id.User.Value;
        }
    }

    static FileStream Claim()
    {
        Check(!File.Exists(Used) && !Directory.Exists(Used));
        var acl = new FileSecurity();
        acl.SetSecurityDescriptorSddlForm("O:BAD:P(A;;FA;;;BA)(A;;FA;;;SY)");
        return new FileStream(Pending, FileMode.CreateNew, FileSystemRights.Write,
            FileShare.None, 4096, FileOptions.WriteThrough, acl);
    }

    static string ReadClaim(string path)
    {
        var info = new FileInfo(path);
        Check((info.Attributes & FileAttributes.ReparsePoint) == 0 && info.Length > 0 && info.Length <= 512);
        var acl = File.GetAccessControl(path);
        Check(acl.AreAccessRulesProtected && ((SecurityIdentifier)acl.GetOwner(typeof(SecurityIdentifier)))
              .IsWellKnown(WellKnownSidType.BuiltinAdministratorsSid));
        foreach (FileSystemAccessRule rule in acl.GetAccessRules(true, true, typeof(SecurityIdentifier))) {
            var id = (SecurityIdentifier)rule.IdentityReference;
            Check(id.IsWellKnown(WellKnownSidType.BuiltinAdministratorsSid) ||
                  id.IsWellKnown(WellKnownSidType.LocalSystemSid));
        }
        using (var f = File.Open(path, FileMode.Open, FileAccess.Read, FileShare.Read)) {
            FileInfoNative meta;
            Native(GetFileInformationByHandle(f.SafeFileHandle, out meta));
            Check(meta.links == 1 && (meta.attributes & 0x410) == 0 && f.Length == info.Length);
            byte[] data = new byte[(int)f.Length];
            Check(f.Read(data, 0, data.Length) == data.Length);
            foreach (byte value in data) Check(value >= 32 && value <= 126);
            return System.Text.Encoding.ASCII.GetString(data);
        }
    }

    static void Seal(FileStream stream, string binding, long boot, long observed)
    {
        var bytes = System.Text.Encoding.ASCII.GetBytes(String.Format(
            System.Globalization.CultureInfo.InvariantCulture, "{0}|{1}|{2}|{3}", binding,
            OperatorSid(), boot, observed));
        stream.Write(bytes, 0, bytes.Length);
        stream.Flush(true);
    }

    static bool IsGone()
    {
        var db = OpenSCManager(null, null, 1);
        Native(db != IntPtr.Zero);
        try { return Gone(db); }
        finally { CloseServiceHandle(db); }
    }

    static void BeginCycle()
    {
        stage = 51;
        long boot = Boot();
        long bytes = TemplateBytes();
        Emit("template_bytes", bytes);
        Check(bytes >= 0 && bytes <= 100L * 1024 * 1024);
        Check(new DriveInfo(Path.GetPathRoot(Parent)).AvailableFreeSpace >= 2L * 1024 * 1024 * 1024);
        stage = 52;
        Check(IsGone());
        using (var output = Claim()) {
            RunTrial("cycle");
            stage = 53;
            Check(original != null && original == ReadRecord() && IsGone());
            string sid = original.Split('|')[2];
            Check(Identity(sid) == original);
            Seal(output, original, boot, DateTime.UtcNow.Ticks);
        }
        Check(ReadClaim(Pending).StartsWith(original + "|", StringComparison.Ordinal));
        Emit("journal", 1);
    }

    static string Restore(string record, bool after)
    {
        string[] fields = record.Split('|');
        Check(fields.Length == 9 && fields[0] == "1" && fields[6] == OperatorSid());
        Check(System.Text.RegularExpressions.Regex.IsMatch(fields[1], @"\ARelayMeasure[0-9a-f]{24}\z"));
        string sid = fields[2];
        Check(System.Text.RegularExpressions.Regex.IsMatch(sid, @"\AS-1-5-80(-[0-9]{1,10}){5}\z"));
        Check(new SecurityIdentifier(sid).Value == sid);
        long oldBoot = Int64.Parse(fields[7], System.Globalization.CultureInfo.InvariantCulture);
        long observed = Int64.Parse(fields[8], System.Globalization.CultureInfo.InvariantCulture);
        Check(oldBoot > 0 && observed > oldBoot && observed < DateTime.UtcNow.Ticks);
        if (after) {
            stage = 62;
            Check(Boot() > observed);
            Emit("reboot", 1);
        }
        Label = fields[1];
        Profile = Path.Combine(Parent, Label);
        return sid;
    }

    static void Confirm(string sid)
    {
        Check(IsGone() && Absent(sid));
        Thread.Sleep(200);
        Check(IsGone() && Absent(sid));
    }

    static void FinishCycle()
    {
        stage = 61;
        Check(!File.Exists(Used));
        string record = ReadClaim(Pending);
        string sid = Restore(record, true);
        stage = 63;
        Check(IsGone() && Unloaded(sid));
        Emit("unloaded", 1);
        bool absent = Absent(sid);
        string binding = String.Join("|", record.Split('|'), 0, 6);
        if (!absent) Check(Identity(sid) == binding);
        Check(ReadClaim(Pending) == record && IsGone() && Unloaded(sid));
        stage = 64;
        File.Move(Pending, Used);
        Check(ReadClaim(Used) == record && IsGone() && Unloaded(sid));
        if (!absent) {
            stage = 65;
            Check(Identity(sid) == binding && Unloaded(sid) && IsGone());
            Emit("matched", 1);
            Native(DeleteProfile(sid, Profile, null));
            for (int i = 0; i < 50 && !Absent(sid); ++i) Thread.Sleep(100);
        }
        Emit("deleted", absent ? 0 : 1);
        stage = 66;
        Confirm(sid);
        Emit("absent", 1);
    }

    static void VerifyCycle()
    {
        stage = 67;
        Check(!File.Exists(Pending));
        string sid = Restore(ReadClaim(Used), false);
        Confirm(sid);
        File.Delete(Used);
        try { File.GetAttributes(Used); throw new InvalidOperationException(); }
        catch (FileNotFoundException) {}
        Emit("verified", 1);
    }

    internal static int Cycle(string[] args)
    {
        if (args.Length == 0 || (args.Length == 1 && args[0] == "child")) return Main(args);
        try {
            stage = 50;
            Check(args.Length == 1 && Environment.Is64BitProcess);
            Check(System.Text.RegularExpressions.Regex.IsMatch(Label, @"\ARelayMeasure[0-9a-f]{24}\z"));
            Check(String.Equals(Path.GetDirectoryName(Root), Environment.GetFolderPath(
                Environment.SpecialFolder.ProgramFiles), StringComparison.OrdinalIgnoreCase));
            Check((File.GetAttributes(Root) & FileAttributes.ReparsePoint) == 0);
            OperatorSid();
            if (args[0] == "begin") BeginCycle();
            else if (args[0] == "finish") FinishCycle();
            else if (args[0] == "verify") VerifyCycle();
            else return 14;
            return 0;
        } catch (Exception ex) {
            Emit("stage", stage);
            Emit("error", ex is Win32Exception ? ((Win32Exception)ex).NativeErrorCode : ex.HResult);
            return 15;
        }
    }
}

static class CycleGate
{
    static int Main(string[] args) { return RelayMeasure.Cycle(args); }
}
