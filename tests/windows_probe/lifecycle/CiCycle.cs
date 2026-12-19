// Только для одноразового сервера сборки. Не поставляется и не компилируется в комплекте.
#if DISPOSABLE_PROFILE && RELAY_CYCLE
using System;
using System.IO;
using System.ComponentModel;

static class CiCycle {
    static int Main(string[] args) { return RelayMeasure.TryCycle(args); }
}

sealed partial class RelayMeasure
{
    internal static int TryCycle(string[] args)
    {
        try {
            CheckRoot();
            Check(args.Length == 1);
            string marker = Path.Combine(Root, "users.flag");
            if (args[0] == "seal") {
                var db = OpenSCManager(null, null, 3);
                Native(db != IntPtr.Zero);
                try { PrepareFixture(db); }
                finally { CloseServiceHandle(db); }
                if (Parent == Users) File.WriteAllText(marker, "fixture");
                long boot = Boot();
                using (var stream = Claim())
                    Seal(stream, ReadRecord(), boot - TimeSpan.TicksPerMinute * 2, boot - TimeSpan.TicksPerMinute);
                Emit("previous_boot_simulated", 1);
                return 0;
            }
            if (File.Exists(marker)) Parent = Users;
            if (args[0] != "finish" && args[0] != "verify") return 2;
            return Cycle(args);
        } catch (Exception ex) {
            Emit("test_stage", stage);
            Emit("test_error", ex is Win32Exception ? ((Win32Exception)ex).NativeErrorCode : ex.HResult);
            return 15;
        }
    }
}
#endif
