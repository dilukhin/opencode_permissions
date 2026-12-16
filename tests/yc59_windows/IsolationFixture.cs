// Одноразовая Windows в GitHub Actions. Нет приёма команд и сетевых обращений.
using System;
using System.Diagnostics;
using System.IO;
using System.IO.Pipes;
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
            stage.ToString() + "/" + e.HResult.ToString());
        return stage;
    }

    protected override void OnStart(string[] args)
    {
        VerifyAccess();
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
                throw new TimeoutException();
            }
            if (child.ExitCode != 0)
                throw new InvalidOperationException();
        }
        File.WriteAllText(Path.Combine(Root, "work", "ready.txt"), "ok");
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
        Denied(Image, FileAccess.Write);
    }

    static NamedPipeClientStream Client(string suffix)
    {
        // Только обмен данными без права создавать экземпляр канала.
        return new NamedPipeClientStream(".", Name + suffix, (PipeAccessRights)0x12019B,
            PipeOptions.None, TokenImpersonationLevel.Identification, HandleInheritability.None);
    }

    static void VerifyChannels()
    {
        using (var agent = Client("-agent"))
        {
            agent.Connect(2000);
            byte[] request = Encoding.ASCII.GetBytes("{\"action\":\"propose\"}");
            agent.Write(request, 0, request.Length);
            var buffer = new byte[512];
            agent.ReadMode = PipeTransmissionMode.Message;
            int n = agent.Read(buffer, 0, buffer.Length);
            if (!agent.IsMessageComplete || Encoding.ASCII.GetString(buffer, 0, n) !=
                "{\"ok\": false, \"code\": \"INTERACTIVE_WINDOWS_SESSIONS_REQUIRED\"}")
                throw new InvalidOperationException();
        }
        using (var decision = Client("-decision"))
        {
            try { decision.Connect(2000); }
            catch (UnauthorizedAccessException) { return; }
            throw new InvalidOperationException();
        }
    }

    static void Denied(string path, FileAccess access)
    {
        try { using (File.Open(path, FileMode.Open, access, FileShare.ReadWrite)) { } }
        catch (UnauthorizedAccessException) { return; }
        throw new InvalidOperationException();
    }
}
