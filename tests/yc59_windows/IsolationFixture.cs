// Изолированный опыт на одноразовой Windows в GitHub Actions.
// Фиксированная служба без команд, сети, сторонних библиотек и параметров запуска.
using System;
using System.Diagnostics;
using System.IO;
using System.Security.Principal;
using System.ServiceProcess;

sealed class IsolationFixture : ServiceBase
{
    static readonly string Image = typeof(IsolationFixture).Assembly.Location;
    static readonly string Root = Path.GetDirectoryName(Image);

    static void Main()
    {
        var name = Path.GetFileNameWithoutExtension(Image);
        if (!System.Text.RegularExpressions.Regex.IsMatch(name, "^RelayProof[0-9a-f]{24}$"))
            throw new InvalidOperationException();
        ServiceBase.Run(new IsolationFixture { ServiceName = name, AutoLog = false });
    }

    protected override void OnStart(string[] args)
    {
        using (var identity = WindowsIdentity.GetCurrent())
        {
            var expected = new NTAccount(@"NT SERVICE\" + ServiceName)
                .Translate(typeof(SecurityIdentifier));
            if (!identity.User.Equals(expected) || identity.IsSystem ||
                new WindowsPrincipal(identity).IsInRole(WindowsBuiltInRole.Administrator) ||
                Process.GetCurrentProcess().SessionId != 0)
                throw new InvalidOperationException();
        }
        // Проверяем фактический отказ доступа к фиктивному файлу и к записи в код.
        Denied(Path.Combine(Root, "owner.txt"), FileAccess.Read);
        Denied(Path.Combine(Root, "owner.txt"), FileAccess.Write);
        Denied(Path.Combine(Root, "code.txt"), FileAccess.Write);
        File.WriteAllText(Path.Combine(Root, "work", "ready.txt"), "ok");
    }

    static void Denied(string path, FileAccess access)
    {
        try { using (File.Open(path, FileMode.Open, access, FileShare.ReadWrite)) { } }
        catch (UnauthorizedAccessException) { return; }
        throw new InvalidOperationException();
    }
}
