# Только для вызова из проверенного запустившего процесса. Данные не принимаются из канала.
param([string]$Source, [string]$Digest, [string]$Tag, [string]$Mode)
$ErrorActionPreference = 'Stop'
$PSModuleAutoLoadingPreference = 'None'
if ($Tag -cnotmatch '^[0-9a-f]{24}$' -or $Digest -cnotmatch '^[0-9a-f]{64}$' -or
    $Mode -cnotmatch '^(measure|short|fault)$') { exit 21 }
$label = 'RelayMeasure' + $Tag
$admin = [System.Security.Principal.WindowsPrincipal]::new([System.Security.Principal.WindowsIdentity]::GetCurrent())
if (!$admin.IsInRole([System.Security.Principal.WindowsBuiltInRole]::Administrator)) { exit 22 }
$root = [IO.Path]::Combine([Environment]::GetFolderPath('ProgramFiles'), $label)
$cs = [IO.Path]::Combine($root, 'Trial.cs')
$exe = [IO.Path]::Combine($root, 'Trial.exe')
$owned = $false
$canErase = $true
$code = 23
$report = ''
$step = 1
try {
    $payload = [IO.File]::ReadAllBytes($Source)
    $hash = [BitConverter]::ToString([Security.Cryptography.SHA256]::Create().ComputeHash($payload)).Replace('-','').ToLowerInvariant()
    if ($hash -cne $Digest) { throw 'source' }
    $step = 2
    $acl = [Security.AccessControl.DirectorySecurity]::new()
    $acl.SetSecurityDescriptorSddlForm('D:P(A;OICI;FA;;;BA)(A;OICI;FA;;;SY)')
    if ([IO.Directory]::Exists($root) -or [IO.File]::Exists($root)) { throw 'occupied' }
    $dir = [IO.Directory]::CreateDirectory($root, $acl)
    if ($dir.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'link' }
    $owned = $true
    [IO.File]::WriteAllBytes($cs, $payload)
    $step = 3
    $system = [Environment]::SystemDirectory
    $windows = [IO.Directory]::GetParent($system).FullName
    $net = [IO.Path]::Combine($windows, 'Microsoft.NET\Framework64\v4.0.30319')
    function Invoke-MeasureProgram([string]$File, [string]$Params) {
        $info = [Diagnostics.ProcessStartInfo]::new($File, $Params)
        $info.WorkingDirectory = $root
        $info.UseShellExecute = $false
        $info.RedirectStandardOutput = $true
        $info.CreateNoWindow = $true
        $info.EnvironmentVariables.Clear()
        $info.EnvironmentVariables['SystemRoot'] = $windows
        $info.EnvironmentVariables['SystemDrive'] = [IO.Path]::GetPathRoot($windows).TrimEnd([char]92)
        $info.EnvironmentVariables['WINDIR'] = $windows
        $info.EnvironmentVariables['PATH'] = $system
        $info.EnvironmentVariables['TEMP'] = $root
        $info.EnvironmentVariables['TMP'] = $root
        $proc = [Diagnostics.Process]::Start($info)
        try {
            $data = $proc.StandardOutput.ReadToEnd()
            $proc.WaitForExit()
            return @{ text = $data; status = $proc.ExitCode }
        } finally { $proc.Dispose() }
    }
    $params = '/nologo /noconfig /target:exe /platform:x64 /optimize+ /out:Trial.exe '
    $params += '/reference:System.dll /reference:System.Core.dll /reference:System.ServiceProcess.dll '
    $build = Invoke-MeasureProgram ([IO.Path]::Combine($net,'csc.exe')) ($params + 'Trial.cs')
    if ($build.status -ne 0) {
        if ($build.text -match 'CS([0-9]{4})') { $report += "compiler_error=$($Matches[1])`n" }
        throw 'compiler'
    }
    [IO.File]::Delete($cs)
    $step = 4
    $canErase = $false
    $result = Invoke-MeasureProgram $exe $Mode
    $code = $result.status
    $report = $result.text
    $canErase = ($code -eq 16 -and $report -notmatch 'created=') -or
        ($report -match '(?m)^removed=1\r?$' -and $report -match '(?m)^stopped=1\r?$') -or
        ($code -eq 15 -and $report -match '(?m)^stage=[12]\r?$' -and $report -notmatch 'created=')
    if ($canErase -and $report -match '(?m)^created=1\r?$' -and [IO.File]::Exists([IO.Path]::Combine($root,'profile.dat'))) {
        $check = Invoke-MeasureProgram $exe 'inspect'
        if ($check.status -eq 0 -and $check.text -match '\Arecord_state=[012]\r?\n\z') {
            $report += $check.text
        } else {
            $report += "record_state=-1`n"
        }
    }
    $step = 5
} catch {
    $report += "helper_error=$($_.Exception.HResult)`nhelper_line=$($_.InvocationInfo.ScriptLineNumber)`n"
    $code = 23
} finally {
    $clean = 0
    if ($owned -and $canErase) {
        try {
            if ([IO.File]::GetAttributes($root) -band [IO.FileAttributes]::ReparsePoint) { throw 'link' }
            foreach ($leaf in @('Trial.cs','Trial.exe','code.dat','owner.dat','profile.dat')) {
                [IO.File]::Delete([IO.Path]::Combine($root, $leaf))
            }
            [IO.Directory]::Delete($root, $false)
            $clean = 1
        } catch { $code = 24 }
    }
}
$report += "helper_step=$step`nclean=$clean`n"
$stream = [IO.Pipes.NamedPipeClientStream]::new('.', $label, [IO.Pipes.PipeDirection]::Out,
    [IO.Pipes.PipeOptions]::None, [Security.Principal.TokenImpersonationLevel]::Anonymous)
try {
    $stream.Connect(3000)
    $bytes = [Text.Encoding]::ASCII.GetBytes($report)
    $stream.Write($bytes, 0, $bytes.Length)
    $stream.Flush()
    [Threading.Thread]::Sleep(400)
} finally { $stream.Dispose() }
exit $code
