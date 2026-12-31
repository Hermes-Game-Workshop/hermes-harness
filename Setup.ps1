#Requires -Version 5.1
param([ValidateSet('Audit','SelfTest','Prove','Undo')][string]$Mode = 'Audit')
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
if ($PSVersionTable.PSEdition -ne 'Desktop' -or ![Environment]::Is64BitProcess) {
    throw 'Use 64-bit Windows PowerShell 5.1.'
}
$principal = [Security.Principal.WindowsPrincipal]::new([Security.Principal.WindowsIdentity]::GetCurrent())
if ($Mode -in 'Prove','Undo' -and !$principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'Start Run-Setup.cmd as administrator for the live proof.'
}
$name = 'HermesWorker'
$base = Join-Path ([Environment]::GetFolderPath('ProgramFiles')) 'HermesWorkshop'
$record = Join-Path $base 'account.json'
$kit = Join-Path $base 'proof'
$scratch = Join-Path $base 'scratch'
$passFile = Join-Path $base 'passed.json'
Add-Type -AssemblyName System.IO.Compression.FileSystem
Add-Type -Path (Join-Path $PSScriptRoot 'Boundary.cs')

function Assert-PlainPath([string]$Path) {
    if ($Path -notmatch '^[A-Za-z]:\\' -or $Path.Substring(2).Contains(':') -or
        [IO.Path]::GetFullPath($Path) -ne $Path -or $Path.Length -le 3) { throw 'Expected an absolute local path.' }
    for ($p = $Path; $p; $p = [IO.Path]::GetDirectoryName($p)) {
        if ([IO.File]::GetAttributes($p) -band [IO.FileAttributes]::ReparsePoint) { throw 'Linked path refused.' }
    }
}

function New-ProtectedFolder([string]$Path, $Worker, [string]$Rights) {
    if (Test-Path -LiteralPath $Path) { throw 'Refusing to reuse a folder.' }
    $acl = [Security.AccessControl.DirectorySecurity]::new()
    $acl.SetAccessRuleProtection($true, $false)
    foreach ($value in 'S-1-5-18','S-1-5-32-544') {
        $trustee = [Security.Principal.SecurityIdentifier]::new($value)
        $acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new(
            $trustee, 'FullControl', 'ContainerInherit,ObjectInherit', 'None', 'Allow'))
    }
    if ($Worker) {
        $acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new(
            $Worker, $Rights, 'ContainerInherit,ObjectInherit', 'None', 'Allow'))
    }
    $null = [IO.Directory]::CreateDirectory($Path, $acl)
    Assert-PlainPath $Path
}

function Get-PrivateTest {
    $local = Get-Content -LiteralPath "$PSScriptRoot\local.json" -Raw -Encoding UTF8 | ConvertFrom-Json
    Assert-PlainPath $local.game
    if (!(Test-Path -LiteralPath $local.game -PathType Container) -or
        $local.game -eq [Environment]::GetFolderPath('ProgramFiles') -or
        $local.game -eq [Environment]::GetFolderPath('ProgramFilesX86') -or
        $local.game -eq [Environment]::GetFolderPath('Windows') -or
        $local.game -eq $env:USERPROFILE -or
        $local.game.StartsWith($base, [StringComparison]::OrdinalIgnoreCase)) {
        throw 'Invalid private game folder.'
    }
    $targets = @($local.targets)
    if ($targets.Count -lt 3 -or $targets -notcontains $env:USERPROFILE -or
        $targets -notcontains $local.game) { throw 'Incomplete isolation scope.' }
    foreach ($path in $targets) {
        Assert-PlainPath $path
        if ([IO.Directory]::Exists($path)) {
            $entries = [IO.Directory]::EnumerateFileSystemEntries($path).GetEnumerator()
            try { $null = $entries.MoveNext() } finally { $entries.Dispose() }
        } else {
            [IO.File]::Open($path, 'Open', 'Read', 'ReadWrite').Dispose()
        }
    }
    return $local
}

function Set-WorkerDeny([string]$Path, $Identity, [bool]$Remove) {
    Assert-PlainPath $Path
    $item = Get-Item -LiteralPath $Path -Force
    $inherit = if ($item.PSIsContainer) { 'ContainerInherit,ObjectInherit' } else { 'None' }
    $rule = [Security.AccessControl.FileSystemAccessRule]::new(
        $Identity,'FullControl',$inherit,'None','Deny')
    $acl = $item.GetAccessControl([Security.AccessControl.AccessControlSections]::Access)
    $matchesSid = @($acl.GetAccessRules($true,$false,[Security.Principal.SecurityIdentifier]) |
        Where-Object { $_.IdentityReference -eq $Identity })
    if ($Remove) {
        if (!$matchesSid.Count) { return }
        $acl.RemoveAccessRuleSpecific($rule)
    } else {
        if ($matchesSid.Count) { throw 'Unexpected pre-existing worker permissions.' }
        $acl.AddAccessRule($rule)
    }
    $item.SetAccessControl($acl)
}

function Disable-ProofAccount($Identity) {
    Disable-LocalUser -SID $Identity
    if ((Get-LocalUser -SID $Identity).Enabled) { throw 'STOP. The test account is still enabled.' }
}

function Invoke-LiveProbe($Identity, $Password, $Targets) {
    $exe = Join-Path $kit 'python\python.exe'
    $start = [Diagnostics.ProcessStartInfo]::new($exe, ('-I -B "{0}\app\probe.py"' -f $kit))
    $start.UserName = $name
    $start.Domain = $env:COMPUTERNAME
    $start.Password = $Password
    $start.UseShellExecute = $false
    $start.WorkingDirectory = $kit
    $start.CreateNoWindow = $true
    $start.RedirectStandardInput = $true
    $start.EnvironmentVariables.Clear()
    foreach ($key in 'SystemRoot','windir','SystemDrive','COMPUTERNAME','PROCESSOR_ARCHITECTURE') {
        $start.EnvironmentVariables[$key] = [Environment]::GetEnvironmentVariable($key)
    }
    $start.EnvironmentVariables['PATH'] = "$env:SystemRoot\System32;$env:SystemRoot"
    foreach ($key in 'HOME','USERPROFILE','TEMP','TMP','APPDATA','LOCALAPPDATA') {
        $start.EnvironmentVariables[$key] = $scratch
    }
    $payload = @{identity=$Identity.Value; targets=@($Targets)} | ConvertTo-Json -Compress
    $bytes = [Text.Encoding]::UTF8.GetBytes($payload + "`n")
    if ($bytes.Length -gt 60000) { throw 'Probe request too large.' }
    $job = [Boundary]::CreateGuard()
    $child = $null
    try {
        try {
            Set-LocalUser -SID $Identity -AccountExpires (Get-Date).AddMinutes(3)
            Enable-LocalUser -SID $Identity
            $child = [Diagnostics.Process]::Start($start)
            [Boundary]::Join($job, $child)
        } finally {
            Disable-ProofAccount $Identity
        }
        $child.StandardInput.BaseStream.Write($bytes,0,$bytes.Length)
        $child.StandardInput.Close()
        if (!$child.WaitForExit(90000)) { throw 'Probe timed out.' }
        if ($child.ExitCode -ne 0) { throw "Isolated probe failed. Code $($child.ExitCode)." }
    } finally {
        [Boundary]::Stop($job)
        if ($child) {
            if (!$child.HasExited) { $child.Kill() }
            $child.Dispose()
        }
    }
}

if ($Mode -eq 'SelfTest') {
    # A disposable folder and an unassigned SID. No account or logon policy changes.
    $fixture = Join-Path ([IO.Path]::GetTempPath()) ('HermesProof-' + [guid]::NewGuid().ToString('N'))
    $null = New-Item -ItemType Directory -Path $fixture
    $doc = Join-Path $fixture 'sample.txt'
    $testId = [Security.Principal.SecurityIdentifier]::new('S-1-5-21-10401-10402-10403-65001')
    try {
        [IO.File]::WriteAllText($doc, 'fixture')
        $before = (Get-Acl -LiteralPath $fixture).Sddl
        $null = [Boundary]::Inventory($fixture)
        Set-WorkerDeny $fixture $testId $false
        $inherited = (Get-Acl -LiteralPath $doc).GetAccessRules($false,$true,[Security.Principal.SecurityIdentifier])
        if (!($inherited | Where-Object { $_.IdentityReference -eq $testId -and $_.AccessControlType -eq 'Deny' })) {
            throw 'Worker deny did not propagate.'
        }
        Set-WorkerDeny $fixture $testId $true
        if ((Get-Acl -LiteralPath $fixture).Sddl -ne $before) { throw 'ACL did not round trip.' }
        $guard = [Boundary]::CreateGuard()
        $child = $null
        try {
            $child = Start-Process -FilePath "$PSHOME\powershell.exe" -WindowStyle Hidden -ArgumentList @(
                '-NoProfile','-NonInteractive','-Command','Start-Sleep -Seconds 15') -PassThru
            [Boundary]::Join($guard, $child)
        } finally { [Boundary]::Stop($guard) }
        if (!$child.WaitForExit(4000)) { throw 'Probe outlived its job.' }
        $child.Dispose()
        Write-Output 'PASS. Temporary ACL restored. Closing the job stopped the child.'
    } finally {
        if (Test-Path -LiteralPath $doc -PathType Leaf) { [IO.File]::Delete($doc) }
        [IO.Directory]::Delete($fixture, $false)
    }
    return
}

if ($Mode -eq 'Undo') {
    Assert-PlainPath $base
    Assert-PlainPath $record
    $previous = Get-Content -LiteralPath $record -Encoding UTF8 -Raw | ConvertFrom-Json
    $sid = [Security.Principal.SecurityIdentifier]::new($previous.sid)
    if ((Get-LocalUser -SID $sid).Name -ne $name) { throw 'Account mismatch.' }
    Disable-ProofAccount $sid
    if (Test-Path -LiteralPath $passFile) { Remove-Item -LiteralPath $passFile }
    foreach ($entry in $previous.paths) { Set-WorkerDeny $entry $sid $true }
    [Boundary]::LocalOnly($sid, $false)
    Write-Output 'Proof permissions removed. The dedicated account is disabled. Files retained.'
    return
}

$test = Get-PrivateTest
$boundaries = [Boundary]::Inventory($test.game)
if (!$boundaries.Count) { throw 'No game inventory.' }
$known = Get-LocalUser -Name $name -ErrorAction SilentlyContinue
Write-Output "Inventory complete. $($boundaries.Count) permission boundaries, $(@($test.targets).Count) access tests."
if ($Mode -eq 'Audit') {
    if ($known -or (Test-Path -LiteralPath $base)) { throw 'Name or installation folder already in use.' }
    Write-Output 'Audit complete. No account or permissions changed.'
    return
}

if ($known -or (Test-Path -LiteralPath $base)) { throw 'Existing account or installation. Do not overwrite it.' }
$archive = Join-Path $PSScriptRoot 'runtime.zip'
Assert-PlainPath $archive
New-ProtectedFolder $base $null 'ReadAndExecute'
$random = [byte[]]::new(36)
$generator = [Security.Cryptography.RandomNumberGenerator]::Create()
$generator.GetBytes($random)
$generator.Dispose()
$password = ConvertTo-SecureString ('Aa7!' + [Convert]::ToBase64String($random)) -AsPlainText -Force
[Array]::Clear($random,0,$random.Length)
$sid = $null
try {
    $account = New-LocalUser -Name $name -Disabled -AccountExpires (Get-Date).AddMinutes(3) -Password $password -Description 'Hermes step 1 isolation proof'
    $sid = $account.SID
    $log = @{sid=$sid.Value; paths=@($boundaries); saved=@()}
    foreach ($entry in $boundaries) {
        $log.saved += (Get-Acl -LiteralPath $entry).Sddl
    }
    $log | ConvertTo-Json -Depth 4 | Set-Content -LiteralPath $record -Encoding UTF8
    [Boundary]::LocalOnly($sid, $true)
    $users = [Security.Principal.SecurityIdentifier]::new('S-1-5-32-545')
    if (!(Get-LocalGroupMember -SID $users | Where-Object { $_.SID -eq $sid })) {
        Add-LocalGroupMember -SID $users -Member $account
    }
    foreach ($entry in $boundaries) { Set-WorkerDeny $entry $sid $false }
    New-ProtectedFolder $kit $sid 'ReadAndExecute'
    New-ProtectedFolder $scratch $sid 'Modify'
    [IO.Compression.ZipFile]::ExtractToDirectory($archive, $kit)
    $null = Get-PrivateTest
    Invoke-LiveProbe $sid $password $test.targets
} finally {
    $password.Dispose()
    if ($sid) { Disable-ProofAccount $sid }
}
$null = Get-PrivateTest
@{identity=$sid.Value; checked=[DateTime]::UtcNow.ToString('o'); disabled=$true; probe='passed'} |
    ConvertTo-Json | Set-Content -LiteralPath $passFile -Encoding UTF8
Write-Output 'PASS. Private paths denied, trusted controls read-only, permitted edit verified. Worker disabled.'
