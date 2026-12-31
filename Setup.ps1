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
$pending = Join-Path $base 'pending.json'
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
    $homeRoot = $env:USERPROFILE.TrimEnd('\') + '\'
    foreach ($tree in $local.privateTrees) {
        Assert-PlainPath $tree
        if (!$tree.StartsWith($homeRoot, [StringComparison]::OrdinalIgnoreCase) -or
            $targets -notcontains $tree -or $PSScriptRoot.StartsWith($tree + '\', [StringComparison]::OrdinalIgnoreCase)) {
            throw 'Private scope is outside the owner profile, contains the kit or lacks a root probe.'
        }
    }
    if ($local.privateTrees -notcontains ($homeRoot + 'Documents') -or $local.privateTrees -notcontains ($homeRoot + 'Desktop')) {
        throw 'Include the owner documents and desktop in the nested inventory.'
    }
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

function Get-PrivateInventory([string]$Runtime) {
    $data = & "$Runtime\python\python.exe" -I -B "$Runtime\app\inventory.py" "$PSScriptRoot\local.json" --probe-input
    if ($LASTEXITCODE -ne 0) { throw 'Private inventory failed. No partial inventory accepted.' }
    $result = $data | ConvertFrom-Json
    if ($result.items -le 0 -or !$result.targets.Count) { throw 'Empty inventory.' }
    return $result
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

function Get-WorkerPaths($Access, $Entries, $Game) {
    # Only change a private ACL if a grant matches this actual Windows token,
    # or if a conditional grant cannot safely be excluded.
    $ids = @($Access.groups) + @($Access.identity, '*')
    $Game
    foreach ($entry in $Entries) {
        foreach ($grantee in $entry.groups) {
            if ($grantee -in $ids) { $entry.path; break }
        }
    }
}

function Test-RestoredAccess([string]$Path, $Identity, [string]$Saved) {
    $acl = Get-Acl -LiteralPath $Path
    $left = @($acl.GetAccessRules($true, $false, [Security.Principal.SecurityIdentifier]) |
        Where-Object { $_.IdentityReference -eq $Identity -and $_.AccessControlType -eq 'Deny' })
    if ($left.Count) { throw 'Worker denial still present. Keep the account disabled.' }
    $old = [Security.AccessControl.RawSecurityDescriptor]::new($Saved)
    return ($acl.GetSecurityDescriptorSddlForm('Access') -ceq $old.GetSddlForm('Access'))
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
    $start.RedirectStandardOutput = $true
    $start.EnvironmentVariables.Clear()
    foreach ($key in 'SystemRoot','windir','SystemDrive','COMPUTERNAME','PROCESSOR_ARCHITECTURE') {
        $start.EnvironmentVariables[$key] = [Environment]::GetEnvironmentVariable($key)
    }
    $start.EnvironmentVariables['PATH'] = "$env:SystemRoot\System32;$env:SystemRoot"
    foreach ($key in 'HOME','USERPROFILE','TEMP','TMP','APPDATA','LOCALAPPDATA') {
        $start.EnvironmentVariables[$key] = $scratch
    }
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
        $received = $child.StandardOutput.ReadLineAsync()
        if (!$received.Wait(20000)) { throw 'No group evidence from probe.' }
        $access = $received.Result | ConvertFrom-Json
        if ($access.identity -ne $Identity.Value -or !$access.groups.Count -or
            $access.groups -notcontains 'S-1-5-4' -or $access.groups -contains 'S-1-5-32-544') {
            throw 'Expected a local standard interactive identity.'
        }
        $paths = @(Get-WorkerPaths $access $privateScan.boundaries $gameBoundaries | Select-Object -Unique)
        $log = @{sid=$Identity.Value; paths=$paths; saved=@()}
        foreach ($entry in $paths) {
            if ($entry -notin $scope) { throw 'Out-of-scope permission request.' }
            Assert-PlainPath $entry
            $log.saved += (Get-Acl -LiteralPath $entry).Sddl
        }
        $log | ConvertTo-Json -Depth 4 | Set-Content -LiteralPath "$record.new" -Encoding UTF8
        [IO.File]::Move("$record.new", $record)
        foreach ($entry in $paths) { Set-WorkerDeny $entry $Identity $false }
        $null = Get-PrivateTest
        $payload = @{identity=$Identity.Value; targets=@($Targets)} | ConvertTo-Json -Compress
        $bytes = [Text.Encoding]::UTF8.GetBytes($payload + "`n")
        if ($bytes.Length -gt 60000) { throw 'Probe request too large.' }
        $sent = $child.StandardInput.BaseStream.WriteAsync($bytes,0,$bytes.Length)
        if (!$sent.Wait(15000)) { throw 'Probe did not accept its inputs.' }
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
        $fake = @{identity=$testId.Value; groups=@('S-1-5-21-10401-10402-10403-513')}
        $entries = @(@{path='outside';groups=@('unrelated')},@{path='inside';groups=$fake.groups},
                     @{path='conditional';groups=@('*')})
        $actual = @(Get-WorkerPaths $fake $entries @('game'))
        if (($actual -join ',') -ne 'game,inside,conditional') { throw 'Group selection failed.' }
        $raw = [Security.AccessControl.RawSecurityDescriptor]::new('D:(A;;FR;;;BU)')
        $raw.DiscretionaryAcl.InsertAce(0, [Security.AccessControl.CommonAce]::new(
            'None','AccessAllowed',1,$testId,$true,[byte[]]@(0,0,0,0)))
        $raw.DiscretionaryAcl.RemoveAce(1)
        if (![Boundary]::HasGrant($raw)) { throw 'Callback grant was skipped.' }
        [IO.File]::WriteAllText($doc, 'fixture')
        $before = (Get-Acl -LiteralPath $fixture).Sddl
        $null = [Boundary]::Inventory($fixture)
        Set-WorkerDeny $fixture $testId $false
        $inherited = (Get-Acl -LiteralPath $doc).GetAccessRules($false,$true,[Security.Principal.SecurityIdentifier])
        if (!($inherited | Where-Object { $_.IdentityReference -eq $testId -and $_.AccessControlType -eq 'Deny' })) {
            throw 'Worker deny did not propagate.'
        }
        Set-WorkerDeny $fixture $testId $true
        if (!(Test-RestoredAccess $fixture $testId $before)) { throw 'ACL did not round trip.' }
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
    Assert-PlainPath $pending
    $intent = Get-Content -LiteralPath $pending -Encoding UTF8 -Raw | ConvertFrom-Json
    $worker = Get-LocalUser -Name $name -ErrorAction SilentlyContinue
    if (!$worker) { Write-Output 'No worker exists. No permission changes to undo.'; return }
    if ($worker.Description -cne $intent.marker) { throw 'Unrelated account. No changes made.' }
    $sid = $worker.SID
    if (!(Test-Path -LiteralPath $record)) {
        Disable-ProofAccount $sid
        Write-Output 'Interrupted account creation. Worker disabled. No permission changes had started.'
        return
    }
    Assert-PlainPath $record
    $previous = Get-Content -LiteralPath $record -Encoding UTF8 -Raw | ConvertFrom-Json
    if ($previous.sid -ne $sid.Value) { throw 'Account mismatch.' }
    Disable-ProofAccount $sid
    if (Test-Path -LiteralPath $passFile) { Remove-Item -LiteralPath $passFile }
    $missing = 0
    $changed = 0
    for ($i=0; $i -lt $previous.paths.Count; $i++) {
        $entry = $previous.paths[$i]
        if (!(Test-Path -LiteralPath $entry -ErrorAction Stop)) { $missing++; continue }
        Set-WorkerDeny $entry $sid $true
        if (!(Test-RestoredAccess $entry $sid $previous.saved[$i])) { $changed++ }
    }
    Write-Output "Worker disabled. Local-only logon restrictions retained. $missing missing paths skipped. $changed changed access lists preserved."
    return
}

$secondary = Get-CimInstance -ClassName Win32_Service -Filter "Name='seclogon'"
if (!$secondary -or $secondary.StartMode -eq 'Disabled') { throw 'Secondary Logon is unavailable.' }
$test = Get-PrivateTest
$privateScan = Get-PrivateInventory "$PSScriptRoot\runtime"
$gameBoundaries = @([Boundary]::Inventory($test.game))
$boundaries = $gameBoundaries + @($privateScan.boundaries | ForEach-Object { $_.path })
$boundaries = @($boundaries | Select-Object -Unique)
if (!$boundaries.Count) { throw 'No game inventory.' }
$targets = @($test.targets) + @($privateScan.targets) + $boundaries
$known = Get-LocalUser -Name $name -ErrorAction SilentlyContinue
Write-Output "Inventory complete. $($boundaries.Count) potential permission boundaries, $($targets.Count) access tests."
if ($Mode -eq 'Audit') {
    if ($known -or (Test-Path -LiteralPath $base)) { throw 'Name or installation folder already in use.' }
    $boundaries | Set-Content -LiteralPath "$PSScriptRoot\scope.txt" -Encoding UTF8
    Write-Output 'Audit complete. Saved scope.txt locally. No account or permissions changed.'
    return
}

$scope = @(Get-Content -LiteralPath "$PSScriptRoot\scope.txt" -Encoding UTF8)
if (!$scope.Count -or (Compare-Object $scope $boundaries)) {
    throw 'The permission boundaries changed after the audit. Stop and repeat the audit.'
}
if ($known -or (Test-Path -LiteralPath $base)) { throw 'Existing account or installation. Do not overwrite it.' }
$archive = Join-Path $PSScriptRoot 'runtime.zip'
Assert-PlainPath $archive
$owner = [Security.Principal.WindowsIdentity]::GetCurrent().User
$marker = 'Hermes proof ' + [Guid]::NewGuid().ToString('N')
New-ProtectedFolder $base $owner 'ReadAndExecute'
@{marker=$marker} | ConvertTo-Json | Set-Content -LiteralPath $pending -Encoding UTF8
$random = [byte[]]::new(36)
$generator = [Security.Cryptography.RandomNumberGenerator]::Create()
$generator.GetBytes($random)
$generator.Dispose()
$password = ConvertTo-SecureString ('Aa7!' + [Convert]::ToBase64String($random)) -AsPlainText -Force
[Array]::Clear($random,0,$random.Length)
$sid = $null
try {
    $account = New-LocalUser -Name $name -Disabled -AccountExpires (Get-Date).AddMinutes(3) -Password $password -Description $marker
    $sid = $account.SID
    [Boundary]::LocalOnly($sid)
    $users = [Security.Principal.SecurityIdentifier]::new('S-1-5-32-545')
    if (!(Get-LocalGroupMember -SID $users | Where-Object { $_.SID -eq $sid })) {
        Add-LocalGroupMember -SID $users -Member $account
    }
    New-ProtectedFolder $kit $sid 'ReadAndExecute'
    New-ProtectedFolder $scratch $sid 'Modify'
    [IO.Compression.ZipFile]::ExtractToDirectory($archive, $kit)
    $null = Get-PrivateTest
    Invoke-LiveProbe $sid $password $targets
} finally {
    $password.Dispose()
    if ($sid) { Disable-ProofAccount $sid }
}
$null = Get-PrivateTest
@{identity=$sid.Value; checked=[DateTime]::UtcNow.ToString('o'); disabled=$true; probe='passed'} |
    ConvertTo-Json | Set-Content -LiteralPath $passFile -Encoding UTF8
Write-Output 'PASS. Private paths denied, trusted controls read-only, permitted edit verified. Worker disabled.'
