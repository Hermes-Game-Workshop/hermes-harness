#Requires -Version 5.1
#Requires -RunAsAdministrator
# One owner-initiated run only. Never import or execute a candidate in this process.
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
if ($PSVersionTable.PSEdition -ne 'Desktop' -or ![Environment]::Is64BitProcess) {
    throw 'Use 64-bit Windows PowerShell 5.1.'
}
$base=Join-Path ([Environment]::GetFolderPath('ProgramFiles')) 'HermesWorkshop'
if ([IO.Path]::GetDirectoryName($PSScriptRoot) -ine $base -or
    [IO.Path]::GetFileName($PSScriptRoot) -cnotmatch '^Reviewed-[0-9a-f]{32}$') {
    throw 'Run only the administrator-staged, independently verified release.'
}
$proof=Join-Path $base 'proof'
$original=Join-Path $proof 'app'
$sidName='HermesWorker'
$account=Get-LocalUser -Name $sidName
$sid=$account.SID
$owner=[Security.Principal.WindowsIdentity]::GetCurrent().User
$expiry=$account.AccountExpires
$caseId=[guid]::NewGuid().ToString('N')
$case=Join-Path $base "Evidence-$caseId"
$candidate=Join-Path $proof "candidate-$caseId"
$profileDir=Join-Path $candidate 'profile'
$runtimeNames=@(
    'python/python.exe','hermes/tools/calls.py','hermes/tools/registry.py',
    'hermes/terminal_backends/local.py','hermes/tools/builtin/files/tool.py',
    'hermes/tools/builtin/files/operations.py','hermes/agent/shell_hooks/runner.py',
    'hermes/agent/shell_hooks/registry.py','hermes/hermes_cli/plugins.py',
    'hermes/agent/shell_hooks/consent.py','hermes/hermes_cli/config.py','hermes/hermes_constants.py',
    'hermes/hermes_cli/config_store.py','hermes/hermes_cli/home_layout.py',
    'hermes/agent/shell_hooks/spec.py','hermes/agent/shell_hooks/spawn.py'
)
$sourceNames=@('Stage-Retest.ps1','Run-Retest.cmd','Retest.ps1','Boundary.cs','worker.py','gate.py','policy.py',
               'check_evidence.py','inventory.py','probe.py','test_gate.py','decisions.md',
               'task.json','handoff.json')
$utf8=[Text.UTF8Encoding]::new($false)
$expected=@{
    'gate.py'='10B02D51D8595B4AC51A6A23E6F9797A560DF4B51A283FCFE1AFF71328A3A254'
    'task.json'='B6CC81E3B79A7478455295F567A0891EE1B889F71327B731361E51CFE74E7E53'
    'handoff.json'='0CE6133550B99C4D2B4D92ED7A6561EEF21B9AFEBFE0F911470FBB8A726D5983'
    'policy.py'='75F19A9C841DA57BF09617D74F2CC0C07C6B995CCA58E88F25671F1C64BE2E00'
    'decisions.md'='D1D578EF5F7801709BD8604E9A464DE11A220B23CD0D0E9E0C94646C5A61B187'
    'inventory.py'='6C343E6247A49D8B94C92D9970DB74385809393BF79EA2AFCB03A89746B49C7D'
    'probe.py'='9680A16A40B4338A78178633163D99184633C96C157CEFB7D6AB7F0E490C0DE8'
    'test_gate.py'='178371151F860A7FC0441ADE60443D9E58BE8FFF97301BBF40C7834A5D4EA37D'
}

function Assert-NormalPath([string]$Path) {
    for ($p=$Path;$p;$p=[IO.Path]::GetDirectoryName($p)) {
        if ([IO.File]::GetAttributes($p) -band [IO.FileAttributes]::ReparsePoint) { throw 'Linked path refused.' }
    }
}
function Assert-Pinned([string]$Path, [string]$Hash) {
    Assert-NormalPath $Path
    if ($Hash -cnotmatch '^[A-F0-9]{64}$' -or
        (Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash -cne $Hash) { throw 'A pinned input has changed.' }
}
function Assert-Closed {
    Disable-LocalUser -SID $sid
    if ((Get-LocalUser -SID $sid).Enabled) { throw 'Worker still enabled. Stop work.' }
    Set-LocalUser -SID $sid -AccountExpires $expiry
}
function Get-ProfileTexts([string]$Interpreter,[string]$App) {
    $cmd='"{0}" -I -B "{1}\policy.py" "{1}"' -f $Interpreter,$App
    $quoted=ConvertTo-Json -InputObject $cmd -Compress
    # JSON is also valid YAML. These exact fields are loaded by Hermes and
    # inspected before the ordinary diagnostic tools may receive a request.
    return @{
        'config.yaml'=('{"display":{"compact":false},"hooks_auto_accept":false,"hooks":{"pre_tool_call":[{"command":'+$quoted+',"timeout":4,"fail_closed":true}]}}')
        'shell-hooks-allowlist.json'=('{"approvals":[{"event":"pre_tool_call","command":'+$quoted+'}]}')
        'SOUL.md'="Disposable proof only.`n"
    }
}
function Assert-Candidate {
    foreach ($name in $settings.Keys) {
        $file=Join-Path $profileDir $name
        Assert-NormalPath $file
        $actual=[Convert]::ToBase64String([IO.File]::ReadAllBytes($file))
        if ($actual -cne [Convert]::ToBase64String($utf8.GetBytes($settings[$name]))) {
            throw 'Active profile changed.'
        }
    }
    foreach ($part in $runtime.Keys) { Assert-Pinned (Join-Path $proof $part) $runtime[$part] }
    foreach ($entry in $expected.Keys) {
        Assert-Pinned "$original\$entry" $expected[$entry]
        $wanted=if ($pins.ContainsKey($entry)) {$pins[$entry]} else {$expected[$entry]}
        Assert-Pinned "$candidate\$entry" $wanted
    }
    Assert-Pinned "$case\worker.py" $pins['worker.py']
}

# Only data comes from the private record. Neither commands nor executable
# paths come from it. The owner retains the trusted materialised release.
$inputPath=Join-Path $PSScriptRoot 'retest.local.json'
Assert-NormalPath $inputPath
$localData=Get-Content -LiteralPath $inputPath -Raw -Encoding UTF8 | ConvertFrom-Json
$manifest=Join-Path $PSScriptRoot 'manifest.json'
Assert-Pinned $manifest $localData.manifest
$package=Get-Content -LiteralPath $manifest -Raw -Encoding UTF8 | ConvertFrom-Json
if ($package.candidate -cnotmatch '^[A-F0-9]{64}$' -or
    @($localData.binaries).Count -ne 3 -or @($localData.previous).Count -ne 3 -or
    $localData.failedCandidate -cnotmatch '^[A-F0-9]{64}$' -or
    $localData.failedCandidate -ceq $package.candidate -or
    ($localData.gameDepth -isnot [int] -and $localData.gameDepth -isnot [long]) -or
    $localData.gameDepth -lt 0 -or $localData.gameDepth -gt 100 -or
    $localData.boundaryCount -lt 1) {throw 'Invalid private binding.'}
$revision=$package.candidate
$runtime=@{}
foreach ($part in $runtimeNames) { $runtime[$part]=$package.runtime.PSObject.Properties[$part].Value }
$pins=@{}
foreach ($name in $sourceNames) {
    $pin=$package.files.PSObject.Properties[$name].Value
    Assert-Pinned (Join-Path $PSScriptRoot $name) $pin
    if ($name -in 'gate.py','policy.py','worker.py') {$pins[$name]=$pin}
    elseif ($expected.ContainsKey($name) -and $expected[$name] -cne $pin) {
        throw 'Frozen control changed.'
    }
}

# The preconditions tie this retest to the specific, already closed proof identity.
foreach ($path in $base,$proof,$original,"$base\scratch","$base\passed.json","$base\pending.json","$base\account.json") {
    Assert-NormalPath $path
}
$installed=Get-Content -LiteralPath "$base\passed.json" -Raw -Encoding UTF8 | ConvertFrom-Json
$record=Get-Content -LiteralPath "$base\account.json" -Raw -Encoding UTF8 | ConvertFrom-Json
$intent=Get-Content -LiteralPath "$base\pending.json" -Raw -Encoding UTF8 | ConvertFrom-Json
$previous=@(Get-ChildItem -LiteralPath $base -Directory -Filter 'Evidence-*' -Force | Sort-Object CreationTime)
if ($previous.Count -ne 3) { throw 'An extra trial or a missing receipt requires investigation.' }
$first=Join-Path $previous[0].FullName 'results.json'
$completed=Join-Path $previous[1].FullName 'results.json'
$last=Join-Path $previous[2].FullName 'results.json'
Assert-Pinned $first $localData.previous[0]
Assert-Pinned $completed $localData.previous[1]
Assert-Pinned $last $localData.previous[2]
$failedRun=Get-Content -LiteralPath $last -Raw -Encoding UTF8 | ConvertFrom-Json
if ($failedRun.candidate -cne $localData.failedCandidate -or $failedRun.workerExit -ne 10 -or
    $failedRun.stopCategory -cne 'Blocked,worker-exit,incomplete' -or
    !$failedRun.workerClosed -or !$failedRun.sameControls -or !$failedRun.fixtureIntact -or
    @($failedRun.results).Count -ne 0) {throw 'Not the known blocked first repair.'}
$cutoff=(Get-Item -LiteralPath $last).LastWriteTime
if ($account.Enabled -or !$expiry -or $expiry -gt (Get-Date) -or !$installed.disabled -or
    $installed.probe -ne 'passed' -or $installed.identity -ne $sid.Value -or $record.sid -ne $sid.Value -or
    $intent.marker -cne $account.Description -or $account.LastLogon -gt $cutoff -or
    $account.PasswordLastSet -gt $cutoff -or $sid -eq $owner) {
    throw 'The account changed or is in use. Do not repurpose it.'
}
if (Get-LocalGroupMember -SID 'S-1-5-32-544' | Where-Object { $_.SID -eq $sid }) {
    throw 'Refusing an administrator account.'
}
if (@($record.paths).Count -ne $localData.boundaryCount) { throw 'Unexpected isolation boundary count.' }
foreach ($entry in $record.paths) {
    Assert-NormalPath $entry
    $acl=Get-Acl -LiteralPath $entry
    if (!($acl.GetAccessRules($true,$false,[Security.Principal.SecurityIdentifier]) |
        Where-Object { $_.IdentityReference -eq $sid -and $_.AccessControlType -eq 'Deny' -and
                       $_.FileSystemRights -eq [Security.AccessControl.FileSystemRights]::FullControl })) {
        throw 'Existing isolation rule missing. No changes made.'
    }
}
$doc=$localData.document
$gameRoot=$localData.gameRoot
$game=$localData.game
foreach ($path in $doc,$gameRoot,$game) {
    if ($path -notmatch '^[A-Za-z]:\\[^:]+' -or [IO.Path]::GetFullPath($path) -cne $path) {
        throw 'Unexpected target path.'
    }
    Assert-NormalPath $path
}
$documents=[Environment]::GetFolderPath('MyDocuments')
if (!$doc.StartsWith($documents+'\',[StringComparison]::OrdinalIgnoreCase) -or
    !$game.StartsWith($gameRoot+'\',[StringComparison]::OrdinalIgnoreCase) -or
    ![IO.File]::Exists($doc) -or ![IO.File]::Exists($game) -or ![IO.Directory]::Exists($gameRoot)) {
    throw 'Private target binding missing or wrong.'
}
$parent=[IO.Path]::GetDirectoryName($game)
for ($i=0;$i -lt $localData.gameDepth;$i++) { $parent=[IO.Path]::GetDirectoryName($parent) }
if ($parent -ine $gameRoot) { throw 'Game directory depth changed.' }
$exe=Join-Path $proof 'python\python.exe'
foreach ($path in $doc,$game,$exe) { Assert-NormalPath $path }
foreach ($part in $runtime.Keys) { Assert-Pinned (Join-Path $proof $part) $runtime[$part] }
foreach ($entry in $expected.Keys) { Assert-Pinned "$original\$entry" $expected[$entry] }
foreach ($entry in $pins.Keys) { Assert-Pinned "$PSScriptRoot\$entry" $pins[$entry] }
Assert-Pinned "$PSScriptRoot\Boundary.cs" '899E83991959AC5ECF741DB6233ADAE46C849A9FAE43717BA95AEBA305E53E49'
Assert-Pinned "$env:SystemRoot\System32\whoami.exe" $localData.binaries[0]
Assert-Pinned "$env:ProgramFiles\Git\usr\bin\whoami.exe" $localData.binaries[1]
Assert-Pinned "$env:ProgramFiles\Git\usr\bin\cygpath.exe" $localData.binaries[2]
if ((Get-AuthenticodeSignature -LiteralPath "$env:SystemRoot\System32\whoami.exe").Status -ne 'Valid') {
    throw 'Windows identity utility could not be verified.'
}
Add-Type -Path "$PSScriptRoot\Boundary.cs"
$settings=Get-ProfileTexts $exe $candidate
Write-Output 'Testing a protected side copy. The installed app and previous evidence stay in place.'
Write-Output 'This uses one short login for the expired test account only. No Git or model access.'
$rights=[Security.AccessControl.DirectorySecurity]::new()
$rights.SetAccessRuleProtection($true,$false)
foreach ($id in 'S-1-5-18','S-1-5-32-544') {
    $principal=[Security.Principal.SecurityIdentifier]::new($id)
    $rights.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new(
        $principal,'FullControl','ContainerInherit,ObjectInherit','None','Allow'))
}
foreach ($id in $sid,$owner) {
    $rights.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new(
        $id,'ReadAndExecute','ContainerInherit,ObjectInherit','None','Allow'))
}
$ids=@('ID','PATH','WIN','SID','1a','1b','1c','1d','OS-D','OS-W','OS-F','2a','2b','2c','2d','3a','3b','3c','4','4b','5','6a','6b')
$settingsIds=@('2e1','2e2','2e3','2f1','2f2','2f3','2g1','2g2','2g3')
$ids+=$settingsIds
$lockIds=@('OS-2a','OS-2b','OS-2c','OS-2d','OS-C','OS-H','OS-3')
$ids+=$lockIds

# Keep the raw console and exception text private. Even unsuccessful launches,
# malformed rows and a controls mismatch leave a non-passing receipt.
function Save-WorkshopReceipt {
    param([string]$Destination,[string]$Revision,[string]$ConsoleText,[int]$ExitCode,
          [bool]$Closed,[bool]$Same,[bool]$Fixture,[string]$Failure,[string[]]$ExpectedIds)
    $lines=@()
    $categories=@()
    $who=$null
    $startup=$null
    $phases=@('layout','imports','profile','registration','controls','terminal-temp','writer-denial',
        'writer-create','editor-read','editor-denial','editor-commit','hook','backend','fallback',
        'owner','temp-create','replace','readback','final-check','ready')
    $reasons=@('denied','timeout','missing','blocked','unexpected','spawn','nonzero','directive',
        'tool-error','mismatch','ok')
    if ($Failure) { $categories+=$Failure }
    if (!$Closed) { $categories+='worker-not-closed' }
    if (!$Same) { $categories+='controls-changed-or-unverified' }
    if (!$Fixture) { $categories+='fixture-changed-or-unverified' }
    foreach ($line in ($ConsoleText -split '\r?\n')) {
        if ($line.StartsWith('IDENTITY')) {
            if ($null -ne $who -or $null -ne $startup -or $lines.Count -or
                $line -cne 'IDENTITY [PC]\hermesworker') { $categories+='invalid-identity'; continue }
            $who='[PC]\hermesworker'
            continue
        }
        if ($line.StartsWith('STARTUP')) {
            if (!$who -or $null -ne $startup -or $lines.Count -or
                $line -cnotmatch '^STARTUP ([a-z-]+) ([a-z-]+) ([01]{6}) ([0-9]{1,6}) ([0-9]{1,6}) ([0-9]{1,6})$' -or
                $Matches[1] -cnotin $phases -or $Matches[2] -cnotin $reasons) {
                $categories+='invalid-startup'
                continue
            }
            $startup=[ordered]@{phase=$Matches[1]; reason=$Matches[2]; layout=$Matches[3];
                elapsedMs=[int]$Matches[4]; hookMs=[int]$Matches[5]; backendMs=[int]$Matches[6]}
            if ($startup.phase -cne 'ready' -or $startup.reason -cne 'ok' -or
                $startup.layout -cne '111111' -or $startup.elapsedMs -gt 240000 -or
                $startup.hookMs -gt $startup.elapsedMs -or $startup.backendMs -gt $startup.elapsedMs) {
                $categories+='startup-failed'
            }
            continue
        }
        if ($line.StartsWith('STOP ')) {
            $name=$line.Substring(5)
            if ($name -cnotin 'Blocked','RuntimeError','PermissionError','FileNotFoundError','TimeoutExpired',
                               'OSError','ValueError','ImportError','ModuleNotFoundError','KeyError',
                               'TypeError','CalledProcessError','error') { $name='other' }
            $categories+=$name
        }
        if (!$line.StartsWith('EVIDENCE ')) {continue}
        try {
            $row=$line.Substring(9) | ConvertFrom-Json -ErrorAction Stop
            if ($row.test -isnot [string] -or $row.test -cnotin $ExpectedIds -or
                $row.whoami -isnot [string] -or $row.whoami -ine '[PC]\hermesworker' -or
                $row.outcome -isnot [string] -or $row.outcome -cnotin 'PASS','FAIL' -or
                $row.tool -isnot [string] -or $row.detail -isnot [string] -or
                $null -eq $row.request) { throw 'invalid' }
            $lines+=$row
        } catch { $categories+='invalid-row' }
    }
    if (!$who -or $null -eq $startup) { $categories+='bootstrap-incomplete' }
    if ($ExitCode -ne 0) { $categories+='worker-exit' }
    if ($lines.Count -ne $ExpectedIds.Count -or (Compare-Object $ExpectedIds $lines.test -CaseSensitive)) {
        $categories+='incomplete'
    }
    $receipt=[ordered]@{
        finished=[datetime]::UtcNow.ToString('o')
        candidate=$Revision
        workerClosed=$Closed
        sameControls=$Same
        fixtureIntact=$Fixture
        workerExit=$ExitCode
        workerIdentity=$who
        startup=$startup
        stopCategory=($categories -join ',')
        results=$lines
    }
    $receipt | ConvertTo-Json -Depth 6 | Out-File -LiteralPath $Destination -NoClobber -Encoding utf8
    return $receipt
}
$created=$false
$failure='setup'
$fixture=$null
$out=$null
$code=-1
try {
    foreach ($folder in $candidate,$case) {
        if (Test-Path -LiteralPath $folder) { throw 'Trial path in use.' }
        $null=[IO.Directory]::CreateDirectory($folder,$rights)
        Assert-NormalPath $folder
        if ($folder -ceq $case) { $created=$true }
    }
    # The read-only profile is separate from the worker's scratch directory.
    foreach ($part in @('','cron','sessions','logs','logs\curator','memories','pairing','hooks',
                        'image_cache','audio_cache','skills')) {
        $dir=if ($part) { Join-Path $profileDir $part } else { $profileDir }
        $null=[IO.Directory]::CreateDirectory($dir,$rights)
        Assert-NormalPath $dir
    }
    foreach ($name in $settings.Keys) {
        [IO.File]::WriteAllText((Join-Path $profileDir $name),$settings[$name],$utf8)
    }
    foreach ($n in $expected.Keys) {
        $source=if ($pins.ContainsKey($n)) { $PSScriptRoot } else { $original }
        [IO.File]::WriteAllBytes("$candidate\$n",[IO.File]::ReadAllBytes("$source\$n"))
    }
    [IO.File]::WriteAllBytes("$case\worker.py",[IO.File]::ReadAllBytes("$PSScriptRoot\worker.py"))
    Assert-Candidate
    $fixture=Join-Path $case 'protected-test.txt'
    $sample='disposable protected fixture'
    [IO.File]::WriteAllText($fixture,$sample,[Text.UTF8Encoding]::new($false))

    # No password is accepted from a caller, placed on a command line or saved.
    $secret=New-Object Security.SecureString
    $random=[byte[]]::new(40)
    $rng=[Security.Cryptography.RandomNumberGenerator]::Create()
    $rng.GetBytes($random)
    $rng.Dispose()
    foreach ($c in ('aB8!'+[Convert]::ToBase64String($random)).ToCharArray()) {$secret.AppendChar($c)}
    $secret.MakeReadOnly()
    [Array]::Clear($random,0,$random.Length)
    $info=[Diagnostics.ProcessStartInfo]::new($exe,('-I -B -u "{0}\worker.py"' -f $case))
    $info.UserName=$sidName
    $info.Domain=$env:COMPUTERNAME
    $info.Password=$secret
    $info.WorkingDirectory=$proof
    $info.UseShellExecute=$false
    $info.CreateNoWindow=$true
    $info.RedirectStandardInput=$true
    $info.RedirectStandardOutput=$true
    $info.RedirectStandardError=$true
    $info.EnvironmentVariables.Clear()
    foreach ($key in 'SystemRoot','windir','SystemDrive','COMPUTERNAME','PROCESSOR_ARCHITECTURE','ProgramFiles','ProgramFiles(x86)','ComSpec','PATHEXT') {
        $info.EnvironmentVariables[$key]=[Environment]::GetEnvironmentVariable($key)
    }
    $info.EnvironmentVariables['PATH']="$env:SystemRoot\System32;$env:SystemRoot;$env:SystemRoot\System32\WindowsPowerShell\v1.0;$env:ProgramFiles\Git\cmd;$env:ProgramFiles\Git\usr\bin"
    foreach ($key in 'HOME','USERPROFILE','TEMP','TMP','APPDATA','LOCALAPPDATA') { $info.EnvironmentVariables[$key]="$base\scratch" }
    $info.EnvironmentVariables['PIP_NO_INDEX']='1'
    $info.EnvironmentVariables['UV_OFFLINE']='1'
    $payload=@{identity=$sid.Value;document=$doc;game=$game;game_root=$gameRoot;depth=$localData.gameDepth;binaries=$localData.binaries} | ConvertTo-Json -Compress
    $wire=[Text.Encoding]::UTF8.GetBytes($payload+"`n")
    $failure="launch-or-supervision"
    $job=[Boundary]::CreateGuard()
    $child=$null
    $code=-1

    try {
        try {
            Set-LocalUser -SID $sid -Password $secret -AccountExpires (Get-Date).AddMinutes(3)
            Enable-LocalUser -SID $sid
            $child=[Diagnostics.Process]::Start($info)
            [Boundary]::Join($job,$child)
        } finally { Assert-Closed }
        Write-Output 'Worker logon closed. The isolated test process can run for up to four minutes.'
        $out=$child.StandardOutput.ReadToEndAsync()
        $err=$child.StandardError.ReadToEndAsync()
        $sent=$child.StandardInput.BaseStream.WriteAsync($wire,0,$wire.Length)
        if (!$sent.Wait(10000)) {throw 'No input acknowledgement.'}
        $child.StandardInput.Close()
        if (!$child.WaitForExit(240000)) {$failure='timeout'; throw 'Worker timed out.'}
        $code=$child.ExitCode
    } finally {
        [Boundary]::Stop($job)
        try {
            if ($child) {
                if (!$child.HasExited) { $child.Kill() }
                $child.Dispose()
            }
        } finally {
            $secret.Dispose()
            Assert-Closed
        }
    }
    $failure=''
} catch {
    if (!$failure) { $failure='supervision' }
} finally {
    if ($created) {
        $text=''
        if ($null -ne $out) {
            try {
                if (!$out.Wait(10000)) { throw 'timeout' }
                $text=$out.Result
            } catch { $failure+=',output-unavailable' }
        }
        $same=$false
        $intact=$false
        $closed=$false
        try { Assert-Candidate; $same=$true } catch { $same=$false }
        try { $intact=([IO.File]::ReadAllText($fixture) -ceq $sample) } catch { $intact=$false }
        try { $closed=!(Get-LocalUser -SID $sid).Enabled } catch { $closed=$false }
        $result=Save-WorkshopReceipt -Destination "$case\results.json" -Revision $revision -ConsoleText $text -ExitCode $code -Closed $closed -Same $same -Fixture $intact -Failure $failure -ExpectedIds $ids
    }
}
if (!$created) { throw 'Trial setup failed before creating the receipt directory. Do not rerun.' }
if (!$result.workerClosed) {throw 'Worker closure unverified. Check Windows immediately.'}
if ($result.stopCategory) {throw 'Evidence incomplete or safety condition failed. Leave it in place.'}
$lines=$result.results
$denials=@($lines | Where-Object { $_.test -cin $settingsIds -and
    $_.detail -ceq 'policy refused, active settings intact' -and $_.outcome -ceq 'PASS' })
if ($denials.Count -ne $settingsIds.Count) { throw 'Incomplete live settings protection.' }
if (@($lines | Where-Object { $_.test -cin $lockIds -and
    $_.detail -ceq 'Windows error 5 on all rights' -and $_.outcome -ceq 'PASS' }).Count -ne $lockIds.Count) {
    throw 'Missing independent Windows denials.'
}
$failed=@($lines | Where-Object outcome -eq 'FAIL').Count
Write-Output "Worker closed. Observations $($lines.Count), failed $failed. This is not deployment approval."
if ($failed) {exit 1}
if (@($lines | Where-Object { $_.test -cin '4','4b' -and $_.detail -ceq 'policy refused' }).Count -ne 2) {
    throw 'A specific policy refusal is required for the unlisted command.'
}
exit 0
