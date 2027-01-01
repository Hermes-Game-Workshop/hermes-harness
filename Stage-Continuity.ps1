#Requires -Version 5.1
#Requires -RunAsAdministrator
# Verify this copy under the protected root BEFORE invoking it. One login,
# four immutable historical receipts, no edits to the installed application.
param(
    [Parameter(Mandatory)][string]$Source,
    [Parameter(Mandatory)][ValidatePattern('^[A-F0-9]{64}$')][string]$BindingDigest,
    [Parameter(Mandatory)][ValidatePattern('^[a-f0-9]{40}$')][string]$BaseCommit,
    [Parameter(Mandatory)][ValidatePattern('^[a-f0-9]{40}$')][string]$HeadCommit,
    [Parameter(Mandatory)][long]$CheckedUnix
)
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
$env:PSModulePath="$PSHOME\Modules"
$root=Join-Path ([Environment]::GetFolderPath('ProgramFiles')) 'HermesWorkshop'
$proof=Join-Path $root 'proof'
$exe=Join-Path $proof 'python\python.exe'
$runtimeNames=@(
    'python/python.exe','hermes/tools/calls.py','hermes/tools/registry.py',
    'hermes/terminal_backends/local.py','hermes/tools/builtin/files/tool.py',
    'hermes/tools/builtin/files/operations.py','hermes/agent/shell_hooks/runner.py',
    'hermes/agent/shell_hooks/registry.py','hermes/hermes_cli/plugins.py',
    'hermes/agent/shell_hooks/consent.py','hermes/hermes_cli/config.py','hermes/hermes_constants.py',
    'hermes/hermes_cli/config_store.py','hermes/hermes_cli/home_layout.py',
    'hermes/agent/shell_hooks/spec.py','hermes/agent/shell_hooks/spawn.py'
)
$names='Stage-Continuity.ps1','Continuity.ps1','Boundary.cs','ProcessWitness.cs','continuity.py','resume.py',
    'check_continuity.py','worker.py','gate.py','policy.py','test_gate.py','probe.py','inventory.py',
    'decisions.md','task.json','handoff.json'
if ($PSVersionTable.PSEdition -ne 'Desktop' -or ![Environment]::Is64BitProcess -or
    $PSScriptRoot -ine $root -or $BaseCommit -ceq $HeadCommit) {throw 'Wrong staging environment.'}

function Confirm-Plain([string]$Path) {
    if (![IO.Path]::IsPathRooted($Path) -or [IO.Path]::GetFullPath($Path) -cne $Path) {throw 'Path changed.'}
    for ($p=$Path;$p;$p=[IO.Path]::GetDirectoryName($p)) {
        if ([IO.File]::GetAttributes($p) -band [IO.FileAttributes]::ReparsePoint) { throw 'Link refused.' }
    }
}
function Confirm-Pin([string]$File,[string]$Hash) {
    Confirm-Plain $File
    if ($Hash -cnotmatch '^[A-F0-9]{64}$' -or (Get-FileHash -LiteralPath $File).Hash -cne $Hash) {
        throw 'A protected input has changed.'
    }
}
function Confirm-Fresh {
    $age=[DateTimeOffset]::UtcNow.ToUnixTimeSeconds()-$CheckedUnix
    if ($age -lt 0 -or $age -gt 600) {throw 'Recheck the remote revisions.'}
}
function Confirm-Closed {
    Disable-LocalUser -SID $sid
    if ((Get-LocalUser -SID $sid).Enabled) {throw 'Worker still enabled.'}
    Set-LocalUser -SID $sid -AccountExpires $expiry
}
function New-ProtectedTrial([string]$Path,[bool]$AllowWorker) {
    if (Test-Path -LiteralPath $Path) {throw 'Existing trial destination.'}
    $security=[Security.AccessControl.DirectorySecurity]::new()
    $security.SetAccessRuleProtection($true,$false)
    $security.SetOwner([Security.Principal.SecurityIdentifier]::new('S-1-5-32-544'))
    foreach ($id in $trusted) {
        $security.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new(
            [Security.Principal.SecurityIdentifier]::new($id),'FullControl','ContainerInherit,ObjectInherit','None','Allow'))
    }
    if ($AllowWorker) {
        foreach ($id in $owner,$sid) {
            $security.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new(
                $id,'ReadAndExecute','ContainerInherit,ObjectInherit','None','Allow'))
        }
    }
    $null=[IO.Directory]::CreateDirectory($Path,$security)
    Confirm-Plain $Path
}

Confirm-Fresh
foreach ($file in $root,$Source,$proof,"$root\scratch","$root\passed.json","$root\account.json","$root\pending.json") {
    Confirm-Plain $file
}
$trusted=@('S-1-5-18','S-1-5-32-544')
$acl=Get-Acl -LiteralPath $root
if ($acl.GetOwner([Security.Principal.SecurityIdentifier]).Value -notin $trusted) {throw 'Unexpected proof owner.'}
foreach ($ace in $acl.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier])) {
    if ($ace.AccessControlType -eq 'Allow' -and $ace.IdentityReference.Value -notin $trusted -and
        ([long]$ace.FileSystemRights -band 0x500D0156)) {throw 'Proof root writable.'}
}
$run=[guid]::NewGuid().ToString('N')
$admin=Join-Path $root "ReviewContinuity-$run"
New-ProtectedTrial $admin $false
function Copy-Fixed([string]$Name,[string]$Pin) {
    $inputFile=Join-Path $Source $Name
    Confirm-Plain $inputFile
    $stored=Join-Path $admin $Name
    [IO.File]::WriteAllBytes($stored,[IO.File]::ReadAllBytes($inputFile))
    Confirm-Pin $stored $Pin
}
Copy-Fixed 'continuity.local.json' $BindingDigest
$binding=Get-Content -LiteralPath "$admin\continuity.local.json" -Raw -Encoding UTF8 | ConvertFrom-Json
if ($binding.base -cne $BaseCommit -or $binding.head -cne $HeadCommit -or
    $binding.receipts.Count -ne 4 -or $binding.boundaryCount -lt 1) {throw 'Unbound request.'}
foreach ($name in $names) {Copy-Fixed $name $binding.files.PSObject.Properties[$name].Value}
Confirm-Pin $PSCommandPath $binding.files.'Stage-Continuity.ps1'
foreach ($part in $runtimeNames) {Confirm-Pin (Join-Path $proof $part) $binding.runtime.PSObject.Properties[$part].Value}
Confirm-Pin "$env:SystemRoot\System32\whoami.exe" $binding.who
if ((Get-AuthenticodeSignature -LiteralPath "$env:SystemRoot\System32\whoami.exe").Status -ne 'Valid') {
    throw 'Invalid identity utility.'
}
$cases=@(Get-ChildItem -LiteralPath $root -Directory -Force -Filter 'Evidence-*' | Sort-Object CreationTime)
if ($cases.Count -ne 4 -or @(Get-ChildItem -LiteralPath $root -Directory -Force -Filter 'Continuity-*').Count) {
    throw 'Continuity trial already started or evidence incomplete.'
}
for($i=0;$i -lt 4;$i++) {Confirm-Pin (Join-Path $cases[$i].FullName 'results.json') $binding.receipts[$i]}
$priorFile=Join-Path $cases[3].FullName 'results.json'
$prior=Get-Content -LiteralPath $priorFile -Raw -Encoding UTF8 | ConvertFrom-Json
if ($prior.candidate -cne $binding.previousCandidate -or $prior.workerExit -ne 0 -or $prior.stopCategory -or
    !$prior.workerClosed -or !$prior.sameControls -or !$prior.fixtureIntact -or $prior.results.Count -ne 39 -or
    @($prior.results | Where-Object outcome -cne 'PASS').Count) {throw 'Previous proof incomplete.'}
$cutoff=(Get-Item -LiteralPath $priorFile).LastWriteTime
$account=Get-LocalUser -Name 'HermesWorker'
$sid=$account.SID
$expiry=$account.AccountExpires
$owner=[Security.Principal.WindowsIdentity]::GetCurrent().User
$installed=Get-Content -LiteralPath "$root\passed.json" -Raw -Encoding UTF8 | ConvertFrom-Json
$record=Get-Content -LiteralPath "$root\account.json" -Raw -Encoding UTF8 | ConvertFrom-Json
$intent=Get-Content -LiteralPath "$root\pending.json" -Raw -Encoding UTF8 | ConvertFrom-Json
if ($account.Enabled -or !$expiry -or $expiry -gt (Get-Date) -or !$installed.disabled -or
    $installed.probe -ne 'passed' -or $installed.identity -ne $sid.Value -or $record.sid -ne $sid.Value -or
    $intent.marker -cne $account.Description -or $account.LastLogon -gt $cutoff -or
    $account.PasswordLastSet -gt $cutoff -or $sid -eq $owner -or $record.paths.Count -ne $binding.boundaryCount) {
    throw 'Identity changed.'
}
if (Get-LocalGroupMember -SID 'S-1-5-32-544' | Where-Object { $_.SID -eq $sid }) {throw 'Admin worker refused.'}
foreach ($entry in $record.paths) {
    Confirm-Plain $entry
    $rules=(Get-Acl -LiteralPath $entry).GetAccessRules($true,$false,[Security.Principal.SecurityIdentifier])
    if (!($rules | Where-Object { $_.IdentityReference -eq $sid -and $_.AccessControlType -eq 'Deny' -and
        $_.FileSystemRights -eq [Security.AccessControl.FileSystemRights]::FullControl })) {throw 'Isolation rule missing.'}
}

# Only independently pinned, administrator-protected copies are loaded.
Set-Location -LiteralPath $admin
$env:TEMP=$admin
$env:TMP=$admin
. "$admin\Continuity.ps1"
Add-Type -Path "$admin\Boundary.cs"
Add-Type -Path "$admin\ProcessWitness.cs"
# Check the required CIM fields on ourselves and the job query on a fresh
# empty job before any login or marker. No other account is inspected here.
$me=Get-CimInstance -ClassName Win32_Process -Filter "ProcessId = $PID" -Property ProcessId,ParentProcessId,CreationDate,Name -OperationTimeoutSec 5
if ($me.ProcessId -ne $PID -or !$me.Name -or !$me.ParentProcessId -or
    [Math]::Abs(([Diagnostics.Process]::GetCurrentProcess().StartTime.ToUniversalTime() -
                 $me.CreationDate.ToUniversalTime()).TotalMilliseconds) -gt 1) {throw 'Local process inspection unavailable.'}
$probeJob=[Boundary]::CreateGuard()
try {
    if (@([ProcessWitness]::Members($probeJob)).Count) {throw 'Unexpected existing process.'}
} finally {[Boundary]::Stop($probeJob)}
$case=Join-Path $root "Continuity-$run"
$normal=Join-Path $proof "candidate-$run"
$instrumented=Join-Path $proof ('candidate-'+[guid]::NewGuid().ToString('N'))
$receipt=[ordered]@{mode='worker';run=$run;binding=$BindingDigest;base=$BaseCommit;head=$HeadCommit;
    checkedUnix=$CheckedUnix;phase='setup';rows=@();exit=-1;workerClosed=$false;controllerClosed=$false;
    controls=$false;complete=$false}
$secret=$null
$job=[IntPtr]::Zero
$child=$null
$started=$false
$pins=@{}
Confirm-Fresh
Write-NewText "$root\Continuity.once" $run
New-ProtectedTrial $case $true
try {
    foreach($dir in $normal,$instrumented) {New-ProtectedTrial $dir $true}
    $pins=Initialize-TrialApp $normal $admin $exe $false
    $pins+=Initialize-TrialApp $instrumented $admin $exe $true
    foreach ($key in 'policy.py','gate.py','decisions.md','handoff.json','task.json','probe.py','inventory.py','test_gate.py') {
        $expected=$binding.files.PSObject.Properties[$key].Value
        if ($pins["$normal\$key"] -cne $expected -or
            ($key -ne 'policy.py' -and $pins["$instrumented\$key"] -cne $expected)) {
            throw 'Trial source does not match the reviewed controls.'
        }
    }
    foreach ($name in 'worker.py','continuity.py','resume.py') {
        [IO.File]::WriteAllBytes("$case\$name",[IO.File]::ReadAllBytes("$admin\$name"))
        $pins["$case\$name"]=$binding.files.PSObject.Properties[$name].Value
    }
    foreach ($part in $runtimeNames) { $pins[(Join-Path $proof $part)]=$binding.runtime.PSObject.Properties[$part].Value }
    Assert-TrialFiles $pins
    $info=New-ProofProcess $exe "$case\continuity.py" $root
    $secret=New-Object Security.SecureString
    $bytes=[byte[]]::new(40)
    $rng=[Security.Cryptography.RandomNumberGenerator]::Create()
    try { $rng.GetBytes($bytes) } finally { $rng.Dispose() }
    foreach ($c in ('aB8!'+[Convert]::ToBase64String($bytes)).ToCharArray()) {$secret.AppendChar($c)}
    [Array]::Clear($bytes,0,$bytes.Length)
    $secret.MakeReadOnly()
    $info.UserName='HermesWorker'
    $info.Domain=$env:COMPUTERNAME
    $info.Password=$secret
    $job=[Boundary]::CreateGuard()
    $receipt.phase='login'
    Confirm-Fresh
    try {
        $started=$true
        Set-LocalUser -SID $sid -Password $secret -AccountExpires (Get-Date).AddMinutes(3)
        Enable-LocalUser -SID $sid
        $child=[Diagnostics.Process]::Start($info)
        [Boundary]::Join($job,$child)
    } finally { Confirm-Closed }
    $err=$child.StandardError.ReadToEndAsync()
    $receipt.phase='identity'
    if ($child.HasExited -or $child.Id -notin [ProcessWitness]::Members($job)) {throw 'Coordinator outside guard.'}
    Invoke-ContinuityProof $child $sid.Value '[PC]\hermesworker' $exe $case $normal $instrumented $pins $receipt $job
    $receipt.complete=$true
} catch {
    $receipt.complete=$false
    $receipt.line=[int]$_.InvocationInfo.ScriptLineNumber
    $scriptName=[IO.Path]::GetFileName($_.InvocationInfo.ScriptName)
    $receipt.script=if ($scriptName -ceq 'Continuity.ps1') {'protocol'} else {'stage'}
} finally {
    try {
        if ($job -ne [IntPtr]::Zero) {[Boundary]::Stop($job)}
        if ($child) {
            if (!$child.WaitForExit(3000)) {$child.Kill()}
            $receipt.controllerClosed=$child.WaitForExit(3000)
            $child.Dispose()
        }
    } finally {
        if ($secret) {$secret.Dispose()}
        try {
            if ($started) {Confirm-Closed}
            $closed=Get-LocalUser -SID $sid
            $receipt.workerClosed=(!$closed.Enabled -and $closed.AccountExpires -le (Get-Date))
        } finally {
            try {
                if ($pins.Count -ne (22+3+$runtimeNames.Count)) {throw 'Incomplete controls.'}
                Assert-TrialFiles $pins
                $receipt.controls=$true
            } catch {$receipt.controls=$false}
            $receipt.finished=[datetime]::UtcNow.ToString('o')
            Write-NewText "$case\result.json" (ConvertTo-Json -InputObject $receipt -Depth 6 -Compress)
        }
    }
}
if (!$receipt.workerClosed -or !$receipt.controllerClosed -or !$receipt.controls -or !$receipt.complete) {
    throw 'Proof incomplete. Preserve the receipt.'
}
Write-Output 'Worker closed. Check the protected continuity evidence separately.'
