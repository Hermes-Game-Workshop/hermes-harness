#Requires -Version 5.1
# Standard user only. Supply an already verified private COPY of the runtime.
param([Parameter(Mandatory)][string]$Fixture)
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
$identity=[Security.Principal.WindowsIdentity]::GetCurrent()
if ([Security.Principal.WindowsPrincipal]::new($identity).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'Never elevate a fixture.'
}
if ([IO.Path]::GetFileName($Fixture) -cne 'synthetic-continuity' -or
    [IO.Path]::GetFullPath($Fixture) -cne $Fixture) {throw 'Use a synthetic-continuity directory.'}
$program=Join-Path $Fixture 'Program Files'
$root=Join-Path $program 'HermesWorkshop'
$proof=Join-Path $root 'proof'
for ($p=$proof;$p;$p=[IO.Path]::GetDirectoryName($p)) {
    if ([IO.File]::GetAttributes($p) -band [IO.FileAttributes]::ReparsePoint) { throw 'Unsafe fixture.' }
}
if ($root -ieq "$env:ProgramFiles\HermesWorkshop" -or (Test-Path -LiteralPath "$root\account.json")) {throw 'No installed profiles.'}
$exe=Join-Path $proof 'python\python.exe'
$run=[guid]::NewGuid().ToString('N')
$normal=Join-Path $proof "candidate-$run"
$faults=Join-Path $proof ('candidate-'+[guid]::NewGuid().ToString('N'))
$case=Join-Path $root "Continuity-$run"
$scratch=Join-Path $root 'scratch'
$null=[IO.Directory]::CreateDirectory($scratch)
foreach($dir in $normal,$faults,$case) {
    if(Test-Path -LiteralPath $dir) {throw 'Fixture collision.'}
    $null=[IO.Directory]::CreateDirectory($dir)
}
$env:TEMP=$case
$env:TMP=$case
. "$PSScriptRoot\Continuity.ps1"
Add-Type -Path "$PSScriptRoot\Boundary.cs"
Add-Type -Path "$PSScriptRoot\ProcessWitness.cs"
$pins=Initialize-TrialApp $normal $PSScriptRoot $exe $false
$pins+=Initialize-TrialApp $faults $PSScriptRoot $exe $true
foreach ($name in 'worker.py','continuity.py','resume.py','test_continuity.py') {
    [IO.File]::Copy("$PSScriptRoot\$name","$case\$name",$false)
}
$receipt=[ordered]@{mode='fixture';run=$run;binding=('F'*64);base=('a'*40);head=('b'*40);
    checkedUnix=[DateTimeOffset]::UtcNow.ToUnixTimeSeconds();phase='setup';rows=@();exit=-1;
    workerClosed=$false;controllerClosed=$false;controls=$false;complete=$false}
$info=New-ProofProcess $exe "$case\test_continuity.py" $root
$info.EnvironmentVariables['ProgramFiles']=$program
$info.EnvironmentVariables['CONTINUITY_FIXTURE']='standard-user-only'
$job=[Boundary]::CreateGuard()
$proc=$null
try {
    $proc=[Diagnostics.Process]::Start($info)
    [Boundary]::Join($job,$proc)
    $err=$proc.StandardError.ReadToEndAsync()
    if ($proc.HasExited -or $proc.Id -notin [ProcessWitness]::Members($job)) {throw 'Coordinator outside guard.'}
    Invoke-ContinuityProof $proc $identity.User.Value 'fixture' $exe $case $normal $faults $pins $receipt $job
    Assert-TrialFiles $pins
    $receipt.controls=$true
    $receipt.complete=$true
    Write-Output "Synthetic cases $($receipt.rows.Count). No live login or worker acceptance."
} catch {
    Write-Output "Fixture stopped at $($receipt.phase), line $($_.InvocationInfo.ScriptLineNumber)."
    Write-Output $_.ScriptStackTrace.Replace($PSScriptRoot,'[review]')
    throw
} finally {
    [Boundary]::Stop($job)
    if ($proc) {$receipt.controllerClosed=$proc.WaitForExit(3000); $proc.Dispose()}
    $receipt.finished=[datetime]::UtcNow.ToString('o')
    Write-NewText "$case\result.json" (ConvertTo-Json -InputObject $receipt -Depth 6 -Compress)
}
