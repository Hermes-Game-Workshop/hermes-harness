#Requires -Version 5.1
#Requires -RunAsAdministrator
# The caller verifies this file against the separately reviewed Git revision
# in a protected location before invocation. Never elevate a working copy.
param(
    [Parameter(Mandatory)][string]$Source,
    [Parameter(Mandatory)][ValidatePattern('^[A-F0-9]{64}$')][string]$BindingDigest
)
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
$root=Join-Path ([Environment]::GetFolderPath('ProgramFiles')) 'HermesWorkshop'
if ($PSScriptRoot -ine $root -or $PSVersionTable.PSEdition -ne 'Desktop' -or
    ![Environment]::Is64BitProcess) {throw 'Use the protected staging copy.'}
foreach ($p in $root,$Source) {
    if (![IO.Path]::IsPathRooted($p) -or [IO.Path]::GetFullPath($p) -cne $p) {throw 'Invalid root.'}
    for ($parent=$p;$parent;$parent=[IO.Path]::GetDirectoryName($parent)) {
        if ([IO.File]::GetAttributes($parent) -band [IO.FileAttributes]::ReparsePoint) { throw 'Link refused.' }
    }
}
$trusted=@('S-1-5-18','S-1-5-32-544')
$acl=Get-Acl -LiteralPath $root
if ($acl.GetOwner([Security.Principal.SecurityIdentifier]).Value -notin $trusted) {throw 'Unexpected proof owner.'}
foreach ($ace in $acl.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier])) {
    if ($ace.AccessControlType -eq 'Allow' -and $ace.IdentityReference.Value -notin $trusted -and
        ([long]$ace.FileSystemRights -band 0x500D0156)) {throw 'Proof directory is writable outside administration.'}
}
$out=Join-Path $root ('Reviewed-'+[guid]::NewGuid().ToString('N'))
if (Test-Path -LiteralPath $out) {throw 'Unexpected existing folder.'}
$rights=[Security.AccessControl.DirectorySecurity]::new()
$rights.SetAccessRuleProtection($true,$false)
$rights.SetOwner([Security.Principal.SecurityIdentifier]::new('S-1-5-32-544'))
foreach ($id in $trusted) {
    $rights.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new(
        [Security.Principal.SecurityIdentifier]::new($id),'FullControl','ContainerInherit,ObjectInherit','None','Allow'))
}
$null=[IO.Directory]::CreateDirectory($out,$rights)
function Copy-ReviewedFile([string]$Name,[string]$Digest) {
    $src=Join-Path $Source $Name
    $dst=Join-Path $out $Name
    if ($Digest -cnotmatch '^[0-9A-F]{64}$' -or
        ([IO.File]::GetAttributes($src) -band [IO.FileAttributes]::ReparsePoint)) {throw 'Invalid staged input.'}
    # Create a new file with the protected parent's permissions. No alternate streams.
    [IO.File]::WriteAllBytes($dst,[IO.File]::ReadAllBytes($src))
    if ((Get-FileHash -LiteralPath $dst -Algorithm SHA256).Hash -cne $Digest) {throw 'Private package changed.'}
}
Copy-ReviewedFile 'retest.local.json' $BindingDigest
$binding=Get-Content -LiteralPath "$out\retest.local.json" -Raw -Encoding UTF8 | ConvertFrom-Json
Copy-ReviewedFile 'manifest.json' $binding.manifest
$package=Get-Content -LiteralPath "$out\manifest.json" -Raw -Encoding UTF8 | ConvertFrom-Json
foreach ($name in 'Stage-Retest.ps1','Run-Retest.cmd','Retest.ps1','Boundary.cs','worker.py','gate.py',
                  'policy.py','check_evidence.py','inventory.py','probe.py','test_gate.py','decisions.md',
                  'task.json','handoff.json') {
    Copy-ReviewedFile $name $package.files.PSObject.Properties[$name].Value
}
if ((Get-FileHash -LiteralPath $PSCommandPath).Hash -cne $package.files.'Stage-Retest.ps1') {
    throw 'Staging revision changed.'
}
Set-Location -LiteralPath $out
& "$out\Run-Retest.cmd"
exit $LASTEXITCODE
