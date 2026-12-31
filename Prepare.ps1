# Run unelevated. Only tracked public sources and locked wheels enter the kit.
#Requires -Version 5.1
param(
    [Parameter(Mandatory)][string]$Source,
    [Parameter(Mandatory)][string]$Uv,
    [Parameter(Mandatory)][string]$Destination
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$pin = 'd8778557d325ba4ad5c7da02ec9717c7e7b72e66'
$destination = [IO.Path]::GetFullPath($Destination)
if (Test-Path -LiteralPath $destination) { throw 'Use a fresh private build folder.' }
$null = New-Item -ItemType Directory -Path $destination
$runtime = Join-Path $destination 'runtime'
$app = Join-Path $runtime 'app'
$null = New-Item -ItemType Directory -Path $app -Force
Add-Type -AssemblyName System.IO.Compression.FileSystem
function Assert-ToolResult {
    if ($LASTEXITCODE -ne 0) { throw 'Dependency preparation failed.' }
}
if ((git -C $Source rev-parse HEAD) -ne $pin) { throw 'This adapter requires the pinned Hermes version.' }
$folders = 'acp_adapter','agent','approval','assets','bots','browser','cron','gateway','hermes_agent',
    'hermes_cli','hermes_platform','hermes_sdk','hermes_secret_port','locales','persistence','plugins',
    'pm','providers','session_rules','speech','terminal_backends','tools','tui_gateway','utils'
$files = git -C $Source ls-tree --name-only $pin | Where-Object {
    ($_.EndsWith('.py') -or $_ -in 'LICENSE','pyproject.toml','README.md','uv.lock') -and $_ -ne 'setup.py'
}
Assert-ToolResult
$zip = Join-Path $destination 'public-source.zip'
git -C $Source archive --format=zip --output=$zip $pin -- $folders $files
Assert-ToolResult
[IO.Compression.ZipFile]::ExtractToDirectory($zip, "$runtime\hermes")
& $Uv python install --no-config 3.14.9 --no-bin --no-registry --install-dir "$destination\interpreters"
Assert-ToolResult
$python = "$destination\interpreters\cpython-3.14.9-windows-x86_64-none"
if ((Get-Item -LiteralPath $python).Attributes -band [IO.FileAttributes]::ReparsePoint) {throw 'Unexpected Python link.'}
[IO.Directory]::Move($python, "$runtime\python")
$exe = "$runtime\python\python.exe"
& $Uv export --no-config --directory "$runtime\hermes" --frozen --no-dev --no-emit-project --no-header --no-annotate --output-file "$destination\locked.txt" | Out-Null
Assert-ToolResult
& $Uv pip install --no-config --quiet --no-build --no-deps --require-hashes --link-mode copy -r "$destination\locked.txt" --python $exe --target "$runtime\python\Lib\site-packages"
Assert-ToolResult
foreach ($file in 'gate.py','policy.py','probe.py','inventory.py','task.json','decisions.md','handoff.json','test_gate.py') {
    Copy-Item -LiteralPath (Join-Path $PSScriptRoot $file) -Destination $app
}
foreach ($file in 'Boundary.cs','Setup.ps1','Run-Setup.cmd') {
    Copy-Item -LiteralPath (Join-Path $PSScriptRoot $file) -Destination $destination
}
& $exe -I -B "$app\gate.py"
Assert-ToolResult
& $exe -I -B "$app\test_gate.py"
Assert-ToolResult
if (Get-ChildItem -LiteralPath $runtime -Recurse -Force -Attributes ReparsePoint) { throw 'Unexpected runtime link.' }
[IO.Compression.ZipFile]::CreateFromDirectory($runtime, "$destination\runtime.zip")
Write-Output 'Runtime prepared. Supply the private paths in local.json before using Setup.ps1.'
