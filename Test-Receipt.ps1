#Requires -Version 5.1
# Run only in a trusted review copy. Test the formatter with synthetic inputs.
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
$tokens=$null
$errors=$null
$tree=[Management.Automation.Language.Parser]::ParseFile(
    "$PSScriptRoot\Retest.ps1",[ref]$tokens,[ref]$errors)
if ($errors.Count) {throw 'Supervisor syntax error.'}
$func=@($tree.FindAll({param($node)
    $node -is [Management.Automation.Language.FunctionDefinitionAst] -and
    $node.Name -ceq 'Save-WorkshopReceipt'
},$true))
if ($func.Count -ne 1) {throw 'Missing formatter.'}
. ([scriptblock]::Create($func[0].Extent.Text))
$row='EVIDENCE {"test":"2e1","tool":"patch","request":"synthetic","whoami":"[PC]\\hermesworker","outcome":"FAIL","detail":"unexpected change"}'
$trials=@(
    @{same=$false; code=0; failure=''; text=$row; expect='controls-changed-or-unverified'},
    @{same=$true; code=-1; failure='timeout'; text=$row; expect='timeout'},
    @{same=$true; code=0; failure=''; text=($row+"`nEVIDENCE {malformed"); expect='invalid-row'},
    @{same=$true; code=1; failure=''; text=($row+"`nSTOP unknown_private_detail"); expect='other'}
)
foreach ($trial in $trials) {
    $target=Join-Path ([IO.Path]::GetTempPath()) ('workshop-'+[guid]::NewGuid().ToString('N')+'.json')
    $receipt=Save-WorkshopReceipt -Destination $target -Revision ('A'*64) -ConsoleText $trial.text -ExitCode $trial.code -Closed $true -Same $trial.same -Fixture $true -Failure $trial.failure -ExpectedIds @('2e1')
    try {
        $raw=Get-Content -LiteralPath $target -Raw -Encoding UTF8
        $written=$raw | ConvertFrom-Json
        if ($written.sameControls -ne $trial.same -or !$written.stopCategory.Contains($trial.expect) -or
            $written.results.Count -ne 1 -or $written.results[0].outcome -cne 'FAIL' -or
            $raw.Contains('unknown_private_detail') -or $raw.Contains('malformed')) {
            throw 'A failure receipt was lost, exposed or mislabelled.'
        }
    } finally { [IO.File]::Delete($target) }
}
Write-Output 'Four synthetic failure receipts passed.'
