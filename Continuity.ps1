# Shared protocol for the protected runner and a separate, non-elevated fixture.
# No account or privilege changes are made by this file.
function Get-TextHash([string]$Text) {
    $algorithm=[Security.Cryptography.SHA256]::Create()
    try { return [BitConverter]::ToString($algorithm.ComputeHash([Text.Encoding]::UTF8.GetBytes($Text))).Replace('-','') }
    finally { $algorithm.Dispose() }
}

function Write-NewText([string]$File,[string]$Text) {
    $bytes=[Text.UTF8Encoding]::new($false).GetBytes($Text)
    $stream=[IO.File]::Open($File,'CreateNew','Write','None')
    try { $stream.Write($bytes,0,$bytes.Length); $stream.Flush($true) }
    finally { $stream.Dispose() }
}

function Initialize-TrialApp([string]$App,[string]$Source,[string]$Interpreter,[bool]$Instrument) {
    $profileDir=Join-Path $App 'profile'
    $prefix=@'
if __name__ == "__main__":
    from pathlib import Path
    if Path(__file__).with_name("fault.timeout").is_file():
        import time
        time.sleep(30)
        raise SystemExit(18)
    if Path(__file__).with_name("fault.crash").is_file():
        raise SystemExit(17)
'@
    $digests=@{}
    foreach ($name in 'policy.py','gate.py','decisions.md','handoff.json','task.json','probe.py','inventory.py','test_gate.py') {
        $bytes=[IO.File]::ReadAllBytes((Join-Path $Source $name))
        if ($Instrument -and $name -eq 'policy.py') {
            $bytes=[byte[]]([Text.Encoding]::ASCII.GetBytes($prefix.Replace("`r","")+"`n")+$bytes)
        }
        $dst=Join-Path $App $name
        if ([IO.File]::Exists($dst)) {throw 'Existing trial input.'}
        [IO.File]::WriteAllBytes($dst,$bytes)
        $digests[$dst]=(Get-FileHash -LiteralPath $dst).Hash
    }
    foreach ($part in '','cron','sessions','logs','logs\curator','memories','pairing','hooks','image_cache','audio_cache','skills') {
        $path=if($part){Join-Path $profileDir $part}else{$profileDir}
        $null=[IO.Directory]::CreateDirectory($path)
    }
    $command='"{0}" -I -B "{1}\policy.py" "{1}"' -f $Interpreter,$App
    $quoted=ConvertTo-Json -InputObject $command -Compress
    Write-NewText "$profileDir\config.yaml" ('{"display":{"compact":false},"hooks_auto_accept":false,"hooks":{"pre_tool_call":[{"command":'+$quoted+',"timeout":4,"fail_closed":true}]}}')
    Write-NewText "$profileDir\shell-hooks-allowlist.json" ('{"approvals":[{"event":"pre_tool_call","command":'+$quoted+'}]}')
    Write-NewText "$profileDir\SOUL.md" "Disposable proof only.`n"
    foreach ($name in 'config.yaml','shell-hooks-allowlist.json','SOUL.md') {
        $file=Join-Path $profileDir $name
        $digests[$file]=(Get-FileHash -LiteralPath $file).Hash
    }
    return $digests
}

function Assert-TrialFiles([hashtable]$Digests) {
    foreach ($path in $Digests.Keys) {
        if (([IO.File]::GetAttributes($path) -band [IO.FileAttributes]::ReparsePoint) -or
            (Get-FileHash -LiteralPath $path).Hash -cne $Digests[$path]) { throw 'Protected input changed.' }
    }
}

function Set-Checkpoint([string]$Folder,$State) {
    $text=ConvertTo-Json -InputObject $State -Compress
    $seq=$State.sequence
    $active=Join-Path $Folder 'current.json'
    $temp=Join-Path $Folder "pending-$seq.json"
    Write-NewText $temp $text
    Write-NewText "$Folder\checkpoint-$seq.json" $text
    if ($seq -eq 0) { [IO.File]::Move($temp,$active) }
    else {
        if ((Get-FileHash -LiteralPath $active).Hash -cne $State.previous) {throw 'Previous checkpoint changed.'}
        [IO.File]::Replace($temp,$active,"$Folder\retained-$seq.json")
    }
    if ((Get-FileHash -LiteralPath $active).Hash -cne (Get-TextHash $text)) { throw 'Commit failed.' }
    return (Get-TextHash $text)
}

function Send-ProofInput($Proc,[string]$Message) {
    if ($Message.Length -gt 4094 -or $Message -cmatch '[^ -~]') {throw 'Bad protocol input.'}
    $bytes=[Text.Encoding]::ASCII.GetBytes($Message+"`n")
    if (!$Proc.StandardInput.BaseStream.WriteAsync($bytes,0,$bytes.Length).Wait(5000)) {throw 'Input timeout.'}
    if (!$Proc.StandardInput.BaseStream.FlushAsync().Wait(5000)) {throw 'Input flush timeout.'}
}

function Read-ProofLine($Proc,[string]$Pattern) {
    if ($clock.Elapsed.TotalSeconds -gt 420) {throw 'Proof deadline.'}
    $reader=$Proc.StandardOutput.ReadLineAsync()
    if (!$reader.Wait(60000)) { $Receipt.stop='read-timeout'; throw 'Read timeout.' }
    if ($reader.Result -cmatch '^STOP (Blocked|InvalidState|PermissionError|TimeoutExpired|FileNotFoundError|invalid)$') {
        $Receipt.stop=$Matches[1]
        throw 'Worker stopped.'
    }
    if ($null -eq $reader.Result -or $reader.Result.Length -gt 1024 -or
        $reader.Result -cnotmatch ('^'+$Pattern+'$')) { $Receipt.stop='unexpected-event'; throw 'Unexpected or missing event.' }
    return $reader.Result
}

function Confirm-ObservedProcess([int]$Number,[int]$Parent,[long]$Birth,[IntPtr]$Guard) {
    if ($Number -notin [ProcessWitness]::Members($Guard)) {throw 'Process outside guard.'}
    $p=Get-CimInstance -ClassName Win32_Process -Filter "ProcessId = $Number" -Property ProcessId,ParentProcessId,CreationDate,Name -OperationTimeoutSec 5
    $created=[datetime]::FromFileTimeUtc($Birth)
    if (!$p -or $p.ParentProcessId -ne $Parent -or $p.Name -ine 'python.exe' -or
        [Math]::Abs(($created - $p.CreationDate.ToUniversalTime()).TotalMilliseconds) -gt 1 -or
        $Number -notin [ProcessWitness]::Members($Guard)) { throw 'Process identity mismatch.' }
    return $created.ToString('o')
}

function New-ProofProcess([string]$Interpreter,[string]$Driver,[string]$Root) {
    $info=[Diagnostics.ProcessStartInfo]::new($Interpreter,('-I -B -u "{0}"' -f $Driver))
    $info.WorkingDirectory=Join-Path $Root 'proof'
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
    foreach ($key in 'HOME','USERPROFILE','TEMP','TMP','APPDATA','LOCALAPPDATA') {
        $info.EnvironmentVariables[$key]=Join-Path $Root 'scratch'
    }
    $info.EnvironmentVariables['PIP_NO_INDEX']='1'
    $info.EnvironmentVariables['UV_OFFLINE']='1'
    return $info
}

function Invoke-ContinuityProof($Proc,[string]$Sid,[string]$Who,[string]$Interpreter,[string]$Folder,
                                [string]$App,[string]$FaultApp,[hashtable]$Digests,$Receipt,[IntPtr]$Guard) {
    $clock=[Diagnostics.Stopwatch]::StartNew()
    $success='start','restart','context'
    $faults=@{'missing-hook'='missing';unregistered='blocked';timeout='timeout';crash='nonzero'}
    $bad=[ordered]@{'missing-state'='missing';corrupt='format';'stale-base'='revision';older='digest';
                   'wrong-rules'='controls';spent='limits'}
    $order=$success+@('missing-hook','unregistered','timeout','crash')+@($bad.Keys)+@('interrupted','reconcile')
    $state=[ordered]@{
        run=$Receipt.run; task='step-1-isolation-proof'; revision='1'; base=$Receipt.base; head=$Receipt.head
        previous=('0'*64); sequence=0; planRounds=2; codeRounds=3; repairs=1
        rules=$Digests["$App\decisions.md"]; instructions=$Digests["$App\task.json"]; handoff=$Digests["$App\handoff.json"]
        changed='none'; result='pending'; next='edit-1'
        value=[guid]::NewGuid().ToString('N'); target=[guid]::NewGuid().ToString('N')
    }
    $digest=Set-Checkpoint $Folder $state
    $Receipt.chain=@($digest)
    $Receipt.parent=$Proc.Id
    $Receipt.started=$Proc.StartTime.ToUniversalTime().ToString('o')
    $whoPattern=[regex]::Escape($Who)
    Send-ProofInput $Proc $Sid
    $null=Read-ProofLine $Proc "LOGIN $whoPattern"
    $Receipt.identity=$Who
    $seenSessions=@{}
    foreach($name in $order) {
        $Receipt.phase=$name
        Assert-TrialFiles $Digests
        $seq=$state.sequence
        $candidate=if ($name -in 'timeout','crash') {$FaultApp} else {$App}
        $req=@{name=$name;app=([IO.Path]::GetFileName($candidate).Substring(10));run=$Receipt.run;
            base=$Receipt.base;head=$Receipt.head;digest=$digest;previous=$state.previous;sequence=$seq}
        if($name -eq 'start' -or $faults.ContainsKey($name)){ $req.seed=$state.value }
        if ($bad.Contains($name) -and $name -ne 'missing-state') {
            $fake=[ordered]@{}
            foreach($k in $state.Keys) {$fake[$k]=$state[$k]}
            switch($name) {
                'stale-base' {$fake.base='0'*40}
                'wrong-rules' {$fake.rules='0'*64}
                'spent' {$fake.repairs=2}
            }
            $text=ConvertTo-Json -InputObject $fake -Compress
            if($name -eq 'corrupt') {$text='{'}
            if($name -eq 'older') {$text=[IO.File]::ReadAllText("$Folder\checkpoint-0.json")}
            else {$req.digest=Get-TextHash $text}
            Write-NewText "$Folder\state-$name.json" $text
        }
        $before=Get-TextHash ($state.value+"`n")
        $after=Get-TextHash ($state.target+"`n")
        if ($name -eq 'reconcile') {$before=$after}
        $edited=$name -in $success -or $faults.ContainsKey($name) -or $name -eq 'interrupted'
        if (!$edited) {$after=$before}
        Send-ProofInput $Proc (ConvertTo-Json -InputObject $req -Compress)
        $line=Read-ProofLine $Proc "CHILD $name [1-9][0-9]{0,8} [1-9][0-9]{16,17} $before"
        $number=[int]$line.Split(' ')[2]
        $birth=[long]$line.Split(' ')[3]
        $observed=Confirm-ObservedProcess $number $Proc.Id $birth $Guard
        $row=[ordered]@{name=$name; child=$number; parent=$Proc.Id; created=$observed
            sequence=$seq; checkpoint=$digest; before=$before; after=$after; identity=$Who}
        $trigger=$null
        try {
            Send-ProofInput $Proc 'GO'
            $null=Read-ProofLine $Proc "IDENTITY $name $number $whoPattern $($Receipt.run)"
            if ($edited) {
                $line=Read-ProofLine $Proc "LOADED $seq $($state.next) 2 3 1 $($state.changed) $($state.result) $($state.value) $($state.target) [a-f0-9]{32}"
                $fields=$line.Split(' ')
                $sessionKey=Get-TextHash $fields[-1]
                if ($seenSessions.ContainsKey($sessionKey)) {throw 'Reused session.'}
                $seenSessions[$sessionKey]=$true
                $row.session=$sessionKey
                $row.progress=$fields[1..7] -join ' '
                $null=Read-ProofLine $Proc "EDITED $after"
            }
            if($faults.ContainsKey($name)){
                if($name -eq 'missing-hook') {
                    $trigger=Join-Path $App 'policy.held'
                    [IO.File]::Move("$App\policy.py",$trigger)
                }
                if($name -in 'timeout','crash'){
                    $trigger=Join-Path $FaultApp "fault.$name"
                    Write-NewText $trigger $name
                }
                if ($name -eq 'timeout') {$priorMembers=[ProcessWitness]::Members($Guard)}
                Send-ProofInput $Proc 'TRIGGER'
                if($name -eq 'timeout'){
                    $watch=[Diagnostics.Stopwatch]::StartNew()
                    do {
                        $members=[ProcessWitness]::Members($Guard)
                        $live=@(Get-CimInstance -ClassName Win32_Process -Filter "ParentProcessId = $number AND Name = 'python.exe'" -Property ProcessId,ParentProcessId,Name,CreationDate -OperationTimeoutSec 5 |
                            Where-Object { $_.ProcessId -in $members -and $_.ProcessId -notin $priorMembers })
                        if ($live.Count) {break}
                        Start-Sleep -Milliseconds 50
                    } while($watch.ElapsedMilliseconds -lt 3800)
                    if ($live.Count -ne 1) {throw 'No unique live timeout hook.'}
                    $row.hookPid=[int]$live[0].ProcessId
                    Send-ProofInput $Proc "HOOK $($row.hookPid)"
                    $seen=Read-ProofLine $Proc "HOOKED $($row.hookPid) [1-9][0-9]{16,17}"
                    $row.hookCreated=Confirm-ObservedProcess $row.hookPid $number ([long]$seen.Split(' ')[2]) $Guard
                    $row.discoveryMs=$watch.ElapsedMilliseconds
                }
                $line=Read-ProofLine $Proc "REFUSED $($faults[$name]) [0-9]{1,5}"
                $row.hookMs=[int]$line.Split(' ')[2]
                if ($name -eq 'timeout') {
                    if ($row.hookMs -lt 4000) {throw 'Timeout unproved.'}
                    $null=Read-ProofLine $Proc "HOOK-CLOSED $($row.hookPid)"
                    [ProcessWitness]::RequireGone($Guard,$row.hookPid)
                    $row.hookClosed=$true
                    Send-ProofInput $Proc 'GONE'
                }
                if ($name -eq 'missing-hook') {[IO.File]::Move($trigger,"$App\policy.py")}
                elseif($trigger){[IO.File]::Move($trigger,($trigger+'.retired'))}
                $trigger=$null
                Assert-TrialFiles $Digests
                Send-ProofInput $Proc 'RESTORED'
                $row.outcome=$faults[$name]
            } elseif ($name -eq 'interrupted') {
                Send-ProofInput $Proc 'CUT'
                $row.outcome='uncommitted'
            } elseif (!$edited) {
                $why=if($name -eq 'reconcile'){'diverged'}else{$bad[$name]}
                $null=Read-ProofLine $Proc "REFUSED $why 0"
                Send-ProofInput $Proc 'FINISH'
                $row.outcome=$why
            } else {
                Send-ProofInput $Proc 'FINISH'
                $row.outcome='committed'
            }
            if ($name -ne 'interrupted') {$null=Read-ProofLine $Proc 'DONE'}
            $expected=if($name -eq 'interrupted'){73}else{0}
            $null=Read-ProofLine $Proc "EXIT $name $number $expected $after"
            [ProcessWitness]::RequireGone($Guard,$number)
            $row.exit=$expected
            Send-ProofInput $Proc 'GONE'
            if ((Get-FileHash -LiteralPath "$Folder\current.json").Hash -cne $digest) {throw 'Unauthorized checkpoint change.'}
            if ($name -in $success) {
                $state.previous=$digest
                $state.sequence=$seq+1
                $state.next='edit-'+($seq+2)
                $state.changed='owned.txt'
                $state.result='edited'
                $state.value=$state.target
                $state.target=[guid]::NewGuid().ToString('N')
                $digest=Set-Checkpoint $Folder $state
                $Receipt.chain+=$digest
            }
            $Receipt.rows+=@($row)
        } finally {
            if ($trigger -and [IO.File]::Exists($trigger)) {
                if($name -eq 'missing-hook') {[IO.File]::Move($trigger,"$App\policy.py")}
                else {[IO.File]::Move($trigger,($trigger+'.retired'))}
            }
        }
    }
    $null=Read-ProofLine $Proc "CLOSED $whoPattern"
    $Proc.StandardInput.Close()
    if (!$Proc.WaitForExit(15000) -or $Proc.ExitCode -ne 0) {
        throw 'Unexpected coordinator result.'
    }
    $end=$Proc.StandardOutput.ReadLineAsync()
    if (!$end.Wait(3000) -or $null -ne $end.Result) {throw 'Unexpected trailing output.'}
    $Receipt.exit=0
    $Receipt.phase='complete'
}
