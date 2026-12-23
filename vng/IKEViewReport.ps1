<#
.SYNOPSIS
  Offline IKEv2 HTML report for Check Point iked text logs.
.EXAMPLE
  .\New-IKEViewReport.ps1 -LogPath C:\Temp\iked1.elg -OutputPath C:\Temp\IKE-Report.html -OpenReport
.NOTES
  Works with Windows PowerShell 5.1 and PowerShell 7. No external modules.
  A text-log analyzer, not a packet decoder. Peer attribution requires directional evidence.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory=$true)][string]$LogPath,
    [string]$OutputPath = '.\IKEv2-Report.html',
    [switch]$OpenReport,
    [int]$MaxEvidencePerPeer = 250
)
$ErrorActionPreference = 'Stop'
if (-not (Test-Path -LiteralPath $LogPath -PathType Leaf)) { throw "Log file not found: $LogPath" }
$source = (Resolve-Path -LiteralPath $LogPath).ProviderPath
$destination = [System.IO.Path]::GetFullPath($OutputPath)
if ($MaxEvidencePerPeer -lt 10) { $MaxEvidencePerPeer = 10 }
function Html([object]$Value) { return [System.Net.WebUtility]::HtmlEncode([string]$Value) }
function New-Peer([string]$Ip) {
    return [pscustomobject]@{
        IP=$Ip; Name=''; Community=''; LocalIP=''; Initiator='Unknown';
        Methods='Not observed'; Auth='Not observed'; NAT='Not observed'; Lifetime='Not observed'; Rekey='Not observed';
        IKEPairs=(New-Object 'System.Collections.Generic.HashSet[string]');
        Events=(New-Object 'System.Collections.Generic.List[object]');
        Phase2=(New-Object 'System.Collections.Generic.List[object]');
        Proposals=(New-Object 'System.Collections.Generic.List[object]');
        Errors=(New-Object 'System.Collections.Generic.List[object]')
    }
}
$peers = @{}
function Get-Peer([string]$Ip) {
    if (-not $peers.ContainsKey($Ip)) { $peers[$Ip] = New-Peer $Ip }
    return $peers[$Ip]
}
function Add-Evidence($Peer,[int]$LineNo,[string]$Stamp,[string]$Direction,[string]$Kind,[string]$Text) {
    if ($Peer.Events.Count -ge $MaxEvidencePerPeer) { return }
    $Peer.Events.Add([pscustomobject]@{ Line=$LineNo; Time=$Stamp; Direction=$Direction; Kind=$Kind; Text=$Text.Trim() })
}
$lineNo = 0; $currentIP = ''; $currentDirection = 'Unknown'; $currentExchange = ''; $currentSpi = ''
$allErrors = 0
$reader = [System.IO.File]::OpenText($source)
try {
    while (($line = $reader.ReadLine()) -ne $null) {
        $lineNo++
        $stamp = ''
        if ($line -match '\[(\d{1,2}\s+\w+\s+\d{2}:\d{2}:\d{2})\]') { $stamp=$Matches[1] }
        # A new packet or exchange updates attribution context. Never treat an SA's methods as a peer proposal.
        if ($line -match 'Received NAT-T.*?from\s+(\d{1,3}(?:\.\d{1,3}){3})') {
            $currentIP=$Matches[1]; $currentDirection='Remote -> Check Point'; $null=Get-Peer $currentIP
        } elseif ($line -match 'createResponderExchange:.*?peer:\s*(\d{1,3}(?:\.\d{1,3}){3})') {
            $currentIP=$Matches[1]; $currentDirection='Remote -> Check Point'; $null=Get-Peer $currentIP
        } elseif ($line -match 'Sent \d+ bytes using NAT-T.*?to\s+(\d{1,3}(?:\.\d{1,3}){3})') {
            $currentIP=$Matches[1]; $currentDirection='Check Point -> Remote'; $null=Get-Peer $currentIP
        } elseif ($line -match 'peer:\s*\(ext addr:\s*(\d{1,3}(?:\.\d{1,3}){3})') {
            $currentIP=$Matches[1]; $null=Get-Peer $currentIP
        } elseif ($line -match 'FindCommonCommunity:.*?IPv4 addr=(\d{1,3}(?:\.\d{1,3}){3})') {
            $currentIP=$Matches[1]; $null=Get-Peer $currentIP
        }
        if (-not $currentIP) { continue }
        $p=Get-Peer $currentIP
        if ($line -match 'Found common community.*?\(([^()]+)\) for (\S+)') { $p.Community=$Matches[1]; $p.Name=$Matches[2] }
        if ($line -match 'my_ip:\s*(\d{1,3}(?:\.\d{1,3}){3})' -and $Matches[1] -ne '0.0.0.0') { $p.LocalIP=$Matches[1] }
        if ($line -match 'SPIs:\s*I=([0-9a-f]+);\s*R=([0-9a-f]+)') {
            $currentSpi="$($Matches[1]) / $($Matches[2])"; $null=$p.IKEPairs.Add($currentSpi)
            if ($line -match 'initiator=peer') { $p.Initiator='Remote peer' }
        }
        if ($line -match 'Methods:\s*(.+)$') {
            $p.Methods=$Matches[1].Trim()
            Add-Evidence $p $lineNo $stamp 'Established SA' 'Negotiated IKE algorithms' $line
            continue
        }
        if ($line -match 'Authenticated:\s*(Yes|No)\s*\(([^)]+)\)') {
            $p.Auth="$($Matches[1]) ($($Matches[2]))"
            Add-Evidence $p $lineNo $stamp 'Established SA' 'Authentication' $line
        }
        if ($line -match 'NAT-T=(Yes|No)') { $p.NAT=$Matches[1] }
        if ($line -match 'vpn1SADB::storeIkeSA: timeout:\s*(\d+)') {
            $p.Lifetime="$($Matches[1]) seconds (local IKE SA timeout)"
            Add-Evidence $p $lineNo $stamp 'Local SA database' 'IKE timeout' $line
        }
        if ($line -match 'Rekey by:\s*(.+)$') { $p.Rekey=$Matches[1].Trim() }
        if ($line -match 'ex type:\s*(\d+)') {
            $ex = switch ($Matches[1]) { '34' {'IKE_SA_INIT'} '35' {'IKE_AUTH'} '36' {'CREATE_CHILD_SA'} '37' {'INFORMATIONAL'} default {"Exchange type $($Matches[1])"} }
            $currentExchange=$ex
            $currentDirection=if ($line -match 'New incoming request') {'Remote -> Check Point'} else {$currentDirection}
            Add-Evidence $p $lineNo $stamp $currentDirection $ex $line
        }
        if ($line -match 'New incoming request from original initiator') { $currentDirection='Remote -> Check Point' }
        if ($line -match 'Original responder creating new outgoing response') { $currentDirection='Check Point -> Remote' }
        if ($line -match 'ikeExchangeFlowHandler::getOrder:.*?exchange type\s+(.+?)\s+as\s+(responder|initiator)') {
            $currentExchange=$Matches[1]
            Add-Evidence $p $lineNo $stamp $currentDirection "Exchange: $currentExchange" $line
        }
        if ($line -match '(?i)NO_PROPOSAL_CHOSEN|TS_UNACCEPTABLE|AUTHENTICATION_FAILED|INVALID_KE_PAYLOAD|failed to negotiate|negotiation failed') {
            $allErrors++
            $p.Errors.Add([pscustomobject]@{Line=$lineNo;Text=$line.Trim()})
            Add-Evidence $p $lineNo $stamp $currentDirection 'Error / notify' $line
            continue
        }
        # Candidate proposals are deliberately NOT called negotiated until selected/accepted evidence appears.
        if ($line -match '(?i)\b(proposal|transform|selected|accepted|offered)\b' -and $line -match '(?i)\b(AES|SHA|HMAC|MODP|GROUP|ESP|ENCR|INTEG|PRF|DH)\b') {
            if ($p.Proposals.Count -lt 100) {
                $p.Proposals.Add([pscustomobject]@{Line=$lineNo;Time=$stamp;Direction=$currentDirection;Exchange=$currentExchange;Text=$line.Trim()})
            }
            Add-Evidence $p $lineNo $stamp $currentDirection 'Proposal candidate' $line
        }
        if ($line -match '(?i)\b(CREATE_CHILD_SA|CHILD_SA|childSA|ESP SPI|TSi|TSr|traffic selector|PFS|IPsec SA)\b') {
            if ($p.Phase2.Count -lt 100) {
                $p.Phase2.Add([pscustomobject]@{Line=$lineNo;Time=$stamp;Direction=$currentDirection;Text=$line.Trim()})
            }
            Add-Evidence $p $lineNo $stamp $currentDirection 'Phase 2 evidence' $line
        }
        if ($line -match 'Message passes integrity check|resulting bytes=0|completed successfully') {
            Add-Evidence $p $lineNo $stamp $currentDirection 'Exchange activity' $line
        }
    }
} finally { $reader.Close() }
$css = @'
:root{font-family:Segoe UI,Arial,sans-serif;color:#17263a;background:#f3f6fa}*{box-sizing:border-box}body{margin:0}header{background:#122e50;color:white;padding:24px max(20px,calc((100% - 1100px)/2))}h1{margin:0 0 8px;font-size:25px}h2{font-size:19px;margin:0 0 14px}h3{font-size:16px;margin:16px 0 8px}main{max-width:1100px;margin:22px auto;padding:0 16px}.card{background:white;border:1px solid #dbe3ed;border-radius:12px;padding:20px;margin-bottom:18px;box-shadow:0 2px 7px #193b6010}.sub{color:#63758b}.pill{display:inline-block;background:#e4f3e9;color:#14633b;padding:4px 9px;border-radius:20px;font-size:12px}.warn{background:#fff3d6;color:#784f00}.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(220px,1fr));gap:12px}.tile{padding:12px;background:#f2f6fb;border-radius:8px;overflow-wrap:anywhere}.label{font-size:12px;color:#62738a;margin-bottom:5px}table{border-collapse:collapse;width:100%}th,td{text-align:left;border-bottom:1px solid #e4eaf1;padding:10px 8px;vertical-align:top;overflow-wrap:anywhere}th{color:#52647a;font-size:13px}details{margin:10px 0;border:1px solid #dbe3ed;border-radius:8px;padding:10px}summary{cursor:pointer;font-weight:600}pre{white-space:pre-wrap;overflow-wrap:anywhere;background:#f5f7fa;padding:10px;border-radius:6px;font-size:12px}.direction{font-weight:600;color:#155ca0}.small{font-size:12px}.scroll{overflow-x:auto}.toolbar{display:flex;gap:8px;flex-wrap:wrap;margin:12px 0}button,input{font:inherit;padding:9px;border:1px solid #b7c5d4;border-radius:7px}button{cursor:pointer;background:#e9f2ff}input{min-width:180px;flex:1}@media print{button,input,.toolbar{display:none}details{break-inside:avoid}header{background:white;color:black}}
'@
$sb = New-Object System.Text.StringBuilder
[void]$sb.AppendLine('<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>IKEv2 Negotiation Report</title><style>')
[void]$sb.AppendLine($css)
[void]$sb.AppendLine('</style></head><body><header><h1>IKEv2 Negotiation Analyzer</h1><div>Check Point iked text log | Offline evidence report</div></header><main>')
[void]$sb.AppendLine('<section class="card"><h2>Analysis overview</h2><div class="grid">')
[void]$sb.AppendLine("<div class='tile'><div class='label'>Source file</div>$(Html ([IO.Path]::GetFileName($source)))</div>")
[void]$sb.AppendLine("<div class='tile'><div class='label'>Lines processed</div>$lineNo</div>")
[void]$sb.AppendLine("<div class='tile'><div class='label'>Identified peers</div>$($peers.Count)</div>")
[void]$sb.AppendLine("<div class='tile'><div class='label'>Error matches</div>$allErrors</div></div>")
[void]$sb.AppendLine('<p class="sub small">Only parameters explicitly recorded in the log are reported. An established SA does not reveal all proposals offered by either endpoint. Direction is based on nearby packet/exchange context; inspect original evidence before attributing proposals to a customer.</p></section>')
if ($peers.Count -eq 0) { [void]$sb.AppendLine('<section class="card">No identifiable peer found. Verify the input is a Check Point iked text debug log.</section>') }
foreach ($key in @($peers.Keys | Sort-Object)) {
    $p=$peers[$key]
    [void]$sb.AppendLine("<section class='card peer'><h2>Peer: $(Html $p.IP) <span class='pill'>$(Html $p.Name)</span></h2>")
    [void]$sb.AppendLine('<div class="grid">')
    foreach ($pair in @(@('Peer object',$p.Name),@('VPN community',$p.Community),@('Check Point local IP',$p.LocalIP),@('Original initiator',$p.Initiator),@('NAT-T',$p.NAT),@('IKE SPI pairs',($p.IKEPairs -join '; ')))) {
        $v=if ([string]::IsNullOrWhiteSpace([string]$pair[1])) {'Not observed'} else {[string]$pair[1]}
        [void]$sb.AppendLine("<div class='tile'><div class='label'>$(Html $pair[0])</div>$(Html $v)</div>")
    }
    [void]$sb.AppendLine('</div><h3>Phase 1: Established IKE SA</h3><div class="scroll"><table><tr><th>Parameter</th><th>Observed value</th><th>Evidence scope</th></tr>')
    foreach ($row in @(@('Negotiated methods',$p.Methods,'Existing IKE SA record'),@('Authentication',$p.Auth,'Existing IKE SA record'),@('Local timeout',$p.Lifetime,'Local SA database'),@('Rekey deadline',$p.Rekey,'Existing IKE SA record'))) {
        [void]$sb.AppendLine("<tr><td>$(Html $row[0])</td><td>$(Html $row[1])</td><td>$(Html $row[2])</td></tr>")
    }
    [void]$sb.AppendLine('</table></div>')
    [void]$sb.AppendLine('<h3>Phase 2: CHILD_SA / ESP</h3>')
    if ($p.Phase2.Count -eq 0) {
        [void]$sb.AppendLine('<p class="pill warn">No Phase 2 evidence found for this peer. ESP, PFS, selectors and CHILD_SA lifetime are unknown.</p>')
    } else {
        [void]$sb.AppendLine("<p class='pill warn'>$($p.Phase2.Count) candidate lines found. These are raw observations, not necessarily selected ESP parameters.</p>")
        [void]$sb.AppendLine('<details><summary>Inspect Phase 2 lines</summary>')
        foreach ($item in $p.Phase2) { [void]$sb.AppendLine("<pre>Line $($item.Line) | $(Html $item.Direction) | $(Html $item.Text)</pre>") }
        [void]$sb.AppendLine('</details>')
    }
    [void]$sb.AppendLine('<h3>Proposals and peer attribution</h3><p class="sub small">Directional labels show the latest packet context, not proof of proposal ownership. Only treat explicit sent/received proposal entries as peer offers. Selected transforms require explicit acceptance evidence.</p>')
    if ($p.Proposals.Count -eq 0) { [void]$sb.AppendLine('<p>No explicit proposal candidate lines identified.</p>') }
    else {
        [void]$sb.AppendLine('<details><summary>Inspect proposal candidate lines</summary>')
        foreach ($item in $p.Proposals) { [void]$sb.AppendLine("<pre>Line $($item.Line) | $(Html $item.Direction) | $(Html $item.Exchange) | $(Html $item.Text)</pre>") }
        [void]$sb.AppendLine('</details>')
    }
    if ($p.Errors.Count -gt 0) {
        [void]$sb.AppendLine('<h3>Errors / notifications</h3>')
        foreach ($item in $p.Errors) { [void]$sb.AppendLine("<pre>Line $($item.Line): $(Html $item.Text)</pre>") }
    }
    [void]$sb.AppendLine("<h3>Message and evidence timeline</h3><div class='toolbar'><input type='search' class='filter' aria-label='Filter evidence' placeholder='Filter events, SPIs, errors...'><button type='button' class='clear'>Clear</button></div>")
    [void]$sb.AppendLine('<div class="scroll"><table class="events"><thead><tr><th>Line / time</th><th>Direction</th><th>Event</th><th>Original log evidence</th></tr></thead><tbody>')
    foreach ($ev in $p.Events) {
        [void]$sb.AppendLine("<tr><td>$(Html $ev.Line)<br><span class='small sub'>$(Html $ev.Time)</span></td><td class='direction'>$(Html $ev.Direction)</td><td>$(Html $ev.Kind)</td><td class='small'>$(Html $ev.Text)</td></tr>")
    }
    [void]$sb.AppendLine('</tbody></table></div>')
    if ($p.Events.Count -ge $MaxEvidencePerPeer) { [void]$sb.AppendLine('<p class="sub">Evidence limit reached for this peer. Increase -MaxEvidencePerPeer for more entries.</p>') }
    [void]$sb.AppendLine('</section>')
}
[void]$sb.AppendLine(@'
</main><script>
document.querySelectorAll('.peer').forEach(function(peer){
 const input=peer.querySelector('.filter'),clear=peer.querySelector('.clear');
 const rows=Array.from(peer.querySelectorAll('.events tbody tr'));
 function filter(){const q=input.value.toLowerCase();rows.forEach(function(row){row.hidden=!row.textContent.toLowerCase().includes(q);});}
 input.addEventListener('input',filter);clear.addEventListener('click',function(){input.value='';filter();input.focus();});
});
</script></body></html>
'@)
[System.IO.File]::WriteAllText($destination,$sb.ToString(),[System.Text.UTF8Encoding]::new($false))
Write-Host "Report created: $destination" -ForegroundColor Green
Write-Host "Lines: $lineNo | Peers: $($peers.Count) | Error matches: $allErrors"
if ($OpenReport) { Start-Process -FilePath $destination }
