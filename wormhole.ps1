#!/usr/bin/env pwsh
<#
PowerShell Magic Wormhole client (text + file signaling) interoperable with Python magic-wormhole (/usr/bin/wormhole).

Usage examples:
  # Send text
  pwsh ./Invoke-Wormhole.ps1 send "your message"

  # Send a file (sends offer over wormhole; data transfer requires Transit - see notes)
  pwsh ./Invoke-Wormhole.ps1 send-file ./path/to/file.txt

  # Receive (auto-detects text or file offer)
  pwsh ./Invoke-Wormhole.ps1 receive
  pwsh ./Invoke-Wormhole.ps1 receive -Code "12-apple-banana"

Notes:
- Text receive/send interop works (PAKE + encrypted phases + offer.message/answer).
- File receive/send: this script can exchange the Wormhole offer/answer (metadata) with the Python client,
  but TRANSIT (actual file bytes transfer over direct/relay TCP with encryption) is NOT implemented here.
  For real file transfer, use Python `wormhole send/receive` or wormhole-william/magic-wormhole.rs.
#>
param(
  [Parameter(Position=0, Mandatory=$true)][ValidateSet("send","receive","send-file","sendfile")] [string]$Action,
  [Parameter(Position=1)][string]$MessageOrPath,
  [string]$Code,
  [string]$MailboxUrl = "ws://relay.magic-wormhole.io:4000/v1",
  [string]$AppId = "lothar.com/wormhole/text-or-file-xfer"
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

$ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$HelperExe = Join-Path $ScriptDir "wormhole_crypto_helper.exe"
$Helper = Join-Path $ScriptDir "wormhole_crypto_helper.py"
$UseExe = Test-Path $HelperExe

function RandSide { $b = New-Object byte[] 5; [Security.Cryptography.RandomNumberGenerator]::Fill($b); -join ($b | ForEach-Object { $_.ToString("x2") }) }

$script:CryptoProc = $null
function Start-CryptoHelper {
  if ($script:CryptoProc -and -not $script:CryptoProc.HasExited) { return }
  $psi = New-Object System.Diagnostics.ProcessStartInfo
  if ($script:UseExe) {
    $psi.FileName = $script:HelperExe
    $psi.Arguments = $null
  } else {
    $Py = "pswormhole/.venv/bin/python"
    if (-not (Test-Path $Py)) { $Py = "python3" }
    $psi.FileName = $Py
    $psi.Arguments = "`"$Helper`""
  }
  $psi.RedirectStandardInput = $true
  $psi.RedirectStandardOutput = $true
  $psi.RedirectStandardError = $true
  $psi.UseShellExecute = $false
  $script:CryptoProc = [System.Diagnostics.Process]::Start($psi)
}
function Stop-CryptoHelper {
  try {
    if ($script:CryptoProc -and -not $script:CryptoProc.HasExited) {
      try { $script:CryptoProc.StandardInput.Close() } catch {}
      $script:CryptoProc.WaitForExit(2000) | Out-Null
      if (-not $script:CryptoProc.HasExited) { $script:CryptoProc.Kill() }
    }
  } catch {}
  $script:CryptoProc = $null
}
function Call-Crypto($req) {
  Start-CryptoHelper
  $json = ($req | ConvertTo-Json -Depth 10 -Compress)
  $script:CryptoProc.StandardInput.WriteLine($json)
  $script:CryptoProc.StandardInput.Flush()
  $line = $script:CryptoProc.StandardOutput.ReadLine()
  if ($null -eq $line) {
    $err = ""
    try { $err = $script:CryptoProc.StandardError.ReadToEnd() } catch {}
    throw "helper exited unexpectedly. stderr: $err"
  }
  $resp = $line | ConvertFrom-Json
  if (-not $resp.ok) { throw "helper error: $($resp.error)" }
  return $resp
}

$WE = @("aardvark","adroitness","absurd","adviser","aftermath","aggregate","alkali","almighty","amulet","amusement")
$WO = @("adroitness","adviser","aftermath","aggregate","alkali","almighty","amulet","amusement","anchor","ankle")
function MakeWords($n) {
  $rng = [Security.Cryptography.RandomNumberGenerator]::Create()
  try { $ws=@(); for($i=0;$i -lt $n;$i++){ $b=New-Object byte[] 2; $rng.GetBytes($b); $idx=[BitConverter]::ToUInt16($b,0)%$WE.Length; if($i%2-eq0){$ws+=$WE[$idx]}else{$ws+=$WO[$idx]} }; return ($ws -join "-") } finally { $rng.Dispose() }
}

function WS-RecvText($ws, $cts) {
  $buf = New-Object byte[] 65536
  $ms = New-Object IO.MemoryStream
  while ($true) {
    $seg = [ArraySegment[byte]]::new($buf)
    $r = $ws.ReceiveAsync($seg, $cts.Token).GetAwaiter().GetResult()
    if ($r.MessageType -eq [Net.WebSockets.WebSocketMessageType]::Close) { throw "ws closed" }
    $ms.Write($buf,0,$r.Count)
    if ($r.EndOfMessage) { break }
  }
  return [Text.Encoding]::UTF8.GetString($ms.ToArray())
}

Write-Host "Magic Wormhole (PowerShell) <-> Python interop" -ForegroundColor Cyan

$ws = [Net.WebSockets.ClientWebSocket]::new()
$cts = [Threading.CancellationTokenSource]::new()
try {
  $null = $ws.ConnectAsync([Uri]$MailboxUrl, $cts.Token).GetAwaiter().GetResult()
  $side = RandSide
  $bind = @{type="bind"; appid=$AppId; side=$side} | ConvertTo-Json -Compress
  $bbytes = [Text.Encoding]::UTF8.GetBytes($bind)
  $null = $ws.SendAsync([ArraySegment[byte]]::new($bbytes), [Net.WebSockets.WebSocketMessageType]::Text, $true, $cts.Token).GetAwaiter().GetResult()
  $w = WS-RecvText $ws $cts | ConvertFrom-Json
  if ($w.type -ne "welcome") { Write-Warning "unexpected: $($w.type)" }

  if ($Action -eq "send") {
    if (-not $MessageOrPath) { $MessageOrPath = Read-Host "Message to send" }
    # allocate/claim/open + PAKE + version (shared)
    if (-not $Code) {
      $alloc = @{type="allocate"} | ConvertTo-Json -Compress
      $null = $ws.SendAsync([ArraySegment[byte]]::new(([Text.Encoding]::UTF8.GetBytes($alloc))), [Net.WebSockets.WebSocketMessageType]::Text, $true, $cts.Token).GetAwaiter().GetResult()
      while ($true) {
        $m = WS-RecvText $ws $cts | ConvertFrom-Json
        if ($m.type -eq "allocated") { $np = [string]$m.nameplate; break }
        if ($m.type -eq "error") { throw $m.error }
      }
      $Code = "$np-$(MakeWords 2)"
      Write-Host "`nWormhole code: $Code" -ForegroundColor Green
      Write-Host "Give this code to the receiver." -ForegroundColor Green
    } else {
      Write-Host "Using code: $Code" -ForegroundColor Green
    }
    $np = ($Code -split "-",2)[0]
    $claim = @{type="claim"; nameplate=$np} | ConvertTo-Json -Compress
    $null = $ws.SendAsync([ArraySegment[byte]]::new(([Text.Encoding]::UTF8.GetBytes($claim))), [Net.WebSockets.WebSocketMessageType]::Text, $true, $cts.Token).GetAwaiter().GetResult()
    while ($true) {
      $m = WS-RecvText $ws $cts | ConvertFrom-Json
      if ($m.type -eq "claimed") { $mb = [string]$m.mailbox; break }
      if ($m.type -eq "error") { throw $m.error }
    }
    $openm = @{type="open"; mailbox=$mb} | ConvertTo-Json -Compress
    $null = $ws.SendAsync([ArraySegment[byte]]::new(([Text.Encoding]::UTF8.GetBytes($openm))), [Net.WebSockets.WebSocketMessageType]::Text, $true, $cts.Token).GetAwaiter().GetResult()
    Write-Host "PAKE..." -ForegroundColor Cyan
    $ps = Call-Crypto @{op="pake_start"; password=$Code; appid=$AppId}
    # Python wormhole expects pake body = JSON {"pake_v1": "<hex of spake msg>"}
    $pakePayload = @{pake_v1 = $ps.my_msg_hex} | ConvertTo-Json -Compress
    $pakePayloadHex = -join ([Text.Encoding]::UTF8.GetBytes($pakePayload) | ForEach-Object { $_.ToString('x2') })
    $pakeAdd = @{type="add"; phase="pake"; body=$pakePayloadHex} | ConvertTo-Json -Compress
    $null = $ws.SendAsync([ArraySegment[byte]]::new(([Text.Encoding]::UTF8.GetBytes($pakeAdd))), [Net.WebSockets.WebSocketMessageType]::Text, $true, $cts.Token).GetAwaiter().GetResult()
    $peerPake = $null
    $deadline = (Get-Date).AddSeconds(300)
    while ((Get-Date) -lt $deadline) {
      $mm = WS-RecvText $ws $cts | ConvertFrom-Json
      if ($mm.type -eq "message" -and $mm.phase -eq "pake" -and $mm.side -ne $side) { $peerPake = $mm; break }
      if ($mm.type -eq "error") { throw $mm.error }
    }
    if (-not $peerPake) { throw "timeout waiting pake" }
    # decode pake body: hex -> bytes -> json -> pake_v1
    $peerBodyHex = [string]$peerPake.body
    $peerBodyBytes = for ($i=0; $i -lt $peerBodyHex.Length; $i+=2) { [Convert]::ToByte($peerBodyHex.Substring($i,2),16) }
    $peerBodyJson = [Text.Encoding]::UTF8.GetString($peerBodyBytes)
    $peerObj = $peerBodyJson | ConvertFrom-Json
    $peerMsgHex = [string]$peerObj.pake_v1
    $pf = Call-Crypto @{op="pake_finish"; password=$Code; peer_msg_hex=$peerMsgHex}
    $keyHex = $pf.key_hex
    Write-Host "PAKE ok (verifier $($pf.verifier_hex.Substring(0,16))...)" -ForegroundColor Green
    $verJson = '{"app_versions":{}}'
    $verB64 = [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($verJson))
    $encV = Call-Crypto @{op="encrypt"; key_hex=$keyHex; side=$side; phase="version"; plaintext_b64=$verB64}
    $addV = @{type="add"; phase="version"; body=$encV.body_hex} | ConvertTo-Json -Compress
    $null = $ws.SendAsync([ArraySegment[byte]]::new(([Text.Encoding]::UTF8.GetBytes($addV))), [Net.WebSockets.WebSocketMessageType]::Text, $true, $cts.Token).GetAwaiter().GetResult()
    $offer = @{offer=@{message=$MessageOrPath}} | ConvertTo-Json -Depth 5 -Compress
    $offerB64 = [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($offer))
    $encM = Call-Crypto @{op="encrypt"; key_hex=$keyHex; side=$side; phase="0"; plaintext_b64=$offerB64}
    $addM = @{type="add"; phase="0"; body=$encM.body_hex} | ConvertTo-Json -Compress
    $null = $ws.SendAsync([ArraySegment[byte]]::new(([Text.Encoding]::UTF8.GetBytes($addM))), [Net.WebSockets.WebSocketMessageType]::Text, $true, $cts.Token).GetAwaiter().GetResult()
    Write-Host "Sent text offer." -ForegroundColor Green
    Start-Sleep -Milliseconds 500
    $close = @{type="close"; mood="happy"} | ConvertTo-Json -Compress
    try { $null = $ws.SendAsync([ArraySegment[byte]]::new(([Text.Encoding]::UTF8.GetBytes($close))), [Net.WebSockets.WebSocketMessageType]::Text, $true, $cts.Token).GetAwaiter().GetResult() } catch {}
  }
  elseif ($Action -eq "send-file" -or $Action -eq "sendfile") {
    if (-not $MessageOrPath) { throw "Provide a file path: pwsh ./Invoke-Wormhole.ps1 send-file <path>" }
    $filePath = Resolve-Path -LiteralPath $MessageOrPath -ErrorAction Stop
    $fi = Get-Item -LiteralPath $filePath
    if ($fi.PSIsContainer) { throw "Directories not supported in this minimal script. Zip it first." }
    $filesize = $fi.Length
    $filename = $fi.Name
    if (-not $Code) {
      $alloc = @{type="allocate"} | ConvertTo-Json -Compress
      $null = $ws.SendAsync([ArraySegment[byte]]::new(([Text.Encoding]::UTF8.GetBytes($alloc))), [Net.WebSockets.WebSocketMessageType]::Text, $true, $cts.Token).GetAwaiter().GetResult()
      while ($true) {
        $m = WS-RecvText $ws $cts | ConvertFrom-Json
        if ($m.type -eq "allocated") { $np = [string]$m.nameplate; break }
        if ($m.type -eq "error") { throw $m.error }
      }
      $Code = "$np-$(MakeWords 2)"
      Write-Host "`nWormhole code: $Code" -ForegroundColor Green
    } else { Write-Host "Using code: $Code" -ForegroundColor Green }
    $np = ($Code -split "-",2)[0]
    $claim = @{type="claim"; nameplate=$np} | ConvertTo-Json -Compress
    $null = $ws.SendAsync([ArraySegment[byte]]::new(([Text.Encoding]::UTF8.GetBytes($claim))), [Net.WebSockets.WebSocketMessageType]::Text, $true, $cts.Token).GetAwaiter().GetResult()
    while ($true) {
      $m = WS-RecvText $ws $cts | ConvertFrom-Json
      if ($m.type -eq "claimed") { $mb = [string]$m.mailbox; break }
      if ($m.type -eq "error") { throw $m.error }
    }
    $openm = @{type="open"; mailbox=$mb} | ConvertTo-Json -Compress
    $null = $ws.SendAsync([ArraySegment[byte]]::new(([Text.Encoding]::UTF8.GetBytes($openm))), [Net.WebSockets.WebSocketMessageType]::Text, $true, $cts.Token).GetAwaiter().GetResult()
    Write-Host "PAKE..." -ForegroundColor Cyan
    $ps = Call-Crypto @{op="pake_start"; password=$Code; appid=$AppId}
    $pakePayload = @{pake_v1 = $ps.my_msg_hex} | ConvertTo-Json -Compress
    $pakePayloadHex = -join ([Text.Encoding]::UTF8.GetBytes($pakePayload) | ForEach-Object { $_.ToString('x2') })
    $pakeAdd = @{type="add"; phase="pake"; body=$pakePayloadHex} | ConvertTo-Json -Compress
    $null = $ws.SendAsync([ArraySegment[byte]]::new(([Text.Encoding]::UTF8.GetBytes($pakeAdd))), [Net.WebSockets.WebSocketMessageType]::Text, $true, $cts.Token).GetAwaiter().GetResult()
    $peerPake = $null
    $deadline = (Get-Date).AddSeconds(300)
    while ((Get-Date) -lt $deadline) {
      $mm = WS-RecvText $ws $cts | ConvertFrom-Json
      if ($mm.type -eq "message" -and $mm.phase -eq "pake" -and $mm.side -ne $side) { $peerPake = $mm; break }
      if ($mm.type -eq "error") { throw $mm.error }
    }
    if (-not $peerPake) { throw "timeout waiting pake" }
    $peerBodyHex = [string]$peerPake.body
    $peerBodyBytes = for ($i=0; $i -lt $peerBodyHex.Length; $i+=2) { [Convert]::ToByte($peerBodyHex.Substring($i,2),16) }
    $peerBodyJson = [Text.Encoding]::UTF8.GetString($peerBodyBytes)
    $peerObj = $peerBodyJson | ConvertFrom-Json
    $peerMsgHex = [string]$peerObj.pake_v1
    $pf = Call-Crypto @{op="pake_finish"; password=$Code; peer_msg_hex=$peerMsgHex}
    $keyHex = $pf.key_hex
    Write-Host "PAKE ok." -ForegroundColor Green
    $verJson = '{"app_versions":{}}'
    $verB64 = [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($verJson))
    $encV = Call-Crypto @{op="encrypt"; key_hex=$keyHex; side=$side; phase="version"; plaintext_b64=$verB64}
    $addV = @{type="add"; phase="version"; body=$encV.body_hex} | ConvertTo-Json -Compress
    $null = $ws.SendAsync([ArraySegment[byte]]::new(([Text.Encoding]::UTF8.GetBytes($addV))), [Net.WebSockets.WebSocketMessageType]::Text, $true, $cts.Token).GetAwaiter().GetResult()
    # Send file offer (matches Python wormhole file-transfer protocol)
    $offer = @{ offer = @{ file = @{ filename = $filename; filesize = $filesize } } }
    $offerJson = $offer | ConvertTo-Json -Depth 5 -Compress
    $offerB64 = [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($offerJson))
    $encM = Call-Crypto @{op="encrypt"; key_hex=$keyHex; side=$side; phase="0"; plaintext_b64=$offerB64}
    $addM = @{type="add"; phase="0"; body=$encM.body_hex} | ConvertTo-Json -Compress
    $null = $ws.SendAsync([ArraySegment[byte]]::new(([Text.Encoding]::UTF8.GetBytes($addM))), [Net.WebSockets.WebSocketMessageType]::Text, $true, $cts.Token).GetAwaiter().GetResult()
    Write-Host "Sent file offer: $filename ($filesize bytes). Waiting for answer..." -ForegroundColor Yellow
    Write-Host "NOTE: Transit (actual file bytes) is NOT implemented in this PowerShell script." -ForegroundColor Red
    Write-Host "      For full file transfer, use: /usr/bin/wormhole receive with the same code, or wormhole-william." -ForegroundColor Red
    # wait for answer
    try {
      for ($i=0; $i -lt 20; $i++) {
        $mm = WS-RecvText $ws $cts | ConvertFrom-Json
        if ($mm.type -eq "message" -and $mm.side -ne $side -and $mm.phase -match '^\d+$') {
          try {
            $dec = Call-Crypto @{op="decrypt"; key_hex=$keyHex; side=[string]$mm.side; phase=[string]$mm.phase; body_hex=[string]$mm.body}
            $plain = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($dec.plaintext_b64))
            $obj = $plain | ConvertFrom-Json
            if ($obj.answer) {
              Write-Host "Receiver answered: $plain" -ForegroundColor Green
              break
            }
          } catch {}
        }
      }
    } catch { Write-Warning "No answer received: $_" }
    $close = @{type="close"; mood="happy"} | ConvertTo-Json -Compress
    try { $null = $ws.SendAsync([ArraySegment[byte]]::new(([Text.Encoding]::UTF8.GetBytes($close))), [Net.WebSockets.WebSocketMessageType]::Text, $true, $cts.Token).GetAwaiter().GetResult() } catch {}
  }
  else {
    # receive
    if (-not $Code) { $Code = Read-Host "Enter wormhole code" }
    $np = ($Code -split "-",2)[0]
    $claim = @{type="claim"; nameplate=$np} | ConvertTo-Json -Compress
    $null = $ws.SendAsync([ArraySegment[byte]]::new(([Text.Encoding]::UTF8.GetBytes($claim))), [Net.WebSockets.WebSocketMessageType]::Text, $true, $cts.Token).GetAwaiter().GetResult()
    while ($true) {
      $m = WS-RecvText $ws $cts | ConvertFrom-Json
      if ($m.type -eq "claimed") { $mb = [string]$m.mailbox; break }
      if ($m.type -eq "error") { throw $m.error }
    }
    $openm = @{type="open"; mailbox=$mb} | ConvertTo-Json -Compress
    $null = $ws.SendAsync([ArraySegment[byte]]::new(([Text.Encoding]::UTF8.GetBytes($openm))), [Net.WebSockets.WebSocketMessageType]::Text, $true, $cts.Token).GetAwaiter().GetResult()
    Write-Host "Waiting for sender..." -ForegroundColor Cyan
    $peerPake = $null
    $deadline = (Get-Date).AddSeconds(300)
    while ((Get-Date) -lt $deadline) {
      $mm = WS-RecvText $ws $cts | ConvertFrom-Json
      if ($mm.type -eq "message" -and $mm.phase -eq "pake" -and $mm.side -ne $side) { $peerPake = $mm; break }
      if ($mm.type -eq "error") { throw $mm.error }
    }
    if (-not $peerPake) { throw "timeout waiting pake" }
    # decode peer pake
    $peerBodyHex = [string]$peerPake.body
    $peerBodyBytes = for ($i=0; $i -lt $peerBodyHex.Length; $i+=2) { [Convert]::ToByte($peerBodyHex.Substring($i,2),16) }
    $peerBodyJson = [Text.Encoding]::UTF8.GetString($peerBodyBytes)
    $peerObj = $peerBodyJson | ConvertFrom-Json
    $peerMsgHex = [string]$peerObj.pake_v1
    $ps = Call-Crypto @{op="pake_start"; password=$Code; appid=$AppId}
    $pakePayload = @{pake_v1 = $ps.my_msg_hex} | ConvertTo-Json -Compress
    $pakePayloadHex = -join ([Text.Encoding]::UTF8.GetBytes($pakePayload) | ForEach-Object { $_.ToString('x2') })
    $pakeAdd = @{type="add"; phase="pake"; body=$pakePayloadHex} | ConvertTo-Json -Compress
    $null = $ws.SendAsync([ArraySegment[byte]]::new(([Text.Encoding]::UTF8.GetBytes($pakeAdd))), [Net.WebSockets.WebSocketMessageType]::Text, $true, $cts.Token).GetAwaiter().GetResult()
    $pf = Call-Crypto @{op="pake_finish"; password=$Code; peer_msg_hex=$peerMsgHex}
    $keyHex = $pf.key_hex
    Write-Host "PAKE ok." -ForegroundColor Green
    $verJson = '{"app_versions":{}}'
    $verB64 = [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($verJson))
    $encV = Call-Crypto @{op="encrypt"; key_hex=$keyHex; side=$side; phase="version"; plaintext_b64=$verB64}
    $addV = @{type="add"; phase="version"; body=$encV.body_hex} | ConvertTo-Json -Compress
    $null = $ws.SendAsync([ArraySegment[byte]]::new(([Text.Encoding]::UTF8.GetBytes($addV))), [Net.WebSockets.WebSocketMessageType]::Text, $true, $cts.Token).GetAwaiter().GetResult()
    for ($i=0; $i -lt 20; $i++) {
      $mm = WS-RecvText $ws $cts | ConvertFrom-Json
      if ($mm.type -eq "message" -and $mm.side -ne $side -and $mm.phase -match '^\d+$') {
        try {
          $dec = Call-Crypto @{op="decrypt"; key_hex=$keyHex; side=[string]$mm.side; phase=[string]$mm.phase; body_hex=[string]$mm.body}
          $plain = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($dec.plaintext_b64))
          $obj = $plain | ConvertFrom-Json
          if ($obj.offer -and $obj.offer.message) {
            Write-Host "`n--- Text message ---`n$($obj.offer.message)`n--------------------" -ForegroundColor Green
            $ack = @{answer=@{message_ack="ok"}} | ConvertTo-Json -Compress
            $ackB64 = [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($ack))
            $encA = Call-Crypto @{op="encrypt"; key_hex=$keyHex; side=$side; phase="1"; plaintext_b64=$ackB64}
            $addA = @{type="add"; phase="1"; body=$encA.body_hex} | ConvertTo-Json -Compress
            $null = $ws.SendAsync([ArraySegment[byte]]::new(([Text.Encoding]::UTF8.GetBytes($addA))), [Net.WebSockets.WebSocketMessageType]::Text, $true, $cts.Token).GetAwaiter().GetResult()
            break
          }
          if ($obj.offer -and $obj.offer.file) {
            $fname = $obj.offer.file.filename
            $fsize = $obj.offer.file.filesize
            Write-Host "`n--- File offer ---" -ForegroundColor Yellow
            Write-Host "Filename: $fname"
            Write-Host "Size:     $fsize bytes"
            Write-Host "------------------" -ForegroundColor Yellow
            Write-Host "Transit (file bytes transfer) is NOT implemented in this PowerShell script." -ForegroundColor Red
            Write-Host "To receive the file, run in another terminal: /usr/bin/wormhole receive -Code `"$Code`"" -ForegroundColor Cyan
            # optionally send a non-ack? Or just close
            break
          }
        } catch { Write-Warning "decrypt/parse: $_" }
      }
    }
    $close = @{type="close"; mood="happy"} | ConvertTo-Json -Compress
    try { $null = $ws.SendAsync([ArraySegment[byte]]::new(([Text.Encoding]::UTF8.GetBytes($close))), [Net.WebSockets.WebSocketMessageType]::Text, $true, $cts.Token).GetAwaiter().GetResult() } catch {}
  }
}
finally {
  try { $ws.Dispose() } catch {}
  Stop-CryptoHelper
}
Write-Host "Done." -ForegroundColor Cyan
