param(
  [Parameter(Position=0, Mandatory=$true)][ValidateSet("send","receive","send-file","sendfile")] [string]$Action,
  [Parameter(Position=1)][string]$MessageOrPath,
  [string]$Code,
  [string]$MailboxUrl = "ws://relay.magic-wormhole.io:4000/v1",
  [string]$AppId = "lothar.com/wormhole/text-or-file-xfer",
  [string]$TransitRelay = "magic-wormhole-transit.debian.net:4001",
  [string]$OutFile,
  [switch]$AcceptFile,
  [switch]$DebugLog
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

$ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$HelperExe = Join-Path $ScriptDir "wormhole_crypto_helper.exe"
$Helper = Join-Path $ScriptDir "wormhole_crypto_helper.py"
$UseExe = Test-Path $HelperExe

$script:DbgOn = [bool]$DebugLog
function Dbg([string]$msg) {
  if ($script:DbgOn) { Write-Host "[dbg] $msg" -ForegroundColor DarkGray }
}
function Short([string]$v, [int]$n = 24) {
  if ($null -eq $v) { return "<null>" }
  if ($v.Length -le $n) { return $v }
  return $v.Substring(0, $n) + "...(" + $v.Length + " chars)"
}
function Get-Prop($obj, [string]$name) {
  if ($null -eq $obj) { return $null }
  $p = $obj.PSObject.Properties[$name]
  if ($null -eq $p) { return $null }
  return $p.Value
}

# ---------------------------------------------------------------- crypto helper

$script:CryptoProc = $null
function Start-CryptoHelper {
  if ($script:CryptoProc -and -not $script:CryptoProc.HasExited) { return }
  $psi = New-Object System.Diagnostics.ProcessStartInfo
  if ($script:UseExe) {
    $psi.FileName = $script:HelperExe
    $psi.Arguments = $null
  } else {
    $Py = "pswormhole/.venv/bin/python"
    if (-not (Test-Path $Py)) {
      if (Get-Command python3 -ErrorAction SilentlyContinue) { $Py = "python3" }
      elseif (Get-Command python -ErrorAction SilentlyContinue) { $Py = "python" }
      else { throw "No crypto helper available: build wormhole_crypto_helper.exe or install Python 3 with spake2/PyNaCl/cryptography." }
    }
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
  Dbg ("helper <- op={0} {1}" -f $req.op, (Short $json 300))
  $script:CryptoProc.StandardInput.WriteLine($json)
  $script:CryptoProc.StandardInput.Flush()
  $line = $script:CryptoProc.StandardOutput.ReadLine()
  if ($null -eq $line) {
    $err = ""
    try { $err = $script:CryptoProc.StandardError.ReadToEnd() } catch {}
    if ($script:DbgOn -and $err) { Write-Host "[dbg] helper stderr: $err" -ForegroundColor DarkYellow }
    throw "helper exited unexpectedly. stderr: $err"
  }
  Dbg ("helper -> op={0} {1}" -f $req.op, (Short $line 300))
  $resp = $line | ConvertFrom-Json
  if (-not $resp.ok) { throw "helper error: $($resp.error)" }
  return $resp
}

# ---------------------------------------------------------------- small utils

function RandSide { $b = New-Object byte[] 5; [Security.Cryptography.RandomNumberGenerator]::Fill($b); -join ($b | ForEach-Object { $_.ToString("x2") }) }
function New-TransitSide { $b = New-Object byte[] 8; [Security.Cryptography.RandomNumberGenerator]::Fill($b); -join ($b | ForEach-Object { $_.ToString("x2") }) }
function Convert-BytesToHex([byte[]]$b) { return ([Convert]::ToHexString($b)).ToLowerInvariant() }
function Convert-HexToBytes([string]$h) { return [Convert]::FromHexString($h) }

$WE = @("aardvark","adroitness","absurd","adviser","aftermath","aggregate","alkali","almighty","amulet","amusement")
$WO = @("adroitness","adviser","aftermath","aggregate","alkali","almighty","amulet","amusement","anchor","ankle")
function MakeWords($n) {
  $rng = [Security.Cryptography.RandomNumberGenerator]::Create()
  try { $ws=@(); for($i=0;$i -lt $n;$i++){ $b=New-Object byte[] 2; $rng.GetBytes($b); $idx=[BitConverter]::ToUInt16($b,0)%$WE.Length; if($i%2-eq0){$ws+=$WE[$idx]}else{$ws+=$WO[$idx]} }; return ($ws -join "-") } finally { $rng.Dispose() }
}

# ---------------------------------------------------------------- mailbox

function Send-Ws($W, $obj) {
  $json = $obj | ConvertTo-Json -Depth 10 -Compress
  $bytes = [Text.Encoding]::UTF8.GetBytes($json)
  $null = $W.Ws.SendAsync([ArraySegment[byte]]::new($bytes), [Net.WebSockets.WebSocketMessageType]::Text, $true, $W.Cts.Token).GetAwaiter().GetResult()
}

function Recv-Ws($W) {
  $buf = New-Object byte[] 65536
  $ms = New-Object IO.MemoryStream
  while ($true) {
    $seg = [ArraySegment[byte]]::new($buf)
    $r = $W.Ws.ReceiveAsync($seg, $W.Cts.Token).GetAwaiter().GetResult()
    if ($r.MessageType -eq [Net.WebSockets.WebSocketMessageType]::Close) { throw "websocket closed" }
    $ms.Write($buf, 0, $r.Count)
    if ($r.EndOfMessage) { break }
  }
  $txt = [Text.Encoding]::UTF8.GetString($ms.ToArray())
  try { $o = $txt | ConvertFrom-Json } catch { throw "bad ws message: $txt" }
  if ($script:DbgOn) {
    $props = $o.PSObject.Properties
    $type = if ($props['type']) { [string]$o.type } else { "" }
    $phase = if ($props['phase']) { [string]$o.phase } else { "" }
    $os = if ($props['side']) { [string]$o.side } else { "" }
    $bodyInfo = ""
    if ($props['body']) { $bodyInfo = " body=" + (Short ([string]$o.body) 32) }
    Dbg ("ws <- type={0} phase={1} side={2}{3}" -f $type, $phase, $os, $bodyInfo)
  }
  return $o
}

function Connect-Mailbox($W) {
  Dbg "connecting to $($W.MailboxUrl) (appid=$($W.AppId), helperExe=$UseExe)"
  $W.Ws = [Net.WebSockets.ClientWebSocket]::new()
  $W.Cts = [Threading.CancellationTokenSource]::new()
  $null = $W.Ws.ConnectAsync([Uri]$W.MailboxUrl, $W.Cts.Token).GetAwaiter().GetResult()
  $W.Side = RandSide
  Dbg "my side=$($W.Side)"
  Send-Ws $W @{type="bind"; appid=$W.AppId; side=$W.Side}
  while ($true) {
    $m = Recv-Ws $W
    if ($m.type -eq "welcome") { break }
    if ($m.type -eq "error") { throw "server: $($m.error)" }
  }
}

function Allocate-Code($W) {
  Send-Ws $W @{type="allocate"}
  while ($true) {
    $m = Recv-Ws $W
    if ($m.type -eq "allocated") { Dbg "allocated nameplate=$($m.nameplate)"; return "$($m.nameplate)-$(MakeWords 2)" }
    if ($m.type -eq "error") { throw $m.error }
  }
}

function Open-Code($W, $Code) {
  $np = ($Code -split "-",2)[0]
  Send-Ws $W @{type="claim"; nameplate=$np}
  while ($true) {
    $m = Recv-Ws $W
    if ($m.type -eq "claimed") {
      Dbg "claimed mailbox=$($m.mailbox)"
      Send-Ws $W @{type="open"; mailbox=[string]$m.mailbox}
      return
    }
    if ($m.type -eq "error") { throw $m.error }
  }
}

function Send-Close($W, $mood = "happy") {
  try { Send-Ws $W @{type="close"; mood=$mood} } catch {}
}

# ---------------------------------------------------------------- wormhole crypto

function Start-Pake($W, $Code) {
  return Call-Crypto @{op="pake_start"; password=$Code; appid=$W.AppId}
}
function Finish-Pake($W, $Code, $peerMsgHex) {
  return Call-Crypto @{op="pake_finish"; password=$Code; peer_msg_hex=$peerMsgHex}
}
function Encode-PakeBody([string]$myMsgHex) {
  $json = @{ pake_v1 = $myMsgHex } | ConvertTo-Json -Compress
  return Convert-BytesToHex ([Text.Encoding]::UTF8.GetBytes($json))
}
function Decode-PakeBody([string]$bodyHex) {
  $bytes = Convert-HexToBytes $bodyHex
  $json = [Text.Encoding]::UTF8.GetString($bytes)
  $obj = $json | ConvertFrom-Json
  return [string]$obj.pake_v1
}

function Wait-PeerPhase($W, [string]$phase, [int]$timeoutSec = 300) {
  $deadline = (Get-Date).AddSeconds($timeoutSec)
  while ((Get-Date) -lt $deadline) {
    $m = Recv-Ws $W
    if ($m.type -eq "error") { throw $m.error }
    if ($m.type -eq "message" -and [string]$m.side -ne $W.Side -and [string]$m.phase -eq $phase) { return $m }
  }
  throw "timeout waiting for phase '$phase'"
}

function Invoke-PakeSender($W, $Code) {
  $ps = Start-Pake $W $Code
  Send-Ws $W @{type="add"; phase="pake"; body=(Encode-PakeBody $ps.my_msg_hex)}
  $peer = Wait-PeerPhase $W "pake" 300
  $pf = Finish-Pake $W $Code (Decode-PakeBody ([string]$peer.body))
  $W.KeyHex = [string]$pf.key_hex
  Dbg ("PAKE key=$(Short $W.KeyHex 16) verifier=$(Short ([string]$pf.verifier_hex) 16)")
}

function Invoke-PakeReceiver($W, $Code) {
  $peer = Wait-PeerPhase $W "pake" 300
  $ps = Start-Pake $W $Code
  Send-Ws $W @{type="add"; phase="pake"; body=(Encode-PakeBody $ps.my_msg_hex)}
  $pf = Finish-Pake $W $Code (Decode-PakeBody ([string]$peer.body))
  $W.KeyHex = [string]$pf.key_hex
  Dbg ("PAKE key=$(Short $W.KeyHex 16) verifier=$(Short ([string]$pf.verifier_hex) 16)")
}

function Send-Version($W) {
  $verJson = '{"app_versions":{}}'
  $b64 = [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($verJson))
  $enc = Call-Crypto @{op="encrypt"; key_hex=$W.KeyHex; side=$W.Side; phase="version"; plaintext_b64=$b64}
  Send-Ws $W @{type="add"; phase="version"; body=$enc.body_hex}
}

function Send-AppData($W, $obj) {
  $json = $obj | ConvertTo-Json -Depth 10 -Compress
  $b64 = [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($json))
  $phase = [string]$W.TxPhase
  $W.TxPhase = [int]$W.TxPhase + 1
  Dbg ("app -> phase=$phase $json")
  $enc = Call-Crypto @{op="encrypt"; key_hex=$W.KeyHex; side=$W.Side; phase=$phase; plaintext_b64=$b64}
  Send-Ws $W @{type="add"; phase=$phase; body=$enc.body_hex}
}

function Decrypt-AppData($W, $side, $phase, $bodyHex) {
  $dec = Call-Crypto @{op="decrypt"; key_hex=$W.KeyHex; side=[string]$side; phase=[string]$phase; body_hex=[string]$bodyHex}
  $bytes = [Convert]::FromBase64String($dec.plaintext_b64)
  $json = [Text.Encoding]::UTF8.GetString($bytes)
  return ($json | ConvertFrom-Json)
}

function Wait-AppAnswer($W, [int]$timeoutSec = 300) {
  $deadline = (Get-Date).AddSeconds($timeoutSec)
  while ((Get-Date) -lt $deadline) {
    $m = Recv-Ws $W
    if ($m.type -eq "error") { throw $m.error }
    if ($m.type -ne "message" -or [string]$m.side -eq $W.Side) { continue }
    if ([string]$m.phase -eq "version") { continue }
    if ([string]$m.phase -notmatch '^\d+$') { continue }
    $obj = Decrypt-AppData $W $m.side $m.phase $m.body
    $err = Get-Prop $obj 'error'
    if ($null -ne $err) { throw "remote error: $err" }
    $ans = Get-Prop $obj 'answer'
    if ($null -ne $ans) { return $ans }
    if ($null -ne (Get-Prop $obj 'transit')) { Dbg "peer transit hints received (ignored; using configured relay)" }
  }
  throw "timeout waiting for answer"
}

# ---------------------------------------------------------------- transit

function Derive-Key([string]$keyHex, [string]$purpose, [int]$length = 32) {
  $r = Call-Crypto @{op="derive_key"; key_hex=$keyHex; purpose=$purpose; length=$length}
  return [string]$r.key_hex
}

function New-TransitHint($RelayHost, [int]$RelayPort) {
  return @{
    "abilities-v1" = @(
      @{ type = "direct-tcp-v1" },
      @{ type = "relay-v1" }
    )
    "hints-v1" = @(
      @{
        type = "relay-v1"
        hints = @(
          @{ type = "direct-tcp-v1"; priority = 0.0; hostname = $RelayHost; port = $RelayPort }
        )
      }
    )
  }
}

function Send-StreamBytes($stream, [byte[]]$bytes) {
  $stream.Write($bytes, 0, $bytes.Length)
  $stream.Flush()
}

function Read-UntilBytes($stream, [byte[]]$delim) {
  $out = [System.Collections.Generic.List[byte]]::new()
  while ($true) {
    $b = $stream.ReadByte()
    if ($b -lt 0) { throw "transit stream closed during handshake" }
    $out.Add([byte]$b)
    if ($out.Count -ge $delim.Length) {
      $match = $true
      for ($i = 0; $i -lt $delim.Length; $i++) {
        if ($out[$out.Count - $delim.Length + $i] -ne $delim[$i]) { $match = $false; break }
      }
      if ($match) { return ,$out.ToArray() }
    }
  }
}

function Read-ExactlyBytes($stream, [int]$n) {
  $buf = New-Object byte[] $n
  $off = 0
  while ($off -lt $n) {
    $r = $stream.Read($buf, $off, $n - $off)
    if ($r -le 0) { throw "transit stream closed (wanted $n bytes, got $off)" }
    $off += $r
  }
  return ,$buf
}

function Build-TransitHandshake([string]$transitKeyHex, [bool]$isSender) {
  if ($isSender) {
    $id = Derive-Key $transitKeyHex "transit_sender" 32
    return [Text.Encoding]::ASCII.GetBytes("transit sender $id ready`n`n")
  } else {
    $id = Derive-Key $transitKeyHex "transit_receiver" 32
    return [Text.Encoding]::ASCII.GetBytes("transit receiver $id ready`n`n")
  }
}

function Connect-Transit($W, [string]$role) {
  $relay = [string]$W.TransitRelay
  $idx = $relay.LastIndexOf(":")
  if ($idx -lt 1) { throw "bad transit relay '$relay' (expected host:port)" }
  $hostName = $relay.Substring(0, $idx)
  $port = [int]$relay.Substring($idx + 1)
  Dbg "transit: connecting to relay $hostName`:$port as $role (side=$($W.TransitSide))"
  $tcp = [Net.Sockets.TcpClient]::new()
  try {
    $task = $tcp.ConnectAsync($hostName, $port)
    if (-not $task.Wait(20000)) { throw "transit relay connect timeout" }
    if ($tcp.Connected -ne $true) { throw "transit relay not connected" }
  } catch {
    try { $tcp.Dispose() } catch {}
    throw "cannot connect to transit relay $hostName`:$port : $($_.Exception.Message)"
  }
  $stream = $tcp.GetStream()
  $stream.ReadTimeout = 120000
  $stream.WriteTimeout = 120000
  $W.Tcp = $tcp
  $W.Stream = $stream

  $token = Derive-Key $W.TransitKey "transit_relay_token" 32
  $line = "please relay $token for side $($W.TransitSide)`n"
  Send-StreamBytes $stream ([Text.Encoding]::ASCII.GetBytes($line))

  $ok = Read-UntilBytes $stream ([Text.Encoding]::ASCII.GetBytes("`n"))
  $okText = [Text.Encoding]::ASCII.GetString($ok)
  if ($okText.Trim() -ne "ok") { throw "transit relay rejected handshake: $($okText.Trim())" }
  Dbg "transit: relay accepted, exchanging handshakes"

  $isSender = ($role -eq "sender")
  $myHs = Build-TransitHandshake $W.TransitKey $isSender
  $expectHs = Build-TransitHandshake $W.TransitKey (-not $isSender)
  Send-StreamBytes $stream $myHs
  $peerHs = Read-UntilBytes $stream ([Text.Encoding]::ASCII.GetBytes("`n`n"))
  if (-not [System.Linq.Enumerable]::SequenceEqual([byte[]]$peerHs, [byte[]]$expectHs)) {
    throw "transit peer handshake mismatch"
  }

  if ($isSender) {
    Send-StreamBytes $stream ([Text.Encoding]::ASCII.GetBytes("go`n"))
    $W.SendRecordKey = Derive-Key $W.TransitKey "transit_record_sender_key" 32
    $W.RecvRecordKey = Derive-Key $W.TransitKey "transit_record_receiver_key" 32
  } else {
    $go = Read-UntilBytes $stream ([Text.Encoding]::ASCII.GetBytes("`n"))
    if ([Text.Encoding]::ASCII.GetString($go) -ne "go`n") { throw "transit handshake did not complete (no go)" }
    $W.SendRecordKey = Derive-Key $W.TransitKey "transit_record_receiver_key" 32
    $W.RecvRecordKey = Derive-Key $W.TransitKey "transit_record_sender_key" 32
  }
  Dbg "transit: secure channel established"
}

function New-NonceHex([uint64]$nonce) {
  return ("0" * 32) + $nonce.ToString("x16")
}

function Send-TRecord($W, [string]$keyHex, [ref]$nonce, [byte[]]$plaintext) {
  $nonceHex = New-NonceHex ([uint64]$nonce.Value)
  $nonce.Value = [uint64]$nonce.Value + 1
  $b64 = [Convert]::ToBase64String($plaintext)
  $resp = Call-Crypto @{op="encrypt_nonce"; key_hex=$keyHex; nonce_hex=$nonceHex; plaintext_b64=$b64}
  $cipher = Convert-HexToBytes ([string]$resp.body_hex)
  $len = $cipher.Length
  $lenBytes = [byte[]]@(
    [byte](($len -shr 24) -band 0xff),
    [byte](($len -shr 16) -band 0xff),
    [byte](($len -shr 8) -band 0xff),
    [byte]($len -band 0xff)
  )
  Send-StreamBytes $W.Stream $lenBytes
  Send-StreamBytes $W.Stream $cipher
}

function Receive-TRecord($W, [string]$keyHex, [ref]$nonce) {
  $lb = Read-ExactlyBytes $W.Stream 4
  $len = ([int]$lb[0] -shl 24) -bor ([int]$lb[1] -shl 16) -bor ([int]$lb[2] -shl 8) -bor [int]$lb[3]
  if ($len -lt 0) { throw "bad transit record length" }
  $cipher = Read-ExactlyBytes $W.Stream $len
  $nonceHex = New-NonceHex ([uint64]$nonce.Value)
  $nonce.Value = [uint64]$nonce.Value + 1
  $resp = Call-Crypto @{op="decrypt_nonce"; key_hex=$keyHex; nonce_hex=$nonceHex; body_hex=(Convert-BytesToHex $cipher)}
  return ,([Convert]::FromBase64String([string]$resp.plaintext_b64))
}

function Send-FileOverTransit($W, [string]$path, [long]$filesize) {
  $fs = [IO.File]::OpenRead($path)
  $hash = [Security.Cryptography.IncrementalHash]::CreateHash([Security.Cryptography.HashAlgorithmName]::SHA256)
  $sendNonce = [uint64]0
  $recvNonce = [uint64]0
  $buf = New-Object byte[] 16384
  $sent = [long]0
  $lastPct = -1
  try {
    while (($n = $fs.Read($buf, 0, $buf.Length)) -gt 0) {
      $chunk = New-Object byte[] $n
      [Array]::Copy($buf, $chunk, $n)
      $hash.AppendData($chunk)
      Send-TRecord $W $W.SendRecordKey ([ref]$sendNonce) $chunk
      $sent += $n
      if ($filesize -gt 0) {
        $pct = [int](($sent * 100) / $filesize)
        if ($pct -ne $lastPct -and ($pct % 10) -eq 0) { Write-Host "Sending: $pct%" -NoNewline; $lastPct = $pct }
      }
    }
    $hashHex = Convert-BytesToHex ($hash.GetHashAndReset())
    Write-Host ""
    Dbg "transit: sent $sent bytes, sha256=$hashHex"
  } finally {
    $fs.Dispose()
    $hash.Dispose()
  }
  $ackBytes = Receive-TRecord $W $W.RecvRecordKey ([ref]$recvNonce)
  $ack = [Text.Encoding]::UTF8.GetString($ackBytes) | ConvertFrom-Json
  $ackOk = Get-Prop $ack 'ack'
  if ([string]$ackOk -ne "ok") { throw "transfer failed: remote ack = $ackOk" }
  $ackHash = Get-Prop $ack 'sha256'
  if ($null -ne $ackHash -and [string]$ackHash -ne $hashHex) {
    throw "transfer failed: remote sha256 mismatch ($ackHash != $hashHex)"
  }
  Write-Host "Transfer complete (confirmation received)." -ForegroundColor Green
}

function Receive-FileOverTransit($W, [long]$filesize, [string]$destPath) {
  $tmp = "$destPath.wormhole-tmp"
  $fs = [IO.File]::Create($tmp)
  $hash = [Security.Cryptography.IncrementalHash]::CreateHash([Security.Cryptography.HashAlgorithmName]::SHA256)
  $recvNonce = [uint64]0
  $received = [long]0
  $lastPct = -1
  try {
    while ($received -lt $filesize) {
      $rec = Receive-TRecord $W $W.RecvRecordKey ([ref]$recvNonce)
      if ($rec.Length -eq 0) { continue }
      $remaining = $filesize - $received
      if ($rec.Length -gt $remaining) { $rec = $rec[0..([int]$remaining - 1)] }
      $fs.Write($rec, 0, $rec.Length)
      $hash.AppendData($rec)
      $received += $rec.Length
      $pct = [int](($received * 100) / $filesize)
      if ($pct -ne $lastPct -and ($pct % 10) -eq 0) { Write-Host "Receiving: $pct%" -NoNewline; $lastPct = $pct }
    }
  } finally {
    $fs.Dispose()
  }
  $hashHex = Convert-BytesToHex ($hash.GetHashAndReset())
  $hash.Dispose()
  Write-Host ""
  if ($received -lt $filesize) { throw "connection dropped before full file received ($received/$filesize)" }

  if (Test-Path $destPath) { Remove-Item -Force $destPath }
  Move-Item -LiteralPath $tmp -Destination $destPath -Force
  Write-Host "Received file written to $destPath" -ForegroundColor Green

  $sendNonce = [uint64]0
  $ackJson = '{"ack":"ok","sha256":"' + $hashHex + '"}'
  Send-TRecord $W $W.SendRecordKey ([ref]$sendNonce) ([Text.Encoding]::UTF8.GetBytes($ackJson))
  Dbg "transit: sent ack sha256=$hashHex"
}

# ---------------------------------------------------------------- main

Write-Host "Magic Wormhole (PowerShell) <-> Python interop" -ForegroundColor Cyan

$W = @{
  MailboxUrl = $MailboxUrl
  AppId = $AppId
  TransitRelay = $TransitRelay
  Side = $null
  KeyHex = $null
  TxPhase = 0
  TransitSide = $null
  TransitKey = $null
  Ws = $null
  Cts = $null
  Tcp = $null
  Stream = $null
}

try {
  Connect-Mailbox $W

  if ($Action -eq "send" -or $Action -eq "send-file" -or $Action -eq "sendfile") {
    $isFile = ($Action -ne "send")
    if ($isFile) {
      if (-not $MessageOrPath) { throw "Provide a file path: pwsh ./Invoke-Wormhole.ps1 send-file <path>" }
      $filePath = (Resolve-Path -LiteralPath $MessageOrPath -ErrorAction Stop).Path
      $fi = Get-Item -LiteralPath $filePath
      if ($fi.PSIsContainer) { throw "Directories are not supported. Zip it first." }
      $filesize = [long]$fi.Length
      $filename = $fi.Name
      if (-not $Code) { $Code = Allocate-Code $W; Write-Host "`nWormhole code: $Code" -ForegroundColor Green; Write-Host "Give this code to the receiver." -ForegroundColor Green }
      else { Write-Host "Using code: $Code" -ForegroundColor Green }
      Open-Code $W $Code
      Write-Host "PAKE..." -ForegroundColor Cyan
      Invoke-PakeSender $W $Code
      Send-Version $W
      Write-Host "PAKE ok." -ForegroundColor Green
      # transit offer goes first (phase 0), then the file offer (phase 1)
      $W.TransitSide = New-TransitSide
      $W.TransitKey = Derive-Key $W.KeyHex "$($W.AppId)/transit-key" 32
      $idx = ([string]$W.TransitRelay).LastIndexOf(":")
      $rh = ([string]$W.TransitRelay).Substring(0, $idx)
      $rp = [int]([string]$W.TransitRelay).Substring($idx + 1)
      Send-AppData $W @{ transit = (New-TransitHint $rh $rp) }
      Send-AppData $W @{ offer = @{ file = @{ filename = $filename; filesize = $filesize } } }
      Write-Host "Sent file offer: $filename ($filesize bytes). Waiting for answer..." -ForegroundColor Yellow
      $answer = Wait-AppAnswer $W
      $fileAck = Get-Prop $answer 'file_ack'
      if ($null -eq $fileAck -or [string]$fileAck -ne "ok") {
        throw "transfer rejected or ambiguous answer: $($answer | ConvertTo-Json -Compress)"
      }
      Write-Host "Receiver accepted. Connecting transit..." -ForegroundColor Cyan
      Connect-Transit $W "sender"
      Send-FileOverTransit $W $filePath $filesize
    } else {
      if (-not $MessageOrPath) { $MessageOrPath = Read-Host "Message to send" }
      if (-not $Code) { $Code = Allocate-Code $W; Write-Host "`nWormhole code: $Code" -ForegroundColor Green; Write-Host "Give this code to the receiver." -ForegroundColor Green }
      else { Write-Host "Using code: $Code" -ForegroundColor Green }
      Open-Code $W $Code
      Write-Host "PAKE..." -ForegroundColor Cyan
      Invoke-PakeSender $W $Code
      Send-Version $W
      Write-Host "PAKE ok." -ForegroundColor Green
      Send-AppData $W @{ offer = @{ message = $MessageOrPath } }
      $answer = Wait-AppAnswer $W
      $msgAck = Get-Prop $answer 'message_ack'
      if ($null -eq $msgAck -or [string]$msgAck -ne "ok") {
        throw "receiver did not acknowledge: $($answer | ConvertTo-Json -Compress)"
      }
      Write-Host "Text message sent." -ForegroundColor Green
    }
    Send-Close $W
  }
  else {
    # receive
    if (-not $Code) { $Code = Read-Host "Enter wormhole code" }
    Open-Code $W $Code
    Write-Host "Waiting for sender..." -ForegroundColor Cyan
    Invoke-PakeReceiver $W $Code
    Send-Version $W
    Write-Host "PAKE ok." -ForegroundColor Green

    $offer = $null
    $deadline = (Get-Date).AddSeconds(300)
    while ($null -eq $offer -and (Get-Date) -lt $deadline) {
      $m = Recv-Ws $W
      if ($m.type -eq "error") { throw $m.error }
      if ($m.type -ne "message" -or [string]$m.side -eq $W.Side) { continue }
      if ([string]$m.phase -eq "version") { continue }
      if ([string]$m.phase -notmatch '^\d+$') { continue }
      $obj = Decrypt-AppData $W $m.side $m.phase $m.body
      $err = Get-Prop $obj 'error'
      if ($null -ne $err) { throw "remote error: $err" }
      if ($null -ne (Get-Prop $obj 'transit')) {
        if (-not $W.TransitSide) {
          Dbg "peer transit message received"
          $W.TransitSide = New-TransitSide
          $W.TransitKey = Derive-Key $W.KeyHex "$($W.AppId)/transit-key" 32
          $idx = ([string]$W.TransitRelay).LastIndexOf(":")
          $rh = ([string]$W.TransitRelay).Substring(0, $idx)
          $rp = [int]([string]$W.TransitRelay).Substring($idx + 1)
          Send-AppData $W @{ transit = (New-TransitHint $rh $rp) }
        }
      }
      $off = Get-Prop $obj 'offer'
      if ($null -ne $off) { $offer = $off }
    }
    if ($null -eq $offer) { throw "timeout waiting for offer" }

    $offerMessage = Get-Prop $offer 'message'
    $offerFile = Get-Prop $offer 'file'
    if ($null -ne $offerMessage) {
      Write-Host "`n--- Text message ---`n$offerMessage`n--------------------" -ForegroundColor Green
      Send-AppData $W @{ answer = @{ message_ack = "ok" } }
    }
    elseif ($null -ne $offerFile) {
      $fname = [string](Get-Prop $offerFile 'filename')
      $fsize = [long](Get-Prop $offerFile 'filesize')
      Write-Host "`n--- File offer ---" -ForegroundColor Yellow
      Write-Host "Filename: $fname"
      Write-Host "Size:     $fsize bytes"
      Write-Host "------------------" -ForegroundColor Yellow
      if ($AcceptFile) {
        $ok = $true
      } else {
        $prompt = Read-Host "Accept? [Y/n]"
        $ok = (-not ($prompt -match '^(n|no)$'))
      }
      if (-not $ok) {
        Send-AppData $W @{ error = "transfer rejected" }
        throw "transfer rejected by receiver"
      }
      if (-not $W.TransitSide) { throw "peer did not send transit hints; cannot transfer file" }
      if (-not $OutFile) {
        $base = [IO.Path]::GetFileName($fname)
        if (-not $base) { $base = "wormhole-download.bin" }
        $destPath = Join-Path (Get-Location).Path $base
      } else {
        $destPath = $OutFile
        if (Test-Path -LiteralPath $destPath -PathType Container) {
          $destPath = Join-Path $destPath ([IO.Path]::GetFileName($fname))
        }
      }
      Send-AppData $W @{ answer = @{ file_ack = "ok" } }
      Write-Host "Receiving via transit..." -ForegroundColor Cyan
      Connect-Transit $W "receiver"
      Receive-FileOverTransit $W $fsize $destPath
    }
    else {
      throw "unknown offer: $($offer | ConvertTo-Json -Depth 5 -Compress)"
    }
    Send-Close $W
  }
}
finally {
  try { if ($W.Tcp) { $W.Tcp.Dispose() } } catch {}
  try { if ($W.Ws) { $W.Ws.Dispose() } } catch {}
  try { if ($W.Cts) { $W.Cts.Dispose() } } catch {}
  Stop-CryptoHelper
}
Write-Host "Done." -ForegroundColor Cyan
