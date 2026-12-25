# Установка на чистой Windows, работа службы и удаление — запускается в CI.
$ErrorActionPreference = 'Stop'
$setup = (Get-ChildItem release/*-windows.exe).FullName
$p = Start-Process $setup '/S' -Wait -PassThru
if ($p.ExitCode -ne 0) { throw "установщик: код $($p.ExitCode)" }
if ((Get-Service MfaGateVpn).Status -ne 'Running') { throw 'служба не запущена' }
$ovpn = "$env:ProgramFiles\OpenVPN\bin\openvpn.exe"
& $ovpn --version | Select-Object -First 1
if ((Get-AuthenticodeSignature $ovpn).Status -ne 'Valid') { throw 'подпись openvpn.exe' }
Get-NetAdapter -IncludeHidden | Where-Object InterfaceDescription -match 'OpenVPN|TAP' | Format-Table Name, InterfaceDescription

$pipe = New-Object IO.Pipes.NamedPipeClientStream '.', 'mfa-gate-vpn', 'InOut'
$pipe.Connect(5000)
$utf8 = New-Object Text.UTF8Encoding $false
$r = New-Object IO.StreamReader $pipe, $utf8
$w = New-Object IO.StreamWriter $pipe, $utf8
$w.AutoFlush = $true
function Send($m) { $w.WriteLine(($m | ConvertTo-Json -Compress)) }
function Until($test) { while ($true) { $l = $r.ReadLine(); if ($null -eq $l) { throw 'служба закрыла канал' }; Write-Host $l; $m = $l | ConvertFrom-Json; if (& $test $m) { return $m } } }
$openssl = "$env:ProgramFiles\Git\usr\bin\openssl.exe"
$ca = (& $openssl req -x509 -newkey rsa:2048 -nodes -keyout "$env:TEMP\k.pem" -subj '/CN=test' 2>$null) -join "`n"
$key = "-----BEGIN OpenVPN Static key V1-----`n" + (('0123456789abcdef0123456789abcdef' + "`n") * 16) + '-----END OpenVPN Static key V1-----'
$profileText = "remote 127.0.0.1 9`nproto udp`nverify-x509-name mfa-gate-vpn name`n<ca>`n$ca`n</ca>`n<tls-crypt>`n$key`n</tls-crypt>`n"
$null = Until { $true }
Send @{ cmd = 'connect'; profile = '1'; config = $profileText; login = 'user'; password = 'x' }
$null = Until { param($m) $m.state -eq 'connecting' }
Start-Sleep 4
Send @{ cmd = 'log' }
$log = (Until { param($m) $m.type -eq 'log' }).lines
if (-not ($log -match 'link remote')) { throw 'OpenVPN не начал подключение' }
Send @{ cmd = 'disconnect' }
$null = Until { param($m) $m.type -eq 'status' -and $m.state -eq 'disconnected' }
$pipe.Dispose()

$env:PYTHONUTF8 = '1'
python windows/connect.py
if ($LASTEXITCODE -ne 0) { throw 'подключение к серверу' }

$un = Get-ChildItem "$env:ProgramFiles\MFA Gate VPN\Uninstall*.exe"
Start-Process $un.FullName '/S' -Wait
for ($i = 0; $i -lt 30 -and (Get-Service MfaGateVpn -ErrorAction SilentlyContinue); $i++) { Start-Sleep 1 }
if (Get-Service MfaGateVpn -ErrorAction SilentlyContinue) { throw 'служба осталась после удаления' }
Write-Host 'установка, служба и удаление в порядке'
