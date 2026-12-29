# MSI программы VPN для групповых политик: установка ставит программу и службу, удаление MSI убирает службу.
# OpenVPN ставится заранее (MSI его не ставит). Запускается в CI от администратора.
param([Parameter(Mandatory)][string]$Msi, [Parameter(Mandatory)][string]$OpenVpnMsi)
$ErrorActionPreference = 'Stop'
function Msi([string[]]$argList) { (Start-Process msiexec -ArgumentList $argList -Wait -PassThru).ExitCode }

if (-not (Test-Path "$env:ProgramFiles\OpenVPN\bin\openvpn.exe")) {
  $code = Msi @('/i', (Resolve-Path $OpenVpnMsi).Path, '/qn', '/norestart', 'ADDLOCAL=OpenVPN,Drivers,Drivers.OvpnDco,Drivers.TAPWindows6')
  if ($code -ne 0) { throw "OpenVPN: код $code" }
}

$code = Msi @('/i', (Resolve-Path $Msi).Path, '/qn', '/norestart', '/l*v', "$env:TEMP\vpn-install.log")
if ($code -ne 0) { throw "установка MSI: код $code" }
if ((Get-Service MfaGateVpn).Status -ne 'Running') { throw 'служба не запущена' }
"верно: MSI установлен, служба запущена"

$code = Msi @('/x', (Resolve-Path $Msi).Path, '/qn', '/norestart', '/l*v', "$env:TEMP\vpn-remove.log")
if ($code -ne 0) { throw "удаление MSI: код $code" }
for ($i = 0; $i -lt 30 -and (Get-Service MfaGateVpn -ErrorAction SilentlyContinue); $i++) { Start-Sleep 1 }
if (Get-Service MfaGateVpn -ErrorAction SilentlyContinue) { throw 'служба осталась после удаления MSI' }
'верно: удаление MSI убрало службу'
