# MSI для групповых политик на чистой Windows: с неверным ключом установка откатывается, с верным поставщик включён,
# ключ не попадает в журналы msiexec, удаление MSI возвращает обычный вход. Запускается в CI от администратора.
param([Parameter(Mandatory)][string]$Msi)
$ErrorActionPreference = 'Stop'
$clsid = '{6D1F9C52-0B7E-4B39-9D0A-5A3C8E7F4210}'
$auth = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Authentication'
$filter = "$auth\Credential Provider Filters\$clsid"
function Check($ok, $what) { if (-not $ok) { throw "не так: $what" }; "верно: $what" }
function Msi([string[]]$argList) { (Start-Process msiexec -ArgumentList $argList -Wait -PassThru).ExitCode }

# вместо MFA Gate: ключ k:good принимается (404 на несуществующий запрос), остальные — нет
$server = Start-Job {
  $l = [Net.HttpListener]::new(); $l.Prefixes.Add('http://127.0.0.1:18080/'); $l.Start()
  while ($true) {
    $c = $l.GetContext()
    $c.Response.StatusCode = if ($c.Request.Headers['Authorization'] -eq 'Basic azpnb29k') { 404 } else { 401 }
    $b = [Text.Encoding]::UTF8.GetBytes('{"detail":"not_found"}'); $c.Response.ContentType = 'application/json'
    $c.Response.OutputStream.Write($b, 0, $b.Length); $c.Response.Close()
  }
}
try {
  foreach ($i in 1..50) { try { [Net.Sockets.TcpClient]::new('127.0.0.1', 18080).Close(); break } catch { Start-Sleep -Milliseconds 200 } }
  $common = @('/qn', '/norestart', 'URL=http://127.0.0.1:18080')

  $code = Msi (@('/i', $Msi, '/l*v', "$env:TEMP\login-bad.log") + $common + 'KEY=k:bad')
  Check ($code -ne 0 -and -not (Test-Path $filter)) "с неверным ключом установка отменена (код $code)"
  Check (-not (Select-String -Path "$env:TEMP\login-bad.log" -SimpleMatch 'k:bad' -Quiet)) 'неверный ключ не попал в журнал'

  $code = Msi (@('/i', $Msi, '/l*v', "$env:TEMP\login-good.log") + $common + 'KEY=k:good')
  Check ($code -eq 0 -and (Test-Path $filter) -and (Test-Path "$auth\Credential Providers\$clsid")) 'поставщик входа включён'
  Check (-not (Select-String -Path "$env:TEMP\login-good.log" -SimpleMatch 'k:good' -Quiet)) 'ключ не попал в журнал msiexec'
  $acl = (Get-Acl "$env:ProgramData\MFA Gate").Access.IdentityReference.Value
  Check ($acl.Count -eq 2) "настройки видят только SYSTEM и администраторы: $acl"
  $login = Get-ItemProperty 'HKLM:\SOFTWARE\MFA Gate\Login'
  Check ($login.Console + $login.Smartcard + $login.UAC -eq 0) 'по умолчанию консоль, UAC и смарт-карты не затронуты'

  $code = Msi @('/x', $Msi, '/qn', '/norestart', '/l*v', "$env:TEMP\login-remove.log")
  Check ($code -eq 0 -and -not (Test-Path $filter) -and -not (Test-Path "$auth\Credential Providers\$clsid")) "удаление вернуло обычный вход (код $code)"
} finally { Stop-Job $server; Remove-Job $server -Force }
