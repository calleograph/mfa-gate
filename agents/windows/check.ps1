# Установка второго фактора на чистую Windows: с неверным ключом ничего не меняется, с верным — поставщик входа загружается, remove возвращает всё назад.
param([Parameter(Mandatory)][string]$Exe)
$ErrorActionPreference = 'Stop'
$clsid = '{6D1F9C52-0B7E-4B39-9D0A-5A3C8E7F4210}'
$auth = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Authentication'
$filter = "$auth\Credential Provider Filters\$clsid"
function Check($ok, $what) { if (-not $ok) { throw "не так: $what" }; "верно: $what" }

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
  & $Exe setup --url http://127.0.0.1:18080 --key k:bad
  Check ($LASTEXITCODE -ne 0 -and -not (Test-Path $filter)) 'с неверным ключом вход не изменён'
  & $Exe setup --url http://127.0.0.1:18080 --key k:good
  Check ($LASTEXITCODE -eq 0 -and (Test-Path $filter) -and (Test-Path "$auth\Credential Providers\$clsid")) 'поставщик входа включён'
  $acl = (Get-Acl "$env:ProgramData\MFA Gate").Access.IdentityReference.Value
  Check ($acl.Count -eq 2) "настройки видят только SYSTEM и администраторы: $acl"
  $object = [Activator]::CreateInstance([Type]::GetTypeFromCLSID([Guid]$clsid))
  Check ($null -ne $object) 'библиотека поставщика загружается'
  $login = Get-ItemProperty 'HKLM:\SOFTWARE\MFA Gate\Login'
  Check ($login.Console + $login.Smartcard + $login.UAC -eq 0) 'без ключей консоль, UAC и смарт-карты не затронуты'
  & $Exe setup --console mfa --uac mfa --allow-smartcard
  $login = Get-ItemProperty 'HKLM:\SOFTWARE\MFA Gate\Login'
  Check ($LASTEXITCODE -eq 0 -and $login.Console -eq 1 -and $login.Smartcard -eq 1 -and $login.UAC -eq 1) 'ключи --console, --uac и --allow-smartcard записаны'
  & $Exe test
  Check ($LASTEXITCODE -eq 0) 'test видит включённый второй фактор'
  & "$env:ProgramFiles\MFA Gate\mfa-gate-login.exe" remove
  Check ($LASTEXITCODE -eq 0 -and -not (Test-Path $filter) -and -not (Test-Path "$auth\Credential Providers\$clsid")) 'remove вернул обычный вход'
} finally { Stop-Job $server; Remove-Job $server -Force }
