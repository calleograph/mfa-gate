; Служба и OpenVPN (официальный пакет с подписанным драйвером) ставятся вместе с программой. Установленный OpenVPN не трогаем.
!macro customInit
  nsExec::Exec 'sc.exe stop MfaGateVpn'      ; файлы работающей службы заменить нельзя
  Sleep 1500
!macroend

!macro customInstall
  ${IfNot} ${FileExists} "$PROGRAMFILES64\OpenVPN\bin\openvpn.exe"
    DetailPrint "OpenVPN"
    ExecWait 'msiexec.exe /i "$INSTDIR\resources\openvpn.msi" /qn /norestart ADDLOCAL=OpenVPN,Drivers,Drivers.OvpnDco,Drivers.TAPWindows6' $0
    ${If} $0 <> 0
    ${AndIf} $0 <> 3010
      MessageBox MB_ICONSTOP "OpenVPN не установлен (код $0). Перезагрузите компьютер и запустите установщик ещё раз." /SD IDOK
      SetErrorLevel 1
    ${EndIf}
  ${EndIf}
  Delete "$INSTDIR\resources\openvpn.msi"
  nsExec::ExecToLog '"$INSTDIR\resources\mfa-gate-vpn-service.exe" install'
  Pop $0
  ${If} $0 <> 0
    MessageBox MB_ICONSTOP "Служба VPN не запустилась. Перезагрузите компьютер и запустите установщик ещё раз." /SD IDOK
    SetErrorLevel 1
  ${EndIf}
!macroend

!macro customUnInstall
  nsExec::Exec '"$INSTDIR\resources\mfa-gate-vpn-service.exe" uninstall'
!macroend
