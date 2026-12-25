#!/bin/bash
# при обновлении dpkg вызывает сценарий прежней версии с «upgrade» — службу перезапустит новая
case "$1" in remove|purge) ;; *) exit 0 ;; esac
systemctl disable --now mfa-gate-vpn.service 2>/dev/null || true
rm -f /lib/systemd/system/mfa-gate-vpn.service /usr/bin/mfa-gate-vpn
systemctl daemon-reload 2>/dev/null || true
