#!/bin/bash
set -e
APP="/opt/MFA Gate VPN"
chown root:root "$APP/chrome-sandbox"; chmod 4755 "$APP/chrome-sandbox"
chown root:root "$APP/resources/mfa-gate-vpn-service"; chmod 755 "$APP/resources/mfa-gate-vpn-service"
ln -sf "$APP/mfa-gate-vpn" /usr/bin/mfa-gate-vpn
install -m 644 "$APP/resources/mfa-gate-vpn.service" /lib/systemd/system/mfa-gate-vpn.service
if [ -d /run/systemd/system ]; then
  systemctl daemon-reload
  systemctl enable mfa-gate-vpn.service
  systemctl restart mfa-gate-vpn.service
fi
update-desktop-database -q /usr/share/applications 2>/dev/null || true
