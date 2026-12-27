# Настоящие программы для сквозных проверок: FreeRADIUS, radclient, eapol_test, ldapsearch и ldapwhoami
FROM debian:13-slim
RUN apt-get update -q && DEBIAN_FRONTEND=noninteractive apt-get install -yq --no-install-recommends \
    freeradius freeradius-utils eapoltest ldap-utils >/dev/null && rm -rf /var/lib/apt/lists/*
