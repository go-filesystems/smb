# One file server and its Kerberos KDC, for the interop tests of the in-house
# client engine: Samba (smbd, Debian 13 package samba) and an MIT KDC
# (krb5-kdc), nothing else. Provisioned by the tests with `docker exec`.
FROM debian:trixie
ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update \
 && apt-get install -y --no-install-recommends samba samba-ad-dc samba-ad-provision smbclient ldb-tools krb5-kdc krb5-admin-server krb5-user \
 && rm -rf /var/lib/apt/lists/*
