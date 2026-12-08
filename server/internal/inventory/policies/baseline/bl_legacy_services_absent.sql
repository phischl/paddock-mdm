-- title: No legacy network services are installed
-- severity: medium
-- iso: A.8.9
-- cis: -
-- bsi: -
-- sets: software catalog (forbid)
SELECT 1 WHERE NOT EXISTS (SELECT 1 FROM deb_packages WHERE name IN ('telnetd', 'rsh-server', 'nis', 'tftpd-hpa'));
