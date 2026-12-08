-- title: SSH root login is disabled
-- severity: high
-- iso: A.8.2, A.8.5
-- cis: 5.1.20
-- bsi: -
-- sets: managed file
SELECT 1 WHERE NOT EXISTS (SELECT 1 FROM deb_packages WHERE name = 'openssh-server')
  OR (EXISTS (SELECT 1 FROM sshd_config WHERE lower(option) = 'permitrootlogin' AND lower(value) = 'no')
    AND NOT EXISTS (SELECT 1 FROM sshd_config WHERE lower(option) = 'permitrootlogin' AND lower(value) != 'no'));
