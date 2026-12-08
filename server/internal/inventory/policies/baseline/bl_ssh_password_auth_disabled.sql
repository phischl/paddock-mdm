-- title: SSH password authentication is disabled
-- severity: medium
-- iso: A.8.5
-- cis: -
-- bsi: -
-- sets: managed file
SELECT 1 WHERE NOT EXISTS (SELECT 1 FROM deb_packages WHERE name = 'openssh-server')
  OR (EXISTS (SELECT 1 FROM sshd_config WHERE lower(option) = 'passwordauthentication' AND lower(value) = 'no')
    AND NOT EXISTS (SELECT 1 FROM sshd_config WHERE lower(option) = 'passwordauthentication' AND lower(value) != 'no'));
