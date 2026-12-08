-- title: SSH empty passwords are refused
-- severity: high
-- iso: A.8.5
-- cis: 5.1.19
-- bsi: -
-- sets: managed file
SELECT 1 WHERE NOT EXISTS (SELECT 1 FROM deb_packages WHERE name = 'openssh-server')
  OR NOT EXISTS (SELECT 1 FROM sshd_config WHERE lower(option) = 'permitemptypasswords' AND lower(value) != 'no');
