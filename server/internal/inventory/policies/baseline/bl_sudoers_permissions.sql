-- title: /etc/sudoers is owned by root with mode 0440
-- severity: high
-- iso: A.8.2
-- cis: -
-- bsi: -
-- sets: sudo
SELECT 1 FROM file WHERE path = '/etc/sudoers' AND uid = 0 AND mode = '0440';
