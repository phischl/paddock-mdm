-- title: /etc/shadow is protected
-- severity: high
-- iso: A.8.3
-- cis: 7.1.5
-- bsi: -
-- sets: -
SELECT 1 FROM file WHERE path = '/etc/shadow' AND uid = 0 AND substr(mode, -1) = '0';
