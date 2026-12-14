-- title: The root account has no usable password
-- severity: high
-- iso: A.8.2
-- cis: 5.4.2.4
-- bsi: -
-- sets: -
SELECT 1 WHERE EXISTS (SELECT 1 FROM shadow WHERE username = 'root' AND password_status NOT IN ('active', 'empty'));
