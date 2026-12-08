-- title: No local account has an empty password
-- severity: high
-- iso: A.5.17
-- cis: 7.2.2
-- bsi: -
-- sets: -
SELECT 1 WHERE NOT EXISTS (SELECT 1 FROM shadow WHERE password_status = 'empty');
