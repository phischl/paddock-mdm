-- title: AppArmor enforces at least one profile
-- severity: medium
-- iso: A.8.7
-- cis: 1.3.1.4
-- bsi: -
-- sets: -
SELECT 1 WHERE EXISTS (SELECT 1 FROM apparmor_profiles WHERE mode = 'enforce');
