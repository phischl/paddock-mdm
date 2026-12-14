-- title: No restart is pending
-- severity: medium
-- iso: A.8.8
-- cis: -
-- bsi: -
-- sets: reboot policy (M20)
SELECT 1 WHERE NOT EXISTS (SELECT 1 FROM file WHERE path = '/var/run/reboot-required');
