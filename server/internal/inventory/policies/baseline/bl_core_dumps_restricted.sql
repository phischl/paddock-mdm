-- title: Core dumps of privileged programs are restricted
-- severity: low
-- iso: A.8.12
-- cis: 1.5.3
-- bsi: -
-- sets: -
SELECT 1 FROM system_controls WHERE name = 'fs.suid_dumpable' AND current_value = '0';
