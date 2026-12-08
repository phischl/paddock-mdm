-- title: Kernel log is restricted to privileged users
-- severity: low
-- iso: A.8.12
-- cis: -
-- bsi: -
-- sets: -
SELECT 1 FROM system_controls WHERE name = 'kernel.dmesg_restrict' AND current_value = '1';
