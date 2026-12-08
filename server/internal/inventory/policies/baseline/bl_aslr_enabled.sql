-- title: Address space layout randomization is enabled
-- severity: medium
-- iso: A.8.7
-- cis: 1.5.1
-- bsi: -
-- sets: -
SELECT 1 FROM system_controls WHERE name = 'kernel.randomize_va_space' AND current_value = '2';
