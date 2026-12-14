-- title: ptrace is restricted
-- severity: low
-- iso: A.8.7
-- cis: 1.5.2
-- bsi: -
-- sets: -
SELECT 1 FROM system_controls WHERE name = 'kernel.yama.ptrace_scope' AND CAST(current_value AS INTEGER) >= 1;
