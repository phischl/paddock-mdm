-- title: Secure Boot is enabled
-- severity: medium
-- iso: A.8.1
-- cis: -
-- bsi: -
-- sets: -
SELECT 1 FROM secureboot WHERE secure_boot = 1;
