-- title: Host firewall is enabled
-- severity: high
-- iso: A.8.20
-- cis: 4.2.3
-- bsi: -
-- sets: managed file + unit
SELECT 1 WHERE EXISTS (SELECT 1 FROM nftables WHERE key = 'name' AND value = 'ufw-user-input' AND parent LIKE '%/chain');
