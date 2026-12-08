-- title: IPv4 forwarding is disabled
-- severity: medium
-- iso: A.8.20
-- cis: 3.3.1
-- bsi: -
-- sets: -
SELECT 1 FROM system_controls WHERE name = 'net.ipv4.ip_forward' AND current_value = '0';
