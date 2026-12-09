-- title: Host firewall is enabled
-- severity: high
-- iso: A.8.20
-- cis: 4.2.3
-- bsi: -
-- sets: managed file + unit
SELECT 1 WHERE EXISTS (SELECT 1 FROM systemd_units WHERE id = 'ufw.service' AND active_state = 'active')
  AND EXISTS (SELECT 1 FROM augeas WHERE path = '/etc/ufw/ufw.conf' AND label = 'ENABLED' AND lower(value) = 'yes');
