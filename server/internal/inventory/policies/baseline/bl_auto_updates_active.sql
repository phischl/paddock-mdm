-- title: Automatic security updates are active
-- severity: high
-- iso: A.8.8
-- cis: -
-- bsi: -
-- sets: updates
SELECT 1 WHERE EXISTS (SELECT 1 FROM systemd_units WHERE id = 'apt-daily-upgrade.timer' AND active_state = 'active')
  AND EXISTS (SELECT 1 FROM deb_packages WHERE name = 'unattended-upgrades');
