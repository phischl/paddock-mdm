-- title: Time synchronization is active
-- severity: low
-- iso: A.8.17
-- cis: 2.3.1.1
-- bsi: -
-- sets: time
SELECT 1 WHERE EXISTS (SELECT 1 FROM systemd_units WHERE id IN ('systemd-timesyncd.service', 'chrony.service') AND active_state = 'active');
