- The agent now checks its private key files `sign.key` and `enc.key` on every check-in. A key file that is readable by
  group or others is reset to mode 0600 and reported as `device.tamper_protected_file_changed` with reason
  `key_file_insecure`. An encryption key that is a symlink or belongs to another user is not used (the device then
  receives no secrets, as without a key) and is reported the same way; the signing key is reported but kept in use so
  the device stays reachable.
