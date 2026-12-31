- A compile that read the configuration before a change no longer publishes its bundle after a newer compile already
  found the device's bundle current, too large or blocked; the device is compiled again from the latest configuration.
  Before, the device could keep a bundle from outdated configuration, for example with a removed sudo right, until the
  next change. Both orders of such a race count as `conflict` in `paddock_compiler_bundles_total`.
