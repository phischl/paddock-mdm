package reconcile

// HimmelblauKey exposes the embedded repository key to the external tests.
func HimmelblauKey() []byte { return himmelblauKey }

// PackageCommand exposes the process-group runner of apt-get and dpkg.
var PackageCommand = packageCommand

// Shred exposes the overwrite of the install passphrase.
var Shred = shred

// LoginFail exposes the failure report of the login reconciler.
func LoginFail(l *Login, stage string, err error) Result { return l.fail("login", stage, err) }

// LoginEmit emits a login.* event as another reconciler (for example the NSS shield) would.
func LoginEmit(l *Login, typ string, data any) { l.Events.emit(typ, data) }
