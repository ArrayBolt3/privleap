# privleap - Limited privilege escalation framework

privleap is a privilege escalation framework similar in purpose to sudo and
doas, but very different conceptually. It is designed to allow user-level
applications to run very specific operations as root without allowing full root
control of the machine. Unlike directly executable privilege escalation
frameworks like sudo, privleap runs as a background service that listens for
signals from other applications. Each signal can request a particular,
pre-configured action to be taken. Signals are authenticated, and each action
is taken only if the signal passes authentication. Once an action is running,
stdout and stderr from it is streamed to the client. Client stdin is not
streamed to the action by default, but this can be enabled for individual
actions. This system allows privleap to function without being SUID-root,
avoids a lot of the potential pitfalls of sudo, doas, run0, etc, and provides
additional protection for actions that might not expect untrusted input.

privleap is designed for security first and usability second. As such, it may
not be suitable for all use cases where you may have previously used sudo or
the like. For instance, privleap *intentionally* does not require a user to
reauthenticate to run an action. A user can run any action they are authorized
to run at any time. It is assumed that the system's other security controls
such as login prompts, screen lockers, etc. will prevent this from being
misused.

privleap consists of three executables: `leaprun` (the client), `leapctl` (a
privileged client for interacting with privleap's control mechanism), and
`privleapd` (the background process). `leaprun` can be used to run actions
(i.e. `leaprun stop-tor`). `privleapd` is executed by `init` as root and runs
continuously in the background, awaiting *signals* from `leaprun` or any other
application capable of speaking privleap's protocol. Note that
because privleap does not rely on SUID-root, *any* application can send
signals to `privleapd`, not just `leaprun`. `leaprun` is merely a convenience
utility to make privleap easier to use from within shell scripts and at the
command line. `leapctl` should usually only be used by other background
processes on the system, though it can be useful for debugging.

See the `leaprun(8)`, `leapctl(8)`, and `privleapd(1)` manpages for usage
instructions.

## Configuration

See the `privleap-conf.d(5)` manpage for all the details of privleap
configuration.

## Protocol

The privleap protocol is defined in PROTOCOL.md. If you want to implement your
own privleap client or server, this should give you the information you need.

## Testing

The following dependencies must be installed on the host system to run the
test suite:

* autopkgtest
* debhelper
* debian-archive-keyring
* mmdebstrap
* python3
* uidmap

Additionally, the `/usr/bin/newuidmap` and `/usr/bin/newgidmap`
executables must be SUID-root.

Additionally, if you want to use the QEMU testing mode, you will need to
install the appropriate `qemu-system-*` package for your host's architecture,
and will need to create an autopkgtest disk image at
`$HOME/autopkgtest-trixie.img` using `autopkgtest-build-qemu`. This image does
not need any special customizations. The host must support hardware
virtualization for this to work properly; as a result, Qubes OS cannot use
this mode.

It is recommended, though not necessarily required, that the host system
be running Debian 13 or a compatible derivative thereof such as
[Kicksecure](https://www.kicksecure.com/).

The test suite leverages Debian's autopkgtest tool, which allows running
the test suite in an isolated environment, unaffected by the host's
configuration for the most part. To run the tests, simply run the
`run_autopkgtest` script from the root of the source tree. The script will
function regardless of your current working directory when you call it. Do
**NOT** attempt to run the tests directly, they will cause damage to the system
they are run on!

When not using its QEMU mode, `run_autopkgtest` creates an unshare tarball
under `~/.cache/sbuild/trixie-amd64.tar.zst`. This tarball may eventually
become outdated as packages in Debian are upgraded, or it may end up
improperly built if you interrupt `run_autopkgtest` while it is building the
tarball initially. If for some reason you need to rebuild this tarball from
scratch before running the next test, run `run_autopkgtest --reset-tarball`.
This will delete the tarball and regenerate it, then run the tests as usual.

Run `./run_autopkgtest --help` for full use details.
