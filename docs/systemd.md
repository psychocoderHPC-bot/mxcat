<!-- SPDX-FileCopyrightText: 2026 mxcat contributors -->
<!-- SPDX-License-Identifier: MPL-2.0 -->

# systemd user units

Design section 3.3 allows an explicitly configured user unit to keep a
listener recoverable across daemon restarts. mxcat does **not** install,
enable, or write unit files, and the daemon remains usable without systemd.
Example units live under `examples/systemd/`:

- [`mxcat-daemon@.service`](../examples/systemd/mxcat-daemon@.service): a
  template where `%i` is the mxcat profile name. It runs
  `mxcat --profile %i daemon` in the foreground with `Restart=on-failure`.
- [`mxcat-listen-example.service`](../examples/systemd/mxcat-listen-example.service):
  a concrete listener unit for service `example` on the `default` profile.
  Copy and edit it for each explicitly configured listener.

## What restart behavior means

- `mxcat listen` stays attached to the daemon while the listener runs. The
  listener job is daemon-owned: SIGTERM or Ctrl+C detaches the CLI and leaves
  the listener active, so the listener unit sets
  `ExecStop=/usr/bin/mxcat --profile default stop --name example`. Without
  `ExecStop`, `systemctl --user stop` would stop only the attachment and leave
  the listener running in the daemon.
- If the daemon exits unexpectedly, the attached CLI reports a daemon failure
  and exits non-zero. `Restart=on-failure` starts the listener unit again
  after `RestartSec=5`; the CLI connects to the restarted daemon or auto-starts
  one, then re-registers the configured listen job. Listener state is not
  persisted across daemon restarts: credentials and approvals are restored,
  but jobs and sessions are always recreated.
- A daemon with no jobs exits cleanly with status 0 after 60 seconds idle.
  `Restart=on-failure` does not restart that clean idle exit.
- When both example units are enabled, the listener unit orders after
  `mxcat-daemon@default.service` and the daemon singleton lock still
  serializes concurrent startup.

## Configuration and hardening

Both units assume the binary is installed at `/usr/bin/mxcat`; change
`ExecStart` if it is elsewhere. The profile is selected with `--profile`
(`default` in the listener example, `%i` in the daemon template). The user
manager supplies `HOME` and `XDG_RUNTIME_DIR`; configuration lives in
`$XDG_CONFIG_HOME/mxcat/config.toml` (usually `~/.config/mxcat/config.toml`),
state in `$XDG_STATE_HOME/mxcat/<profile>/` (usually
`~/.local/state/mxcat/<profile>/`), and the private socket/lock in
`$XDG_RUNTIME_DIR/mxcat/<profile>/`. `$XDG_RUNTIME_DIR` must already exist as
a private `0700` user directory.

The examples set `NoNewPrivileges=yes`, `PrivateTmp=yes`, `ProtectSystem=full`,
and `UMask=0077`. They intentionally leave home state directories and network
access available: mxcat writes atomic `0600` state and log files under the
user's state directory and needs Matrix HTTPS and WebRTC UDP sockets.
`ProtectHome` is not enabled because state and config reside under the home
directory. More restrictive sandboxing can break WebRTC socket operations or
the state store; test any additional hardening on the target distribution.

## Headless limitations

- **Store passphrase.** mxcat has no OS keyring backend and reads the profile
  passphrase from `/dev/tty`. A systemd unit has no controlling terminal and
  cannot unlock an encrypted profile store. The daemon starts with the store
  locked after a restart; run an interactive command such as
  `mxcat --profile default devices` in a session sharing the same
  `$XDG_RUNTIME_DIR` to unlock the running daemon. The listener unit retries
  every `RestartSec` seconds and succeeds after unlock. Do not put the
  passphrase in a unit `Environment=`, `EnvironmentFile=`, or `ExecStart`.
- **Network disclosure.** External STUN or Matrix TURN requires the
  pre-gathering disclosure prompt on `/dev/tty`. A headless unit cannot
  confirm it and fails closed with `NETWORK_DISCLOSURE_REQUIRED` or
  `NETWORK_DISCLOSURE_DECLINED`. The listener example therefore uses
  `--no-stun --turn off` (host candidates only, suitable for a reachable LAN
  or direct host path). For public STUN or `--turn matrix`, start the listener
  from an interactive terminal, or add a non-interactive consent mechanism
  only if a future reviewed change introduces one.
- **User scope.** These are user units (`systemctl --user`), not system
  services. They run as the login user with that user's profile, runtime
  directory, and permissions. `loginctl enable-linger USER` is needed if the
  user manager should run without an active login session; enabling linger is
  an operator decision and is not performed by these units.
- **No automatic installation.** Copying units into `~/.config/systemd/user/`,
  reloading the user manager, enabling them, and adjusting paths are manual
  steps.

## Manual installation and use

```bash
install -Dm644 -t ~/.config/systemd/user examples/systemd/mxcat-daemon@.service
install -Dm644 examples/systemd/mxcat-listen-example.service \
    ~/.config/systemd/user/mxcat-listen-example.service
systemctl --user daemon-reload
systemctl --user enable --now mxcat-daemon@default.service
systemctl --user enable --now mxcat-listen-example.service
```

Inspect and stop the services explicitly:

```bash
systemctl --user status mxcat-daemon@default.service mxcat-listen-example.service
systemctl --user stop mxcat-listen-example.service
systemctl --user stop mxcat-daemon@default.service
```

Stopping the listener unit runs `ExecStop` and stops the daemon-owned listener.
Stopping the daemon unit terminates all remaining profile jobs and sessions.

## Verification

Unit syntax was checked with `systemd-analyze verify` (systemd 255, Ubuntu)
on both `hal` and `fwk394`, and re-run during historical I24 validation at
pre-PR #1/#2 main `e3a502501b97b4d4ba779aaa34e4b638cb9e0688` (tree
`bfcb5e7e1099684400ba04c22e33b14562576aea`). The example units are unchanged
by PR #1/#2, and the check was not rerun on merged main `f67a2e6`. Verifying the literal example
units reports only `Command /usr/bin/mxcat is not executable: No such file or
directory` because mxcat is not installed at `/usr/bin/mxcat` in those
validation containers; verifying copies with that path substituted by
`/bin/true` exits 0 with no diagnostics on both hosts. This is static
syntax/unit verification only: the units were not booted under a live systemd
user manager, so restart timing, user-manager linger behavior, and interactive
unlock after a real daemon crash remain operator-side checks and are listed as
pending external gates in [Testing](testing.md).
