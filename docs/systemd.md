<!-- SPDX-FileCopyrightText: 2026 mxcat contributors -->
<!-- SPDX-License-Identifier: MPL-2.0 -->

# systemd user units

mxcat does not install, enable, or write unit files, and the daemon remains usable without systemd. Example units live under `examples/systemd/`:

- [`mxcat-daemon@.service`](../examples/systemd/mxcat-daemon@.service): a template where `%i` is the mxcat profile name. It runs `mxcat --profile %i daemon` in the foreground with `Restart=on-failure`.
- [`mxcat-listen-example.service`](../examples/systemd/mxcat-listen-example.service): a concrete listener unit for service `example` on the `default` profile. Copy and edit it for each explicitly configured listener. It is bound to `mxcat-daemon@default.service` with `PartOf=` and `BindsTo=` and sets `Environment=MXCAT_NO_AUTO_START=1`. If you change its `--profile default` to another profile, update `--profile` in both `ExecStart` and `ExecStop`, update the profile text in `Description=`, change the unit references in `After=`, `Wants=`, `BindsTo=`, and `PartOf=` to `mxcat-daemon@<profile>.service`, install and enable that daemon instance, and use a matching listener unit name.

## Restart behavior

- `mxcat listen` stays attached to the daemon while the listener runs. The listener job is daemon-owned: SIGTERM or Ctrl+C detaches the CLI and leaves the listener active, so the listener unit sets `ExecStop=/usr/bin/mxcat --profile default stop --name example --connect-only`. Without `ExecStop`, `systemctl --user stop` would stop only the attachment and leave the listener running in the daemon.
- `stop --connect-only` never auto-starts a daemon. If the daemon is absent or the job is already gone, `ExecStop` exits 0 without spawning a daemon; during a normal listener stop or restart, cleanup therefore cannot create an untracked daemon or race the daemon singleton profile lock.
- `MXCAT_NO_AUTO_START=1` disables CLI auto-start for every client command in the listener unit. The listener connects only to the daemon managed by `mxcat-daemon@default.service` (started through `Wants=` and ordered with `After=`); if the daemon is unavailable the CLI reports `DAEMON_FAILURE` (exit 9) instead of spawning a competing daemon. Non-systemd CLI invocations keep the default auto-start behavior; `MXCAT_NO_AUTO_START` defaults to false.
- The listener unit declares `PartOf=mxcat-daemon@default.service` and `BindsTo=mxcat-daemon@default.service`. Stopping the daemon unit stops the listener unit and its daemon-owned job, so `systemctl --user stop mxcat-daemon@default.service` leaves the profile stopped instead of resurrecting listener work after `RestartSec`. Restarting the daemon restarts the listener lifecycle, and `Restart=on-failure` reconnects and re-registers the configured listen job after the daemon returns. Listener state is not persisted across daemon restarts: credentials and approvals are restored, but jobs and sessions are always recreated.
- If the daemon exits unexpectedly, the attached CLI reports a daemon failure and exits non-zero. `Restart=on-failure` starts the listener unit again after `RestartSec=5`; because auto-start is disabled in the systemd unit, the CLI only reconnects to the systemd-managed daemon and re-registers the listener once it is available.
- A daemon with no jobs exits cleanly with status 0 after 60 seconds idle, and a clean signal-requested shutdown without errors also exits 0. `Restart=on-failure` does not restart that clean exit. An accept-loop error or a shutdown timeout with tracked tasks still running exits 9 (`DAEMON_FAILURE`), so `Restart=on-failure` restarts a daemon whose IPC accept loop failed or whose shutdown hung.
- When both example units are enabled, the listener unit orders after `mxcat-daemon@default.service`; the daemon singleton lock still serializes concurrent startup.

## Configuration and hardening

Both units assume the binary is installed at `/usr/bin/mxcat`. If the binary is elsewhere, update every executable path in the installed unit: `ExecStart` and `ExecStop` in the listener unit, and `ExecStart` in the daemon template. The release procedure installs the binary at `/usr/local/bin/mxcat`, so a release installation must change both listener paths together; editing only `ExecStart` leaves `ExecStop` pointing at a missing binary and the listener job running after unit stop. The profile is selected with `--profile` (`default` in the listener example, `%i` in the daemon template). Keep the listener's `--profile` consistent with its `mxcat-daemon@<profile>.service` ordering/lifecycle unit references: changing only one side binds the listener to the wrong daemon unit or a missing profile. `Description=` is human-readable profile text, not a unit reference. The user manager supplies `HOME` and `XDG_RUNTIME_DIR`; configuration lives in `$XDG_CONFIG_HOME/mxcat/config.toml` (usually `~/.config/mxcat/config.toml`), state in `$XDG_STATE_HOME/mxcat/<profile>/` (usually `~/.local/state/mxcat/<profile>/`), and the private socket and lock in `$XDG_RUNTIME_DIR/mxcat/<profile>/`. `$XDG_RUNTIME_DIR` must already exist as a private `0700` user directory.

The example units do not depend on `network-online.target`: it is a system-manager target that user units cannot order against, and mxcat contacts Matrix and WebRTC on demand. The examples set `NoNewPrivileges=yes` and `UMask=0077`. They intentionally leave home state directories and network access available: mxcat writes atomic `0600` state and log files under the user's state directory and needs Matrix HTTPS and WebRTC UDP sockets. `ProtectHome` is not enabled because state and config reside under the home directory. Filesystem-namespacing directives such as `PrivateTmp=` and `ProtectSystem=` generally have no effect in per-user units unless `PrivateUsers=yes` (unprivileged user namespaces) is enabled, so the examples do not set them or claim that hardening. `PrivateUsers=yes` is also not enabled because IPC `SO_PEERCRED` UID mapping, private runtime/state path access, and WebRTC socket operations have not been validated inside a user namespace. More restrictive sandboxing can break WebRTC socket operations or the state store; test any additional hardening on the target distribution.

## Headless limitations

- **Store passphrase.** mxcat has no OS keyring backend and reads the profile passphrase from `/dev/tty`. A systemd unit has no controlling terminal and cannot unlock an encrypted profile store. The daemon starts with the store locked after a restart; run an interactive command such as `mxcat --profile default devices` in a session sharing the same `$XDG_RUNTIME_DIR` to unlock the running daemon. The listener unit retries every `RestartSec` seconds and succeeds after unlock. Do not put the passphrase in a unit `Environment=`, `EnvironmentFile=`, or `ExecStart`.
- **Network disclosure.** External STUN or Matrix TURN requires the pre-gathering disclosure prompt on `/dev/tty`. A headless unit cannot confirm it and fails closed with `NETWORK_DISCLOSURE_REQUIRED` or `NETWORK_DISCLOSURE_DECLINED`. The listener example therefore uses `--no-stun --turn off` (host candidates only, suitable for a reachable LAN or direct host path). For public STUN or `--turn matrix`, start the listener from an interactive terminal, or add a non-interactive consent mechanism only if a future reviewed change introduces one.
- **User scope.** These are user units (`systemctl --user`), not system services. They run as the login user with that user's profile, runtime directory, and permissions. `loginctl enable-linger USER` is needed if the user manager should run without an active login session; enabling linger is an operator decision and is not performed by these units.
- **No automatic installation.** Copying units into `~/.config/systemd/user/`, reloading the user manager, enabling them, and adjusting paths are manual steps.

## Manual installation and use

Install the daemon template unit before enabling the listener unit; the listener's `After=`, `Wants=`, `BindsTo=`, and `PartOf=` reference `mxcat-daemon@default.service`:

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

Stopping the listener unit runs `ExecStop` with `--connect-only` and stops the daemon-owned listener; it succeeds without spawning a daemon if the daemon or job already disappeared. Stopping the daemon unit terminates all remaining profile jobs and sessions and, through `PartOf=` and `BindsTo=`, also stops the listener unit so listener work is not recreated under an untracked daemon. Starting the listener unit again pulls in `mxcat-daemon@default.service` through `Wants=`.

## Verification

The example units are checked with the static assertions in `crates/mxcat-cli/tests/systemd_units.rs` and, when available, `systemd-analyze verify`. Verifying literal units where `/usr/bin/mxcat` is not installed reports only the missing executable path; verifying copies with that path substituted by an available binary exits cleanly when the unit syntax is valid. This is static unit verification: the units have not been booted under a live systemd user manager, so restart timing, user-manager linger behavior, and interactive unlock after a real daemon crash remain operator-side checks listed as pending external gates in [Verification and tests](testing.md).
