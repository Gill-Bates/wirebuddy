---
title: Automatic Host Updates
---

# Automatic Host Updates

The host updater replaces the WireBuddy container on explicitly enrolled hosts with the image digest of a
tracked tag. It runs on the host, outside the WireBuddy container, and touches only the Compose service you
enrol. It is optional: without an enrolment file nothing happens, and the Compose defaults stay unchanged.

The files live in `tools/host-updater/`. The updater needs Python 3.11 or newer, Docker with Compose and `tar`.

## What one run does

1. Takes a per-target lock. A second run on the same target exits with code 75.
2. Resolves the tracked tag once to an image index digest and requires that the index contains the host's
   platform. An optional evidence check can veto the digest.
3. If the running container already uses that digest, it stops here: no pull, backup or restart.
4. Skips a digest that was quarantined by an earlier failed rollout (exit code 3).
5. Pulls the digest. A failed pull changes nothing.
6. Records the previous image and build generation, stops the service and writes an encrypted snapshot of the
   data directory (SQLite, configuration, TSDB state). The service is stopped so the snapshot is consistent.
7. Writes the override file, which pins only that service to the digest, and starts it with `docker compose up`.
8. Waits for readiness and then runs the role check, both bounded by `ready_timeout`.
9. On failure it quarantines the digest and restores the previous image. If `data_compat_command` proves the
   data contract compatible, only the image is restored; otherwise the matching snapshot is restored as well.
   The data written by the failed version is kept next to the data directory in `<data_dir>.failed-<time>`.
   If the previous version fails its checks too, the target halts (exit code 4) until the owner clears it.

A run that was interrupted is resolved first: the journal in the state directory records the phase, and the
next run either restarts the previous image, verifies the replacement, or rolls it back.

## Enrolment

Copy `tools/host-updater/enrolment.example.toml` to `/etc/wirebuddy-updater/enrolment.toml`, restrict it to
root and fill one `[[target]]` per Compose service. Before enrolling a host, confirm:

- the deployment paths, the target role and the Compose service and container names,
- a recovery channel to the host that does not depend on the VPN WireBuddy manages,
- access to the snapshot directory and to the snapshot decryption key, kept off the host's data directory,
- the encryption, role-check, evidence and compatibility commands (the example file shows only placeholders).

The role check is required. It is the contract between your operations and the updater. For a master it must
prove that the control plane answers and DNS resolves. For a node it must prove that the node is enrolled, sends
heartbeats and passes tunnel traffic. Validate the file with `host-updater.py check-config --config <file>`. Test a restore of
a snapshot on a spare host before the timer is enabled.

The override file is plain JSON (valid YAML) holding only the image reference. Add it as the last `-f` file
when you run Compose by hand, and keep secrets in `.env` as before.

## Timer

```bash
install -m 0755 -D tools/host-updater/host-updater.py /usr/local/lib/wirebuddy-updater/host-updater.py
install -m 0644 tools/host-updater/wirebuddy-updater@.service tools/host-updater/wirebuddy-updater@.timer /etc/systemd/system/
systemctl daemon-reload
systemctl enable --now wirebuddy-updater@<target>.timer
```

## Canary and fleet rollout

`host-updater.py fleet --config <file>` runs the `[[fleet]]` members in order: the first is the canary, the
rest follow one after another after `canary_soak` seconds. Each member's `run_command` executes the updater on
its host, for example through your own SSH or automation channel. Any non-zero exit pauses the fleet and the
next invocation exits with code 5. Investigate, then run `host-updater.py resume --config <file>`. When a
fleet coordinates the rollout, do not also enable the per-host timers for those targets.

## Limits

A single-container replacement interrupts the service briefly. WireBuddy uses host networking and shared VPN
interfaces, so a blue/green start of two instances is not supported. The updater does not publish images and
does not clean the registry; keep the previous build and every digest pinned on an enrolled host.
