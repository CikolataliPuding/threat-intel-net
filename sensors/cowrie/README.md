# Cowrie (SSH honeypot) configuration

Issue #42, spec Section 9.2 (believability). Role 5.

## What is set and why

| Setting | Cowrie default | This persona |
|---|---|---|
| `[honeypot] hostname` | `svr04` | `web-prod-03` |
| `[ssh] version` | `SSH-2.0-OpenSSH_9.2p1 Debian-2+deb12u3` | `SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.10` |
| `[shell] kernel_version` | `6.1.0-21-amd64` | `5.15.0-122-generic` |
| `[shell] kernel_build_string` | Debian 6.1.90-1 | Ubuntu 5.15 build string |
| `userdb.txt` | bundled list | `etc/userdb.txt` (web server accounts) |

The values describe one consistent host (Ubuntu 22.04 LTS: OpenSSH 8.9p1, kernel 5.15).
`tests/unit/test_cowrie_config.py` fails if any of them returns to the Cowrie default.

## JSON log for the agent

`[output_jsonlog]` writes `var/log/cowrie/cowrie.json` under the Cowrie install root
(`/cowrie` in the container) = `SENSOR_LOG_PATH=/cowrie/var/log/cowrie/cowrie.json`
(`.env.example`, spec Section 17.1). The sensor agent tails this file.

## Personas (issues #42, #114, decision on #9)

Two Cowrie instances with the same image and different files, so an insider does not meet the
DMZ host twice. The zone comes from the sensor registry, not from these files.

| | DMZ (`ssh-01`) | Internal (`ssh-int-01`) |
|---|---|---|
| Files | `etc/`, `honeyfs/` | `internal/etc/`, `internal/honeyfs/` |
| Host | `web-prod-03`, Ubuntu 22.04.5 LTS | `db-backup-02`, Ubuntu 20.04.6 LTS |
| `[ssh] version` | `OpenSSH_8.9p1 Ubuntu-3ubuntu0.10` | `OpenSSH_8.2p1 Ubuntu-4ubuntu0.11` |
| Kernel | `5.15.0-122-generic` | `5.4.0-196-generic` |
| Accounts that accept a login | `root`, `ubuntu`, `deploy`, `admin` | `root`, `postgres`, `dbadmin`, `ubuntu` |

Neither persona uses Cowrie's stock Debian values. Debian 12 is Cowrie's default, so a Debian
internal host would have been the fingerprint we avoid.

### Fake filesystem (`honeyfs`)

Cowrie serves `cat /etc/passwd`, `/etc/os-release`, `/etc/issue` and similar from `honeyfs`.
The stock files are Debian-flavoured, so each persona overrides the ones that would contradict
its banner: `hostname`, `hosts`, `issue`, `issue.net`, `os-release`, `passwd` (no `phil`, the
stock Cowrie user). They contain no real data and no name or address of a real organisation.
The tests check that every file agrees with `[honeypot] hostname` and with the banner.

The directory layout under `/cowrie/honeyfs` was not checked against a running Cowrie image:
the repository has no Cowrie image or version yet (Role 2, #41). Check it when the image is
chosen. Files not overridden here still come from the image's own contents.

### Login rules

- Only accounts that have a login shell in the persona's `honeyfs/etc/passwd` accept a password.
  On a real Ubuntu `www-data` and the other service accounts use `nologin`, so accepting an SSH
  login for them would give the honeypot away. `www-data` was removed.
- `root` accepts every password except `root`, `password` and `123456`. This is a deliberate
  trade-off against believability: a brute force reaches `login_success` within a few attempts,
  which keeps the demo (Section 31) short. A real, hardened server would not allow it.

## For Role 2 (docker-compose, not changed here)

- Mount `sensors/cowrie/etc/cowrie.cfg` and `userdb.txt` into `/cowrie/etc/` (read-only) and
  `sensors/cowrie/honeyfs` to `/cowrie/honeyfs` (read-only) for `ssh-01`. For `ssh-int-01` mount
  the same targets from `sensors/cowrie/internal/` (`internal/etc/...`, `internal/honeyfs`).
- Share the log directory `/cowrie/var/log/cowrie` with the sensor agent only (read-only on the agent side), one volume per Cowrie instance. It contains plaintext passwords, so no other container mounts it (spec Section 20.2).
- Cowrie listens on 2222; publish it as 22 on the honeypot network.
