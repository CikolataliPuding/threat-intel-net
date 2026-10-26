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

## For Role 2 (docker-compose, not changed here)

- Mount `sensors/cowrie/etc/cowrie.cfg` and `userdb.txt` into `/cowrie/etc/` (read-only).
- Share the log directory `/cowrie/var/log/cowrie` with the sensor agent only (read-only on the agent side). It contains plaintext passwords, so no other container mounts it (spec Section 20.2).
- Cowrie listens on 2222; publish it as 22 on the honeypot network.

## Not covered yet

The `internal` zone persona for `ssh-int-01` depends on the decision in #9.
