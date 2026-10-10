# TEST_LOG — gateway routing experiment (ADR-019)

Run on 2026-10-02, 16:05–16:13 UTC, one session, one machine. Outputs below are copied from the
session and trimmed (`…`) only where lines repeat. Nothing here was run against a host outside
the lab networks.

Lab addresses: `attacker_net` 172.30.0.0/24, `dmz_net` 172.31.0.0/24, `mgmt_net` 172.29.0.0/24.
attacker = 172.30.0.15, attacker2 (never blocked, control) = 172.30.0.16, target = 172.31.0.10,
gateway = .2 on each network, mgmt-stub = 172.29.0.10. `x.x.x.1` is always the Docker bridge
(the "host", here the Docker Desktop VM).

`req` = `docker exec <container> curl -s -m 3 -w ' | http=%{http_code} t=%{time_total}s' <url>`.
`curl_rc=28` is a timeout. `H` = `docker run --rm --net=host --cap-add NET_ADMIN <lab image> sh -c …`
(a container in the VM's host network namespace).

Stubs "needed for this test only": `stub.py` (honeypot / mgmt stand-in), `receiver.py`
(command receiver), `agent-sharedns` and `agent-mgmt` (action-agent stand-ins, `sleep infinity`).

## 0. Preflight

| Item | Observed |
|---|---|
| Host OS | Windows 11 Home 10.0.26200 |
| Docker | Docker Desktop, engine 29.8.1, WSL2 backend, firewall backend `iptables` |
| Kernel (VM and containers) | 6.18.40.1-microsoft-standard-WSL2 |
| Lab image | Alpine 3.24.2, `ipset v7.24`, `iptables v1.8.13 (nf_tables)` |
| ipset + `-m set` in a NET_ADMIN container | works |
| ipset without NET_ADMIN | `Kernel error received: Operation not permitted` (rc=1) |
| VM `DOCKER-USER` chain | reachable from a `--net=host --cap-add NET_ADMIN` container |
| `bridge-nf-call-iptables` in the VM | `1` |

The Docker engine was not running at the start; it was started with `docker desktop start`.

```
ipset create rc=0
ipset add rc=0
Members:
192.0.2.1 timeout 30
iptables set-match rc=0
-A FORWARD -m set --match-set pf_test src -j DROP
```

`DOCKER-USER` already contains Docker Desktop's own rules, starting with `-A DOCKER-USER -i eth0 -j ACCEPT`:

```
-N DOCKER-USER
-A DOCKER-USER -i eth0 -j ACCEPT
-A DOCKER-USER -i eth1 -j ACCEPT
-A DOCKER-USER ! -i eth0 -o services1 -p tcp -m tcp --dport 3128 -j ACCEPT
-A DOCKER-USER ! -i eth0 -o services1 -p tcp -m tcp --dport 5555 -j ACCEPT
-A DOCKER-USER ! -i eth0 -o services1 -p tcp -m tcp --dport 53 -j ACCEPT
-A DOCKER-USER ! -i eth0 -o services1 -p tcp -j REJECT --reject-with icmp-port-unreachable
```

## 1. Option A — gateway container (`docker-compose.option-a.yml`)

`docker compose up -d`: 2 s with the image already built. Gateway log and rules:

```
{"ts":"2026-10-02T16:05:51Z","service":"gateway","msg":"interfaces attacker=eth1 dmz=eth2 mgmt=eth0"}
-P INPUT DROP
-P FORWARD DROP
-A INPUT -i lo -j ACCEPT
-A INPUT -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT
-A INPUT -i eth0 -p tcp -m tcp --dport 9099 -j ACCEPT
-A FORWARD -m set --match-set threatnet_block src -j DROP
-A FORWARD -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT
-A FORWARD -s 172.30.0.0/24 -d 172.31.0.0/24 -i eth1 -o eth2 -j ACCEPT
```

| # | Check | Result |
|---|---|---|
| A1 | Traffic path passes through the gateway | pass |
| A2 | Target sees the real attacker IP | pass |
| A3 | Block with TTL drops traffic | pass |
| A4 | TTL expiry restores traffic | pass |
| A5 | Manual unblock restores traffic | pass |
| A6 | Established connection is cut on block | pass |
| A7 | Gateway restart | rules come back, **all blocks are lost** |
| A8 | Attacker cannot reach `mgmt_net` through the gateway | pass |
| A9 | Return route without giving the honeypot a capability | pass with a one-shot helper; **lost when the target restarts** |
| A10 | `dmz_net` as `internal: true` | **fail** (host drops the forwarded packets) |

### A1 — path
```
$ docker exec attacker ip route get 172.31.0.10
172.31.0.10 via 172.30.0.2 dev eth0 src 172.30.0.15
$ req attacker
{"server": "target", "client_ip": "172.30.0.15"} | http=200 t=0.001142s | curl_rc=0
$ docker exec gateway iptables -L FORWARD -v -n      (counters zeroed before the request)
   11   853 ACCEPT  all  --  *    *    0.0.0.0/0      0.0.0.0/0      ctstate RELATED,ESTABLISHED
    1    60 ACCEPT  all  --  eth1 eth2 172.30.0.0/24  172.31.0.0/24
$ docker exec gateway conntrack -L | grep 172.31.0.10
tcp 6 119 TIME_WAIT src=172.30.0.15 dst=172.31.0.10 sport=54588 dport=8080 src=172.31.0.10 dst=172.30.0.15 sport=8080 dport=54588 [ASSURED]
```
Without the routes via the gateway the attacker cannot reach the DMZ or mgmt at all (Docker's own
isolation), so the gateway cannot be bypassed:
```
attacker -> target direct:     | http=000 t=3.002290s | curl_rc=28
attacker -> mgmt-stub direct:  | http=000 t=3.001876s | curl_rc=28
```

### A2 — source IP
```
{"server": "target", "client_ip": "172.30.0.15"} | http=200 …   (attacker)
{"server": "target", "client_ip": "172.30.0.16"} | http=200 …   (attacker2)
{"ts": "2026-10-02T16:06:07.480114+00:00", "service": "target", "msg": "request", "client_ip": "172.30.0.15", …}
```
No NAT rule exists in the gateway.

### A3, A4 — block with TTL 20 s, expiry
```
16:06:08  ipset add threatnet_block 172.30.0.15 timeout 20 -exist     rc=0
attacker:            | http=000 t=3.001819s | curl_rc=28
attacker2 (control): {"server": "target", "client_ip": "172.30.0.16"} | http=200
16:06:17 172.30.0.15 timeout 10      | http=000 t=3.001573s | curl_rc=28
16:06:26 172.30.0.15 timeout 1       {"server": "target", "client_ip": "172.30.0.15"} | http=200 t=2.035997s
16:06:34 Members: (empty)            {"server": "target", "client_ip": "172.30.0.15"} | http=200 t=0.000924s
```
The entry disappeared 20 s after it was added; the 16:06:26 request succeeded on a SYN retransmit
right after expiry (t=2.04 s). The block took effect on the next request (sub-second; not timed
more precisely).

### A5 — manual unblock, and idempotency
```
ipset add … timeout 3600 -exist  ->  | http=000 … curl_rc=28
ipset del threatnet_block 172.30.0.15   rc=0  ->  {"server": "target", …} | http=200
second add with -exist:      rc=0
add without -exist:          ipset v7.24: Element cannot be added to the set: it's already added   rc=1
second del (no -exist):      ipset v7.24: Element cannot be deleted from the set: it's not added   rc=1
```
Finding: the spec's unblock command `ipset del <ip>` is **not** idempotent; `ipset del … -exist` is
(used by `receiver.py`, rc=0 observed).

### A6 — established connection
`/stream` sends one line per second; the block is added during the stream.
```
16:07:13 tick 0 client_ip=172.30.0.15
…
16:07:17 tick 4 client_ip=172.30.0.15
16:07:17 >>> BLOCK
16:07:18 tick 5 client_ip=172.30.0.15
16:07:27 stream ended                      (curl -m 14 timeout; nothing received after tick 5)
   20  1200 DROP  all  --  *  *  0.0.0.0/0  0.0.0.0/0  match-set threatnet_block src
```
The connection is black-holed, not reset: the attacker's packets (ACKs) are dropped, so the
server's data is never acknowledged. One more line arrived within ~1 s of the block. This works
because the set rule is placed **before** the ESTABLISHED rule.

### A7 — gateway restart
```
172.30.0.15 timeout 599              | http=000 … curl_rc=28      (blocked before restart)
docker restart gateway: 16:10:04.96 -> 16:10:08.83  (3.9 s)
{"ts":"2026-10-02T16:10:08Z","service":"gateway","msg":"interfaces attacker=eth0 dmz=eth1 mgmt=eth2"}
Number of entries: 0
previously blocked attacker: {"server": "target", "client_ip": "172.30.0.15"} | http=200
```
- The rules are re-created by the entrypoint, the set is empty: every active block is gone while
  the database would still say `BLOCKED`.
- Interface names changed across the restart (attacker side `eth1` → `eth0`). Rules must not
  hard-code `ethN`; the entrypoint resolves them by subnet.
- `ipset save` to a file + `ipset restore -exist` after the restart brought the entry back
  (`restore rc=0`, attacker blocked again), but with the saved timeout (600), not the time that
  was actually left.
- Not measured: whether packets are forwarded between container start and "rules loaded"
  (`ip_forward=1` is set by Docker before the entrypoint runs).

### A8 — management plane
The attacker was given a route to `mgmt_net` via the gateway on purpose (worst case).
```
mgmt-stub from mgmt_net (control):  {"server": "mgmt-stub", "client_ip": "172.29.0.20"} | http=200
attacker -> mgmt-stub 172.29.0.10:                       | http=000 t=3.001886s | curl_rc=28
attacker -> gateway mgmt IP receiver 172.29.0.2:9099:    http=000 curl_rc=28
attacker -> gateway attacker-side IP 172.30.0.2:9099:    http=000 curl_rc=28
attacker ping gateway:                                   1 packets transmitted, 0 packets received
```
Honeypot stand-in initiating connections (T-09):
```
target -> attacker (new conn):  nc_rc=1
target -> mgmt-stub via gateway: | http=000 t=3.001564s | curl_rc=28
```

### A9 — return route (pitfall 2)
`target-route-init` shares the target's network namespace (`network_mode: service:target`), has
NET_ADMIN, runs `ip route replace 172.30.0.0/24 via 172.31.0.2` and exits (exit code 0). The target
itself has no capability:
```
$ docker exec target ip route
default via 172.31.0.1 dev eth0
172.30.0.0/24 via 172.31.0.2 dev eth0
$ docker exec target sh -c 'ip route replace default via 172.31.0.1'
RTNETLINK answers: Operation not permitted
```
Unexpected: with the return route **removed** the request still succeeded on this machine.
```
$ docker exec target ip route get 172.30.0.15
172.30.0.15 via 172.31.0.1 dev eth0 src 172.31.0.10
$ req attacker
{"server": "target", "client_ip": "172.30.0.15"} | http=200
```
`tcpdump` in the gateway showed only the attacker→target direction (`eth1 In` / `eth2 Out`, 14
packets, no reply packets): the replies went through the Docker bridge on the host, not through
the gateway. This asymmetric path is a side effect of the host's rules, not something to rely on.

After `docker restart target` the route was gone (the helper does not run again):
```
default via 172.31.0.1 dev eth0
172.31.0.0/24 dev eth0 proto kernel scope link src 172.31.0.10
```
Variant tested: the helper also runs `ip route replace default via 172.31.0.2`. Inbound still
works, and everything the target initiates now reaches the gateway's FORWARD chain and is dropped:
```
192.0.2.1 via 172.31.0.2 dev eth0 src 172.31.0.10
target->mgmt nc_rc=1
Chain FORWARD (policy DROP 2 packets, 120 bytes)
```
With the Docker default route left in place the target still has a NATed path out through the host
that the gateway does not see (`default via 172.31.0.1`; not exercised, to stay inside the lab).

### A10 — `dmz_net` with `internal: true` (`docker-compose.option-a.internal.yml`)
```
$ docker exec target ip route
172.30.0.0/24 via 172.31.0.2 dev eth0
172.31.0.0/24 dev eth0 proto kernel scope link src 172.31.0.10
$ req attacker
 | http=000 t=3.002224s | curl_rc=28
$ H 'iptables -L DOCKER-INTERNAL -v -n'
    3   180 DROP  all  --  *  br-5eaadf9e2761  !172.31.0.0/24  0.0.0.0/0
```
Fails: with `bridge-nf-call-iptables=1` the host's `DOCKER-INTERNAL` chain drops packets on the
DMZ bridge whose source is outside the DMZ subnet, which is exactly what forwarded attacker
traffic looks like. Docker's `internal` flag cannot be used on `dmz_net` with Option A.

### Action-agent trigger mechanisms on Option A

**(a) agent shares the gateway network namespace** (`network_mode: service:gateway`, NET_ADMIN)
```
ipset rc=0 / 172.30.0.15 timeout 30    -> attacker | http=000 … curl_rc=28
agent can reach mgmt: {"server": "mgmt-stub", "client_ip": "172.29.0.2"} | http=200
same without NET_ADMIN: ipset v7.24: Kernel error received: Operation not permitted   rc=1
```
After `docker restart gateway`:
```
agent-sharedns state: running
inside agent: ipset list -n -> threatnet_block, rc=0;  interfaces with an IPv4 address: 1 (lo only)
agent: ipset add threatnet_block 172.30.0.99 timeout 30 -exist   -> rc=0
gateway: Number of entries: 0
```
The agent stays attached to the old, dead namespace. Its commands return success and have no
effect on the real gateway — a silent failure, and the agent has also lost `mgmt_net`.

**(b) command receiver inside the gateway** (`receiver.py`, bound to the mgmt IP, INPUT allows it
only on the mgmt interface; caller `agent-mgmt` has no capability)
```
POST /block {"ip":"172.30.0.15","ttl_seconds":30}  -> {"rc": 0} http=200 ; 172.30.0.15 timeout 29 ; attacker curl_rc=28
POST /unblock                                      -> {"rc": 0} http=200 ; attacker http=200
POST /block {"ip":"172.30.0.15; rm -rf /"}         -> http=400 (rejected by ipaddress parsing)
attacker -> receiver: curl_rc=28 on both gateway addresses (see A8)
```
The test receiver has no authentication; anything on `mgmt_net` can call it.

**(c) `docker exec` / docker.sock**: `docker exec gateway ipset add …` works from the host (rc=0;
it is how every check above was driven). Mounting docker.sock into the agent was not done.

## 2. Option B — host `DOCKER-USER` chain (`docker-compose.option-b.yml`)

No gateway container. Set and rule were created in the VM's host namespace:
```
$ H 'ipset create threatnet_block hash:ip timeout 0 -exist; iptables -I DOCKER-USER 1 -m set --match-set threatnet_block src -j DROP'
create rc=0
rule rc=0
-A DOCKER-USER -m set --match-set threatnet_block src -j DROP
-A DOCKER-USER -i eth0 -j ACCEPT
```

| # | Check | Unchanged topology | B2: published port | B3: attacker on `dmz_net` |
|---|---|---|---|---|
| B1 | Attacker reaches the target | **fail** | pass | pass |
| B2 | Target sees the real attacker IP | n/a | **fail** (sees 172.31.0.1) | pass (sees 172.31.0.15) |
| B3 | Block with TTL drops traffic | n/a | pass | pass |
| B4 | TTL expiry restores traffic | n/a | pass | not tested |
| B5 | Manual unblock restores traffic | n/a | pass | pass |
| B6 | Established connection is cut | n/a | pass | not tested |
| B7 | Restart (Docker Desktop restart) | n/a | set **and rule** lost | same host state |
| B8 | Attacker cannot reach `mgmt_net` | pass | pass | not tested |

### B1 — unchanged topology (separate networks, nothing published)
```
$ req attacker http://172.31.0.11:8080/
 | http=000 t=3.001667s | curl_rc=28
$ H 'iptables -L DOCKER -v -n'
    3   180 DROP  all  --  !br-9aae7490591a  br-9aae7490591a  0.0.0.0/0  0.0.0.0/0
```
Docker's own `DOCKER` chain drops traffic between two bridge networks. Option B cannot pass
attacker→DMZ traffic unless the topology changes.

### B2 — target publishes a port (`18080:8080`)
```
$ req attacker  http://172.30.0.1:18080/   -> {"server": "target", "client_ip": "172.31.0.1"} | http=200
$ req attacker2 http://172.30.0.1:18080/   -> {"server": "target", "client_ip": "172.31.0.1"} | http=200
$ req attacker  http://172.31.0.10:8080/   -> {"server": "target", "client_ip": "172.31.0.1"} | http=200
{"ts": "2026-10-02T16:11:17.562445+00:00", "service": "target", "msg": "request", "client_ip": "172.31.0.1", …}
```
Both attackers appear to the target as `172.31.0.1`, the DMZ bridge address: the host masquerades
traffic that crosses bridges (`-A POSTROUTING -s 172.30.0.0/24 ! -o br-… -j MASQUERADE`).
The honeypot can no longer tell attackers apart.

The published port is also reachable from the Windows host:
```
$ curl http://127.0.0.1:18080/   (from Windows)
{"server": "target", "client_ip": "172.31.0.1"} | http=200
```
Blocking itself works, because `DOCKER-USER` sees the packet before the masquerade:
```
ipset add threatnet_block 172.30.0.15 timeout 20  -> attacker | http=000 t=3.001557s | curl_rc=28
                                                     attacker2 {"server": "target", …} | http=200
    3   180 DROP  all  --  *  *  0.0.0.0/0  0.0.0.0/0  match-set threatnet_block src
after 20 s: Members: (empty) -> attacker http=200
add timeout 600 -> curl_rc=28 ; ipset del -> http=200
established: tick 4 at 16:11:52, >>> BLOCK 16:11:52, tick 5 at 16:11:53, "stream ended" 16:12:02
attacker -> mgmt-stub 172.29.0.10: | http=000 t=3.001503s | curl_rc=28
```

### B3 — attacker attached to `dmz_net` (shared network)
```
$ req attacker-shared http://172.31.0.10:8080/  -> {"server": "target", "client_ip": "172.31.0.15"} | http=200
ipset add threatnet_block 172.31.0.15 timeout 600 -> | http=000 t=3.001907s | curl_rc=28
   19  1132 DROP  all  --  *  *  0.0.0.0/0  0.0.0.0/0  match-set threatnet_block src
ipset del -> http=200
```
Source IP is preserved and the block works, but only because bridged traffic is passed through
iptables (`bridge-nf-call-iptables=1`), and the attacker now sits in the same L2 network as the
honeypot: there is no `attacker_net` and no perimeter any more.

### B7 — restart
One entry (`172.30.0.15 timeout 3600`) and the rule were left in place, then `docker desktop restart`
(16:12:38 → 16:12:54, 16 s):
```
ipset sets: []
-N DOCKER-USER
-A DOCKER-USER -i eth0 -j ACCEPT
…  (only Docker Desktop's own rules)
```
Both the set and the DROP rule are gone, and nothing in Option B re-creates the rule.

### Action-agent trigger mechanisms on Option B
The set lives in the host network namespace, so whichever mechanism is used ends up needing
host-level access:
- (a)/(b) the agent or a receiver runs with `network_mode: host` + NET_ADMIN (this is the `H`
  helper used above, observed working). Such a container can edit every Docker firewall rule,
  and on `network_mode: host` it is not a member of `mgmt_net`.
- (c) docker.sock: not tested; it would additionally need a privileged helper container.

## 3. Privileges used in the lab

| Where | Privilege | Why |
|---|---|---|
| A: `gateway` | NET_ADMIN, `net.ipv4.ip_forward=1` | iptables/ipset and routing in its own namespace |
| A: `attacker`, `attacker2` | NET_ADMIN | `ip route … via gateway` (spec Section 9) |
| A: `target-route-init` | NET_ADMIN, target's netns, exits immediately | return route without giving the honeypot a capability |
| A: `agent-sharedns` | NET_ADMIN, gateway's netns | mechanism (a) only |
| A: `agent-mgmt`, `target`, `mgmt-stub` | none | — |
| A, test driver only | `docker run --network container:target --cap-add NET_ADMIN` | removing/re-adding routes for A9 |
| B and preflight | `--net=host --cap-add NET_ADMIN` | reading/writing the VM's `DOCKER-USER` chain and ipset |
| nowhere | `privileged`, docker.sock mount, `--pid=host` | not used |

## 4. Cleanup

```bash
docker compose -f docker-compose.option-b.yml down --remove-orphans
docker compose -f docker-compose.option-a.yml down --remove-orphans
docker rm -f gwlab-b-target-nopub          # ad-hoc container from B1
docker rmi threatnet-gwlab:latest
# Host rule and set from Option B (needed only if Docker Desktop was not restarted in between):
#   iptables -D DOCKER-USER -m set --match-set threatnet_block src -j DROP
#   ipset destroy threatnet_block
```
In this session the host rule and set were removed by the Docker Desktop restart in B7. Verified
afterwards:
```
containers: [0]
networks: bridge host none
host ipsets: []
threatnet rules in host iptables: [0]
DOCKER-USER: identical to the preflight listing (Docker Desktop's six rules)
images: (none)
git status: ?? docs/adr/ADR-019-gateway-routing-method.md   ?? gateway/lab/
```
Left as it is: Docker Desktop is running (it was stopped before the session).
