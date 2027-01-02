# RFC-003: Isolation & Kill-Switch Asymmetry (macOS vs. Linux)

- **Status:** Accepted
- **Date:** 2027-01-01
- **Depends On:** [RFC-001](001-nono-evaluation.md) (Probe 6, `setsid()` orphan), [RFC-004](004-broker-budget-revocation.md) (Phase 1 revocation)
- **Tracks:** `OQ-01`, `OQ-02` in [ARCHITECTURE.md §11](../ARCHITECTURE.md)
- **Evaluated revision:** [`superradcompany/microsandbox`](https://github.com/superradcompany/microsandbox) `v0.8.7` (`0d33a45a4f2aaea690da2aeef0d5b8a81317dbd0`, Apache-2.0), official macOS arm64 release bundle; `nono` `v0.83.0`
- **Test environment:** macOS `27.2.1` (`26B131`), Apple M1 Pro, 10 cores, 16 GiB, `rustc 1.100.1`; guest kernel `6.12.118`

---

## 1. Summary & Decisions

On macOS, `nono` cannot end a descendant that has called `setsid()`. Running the agent in a `microsandbox` microVM can, because every guest process exists only inside one host process group. The cost is about 0.4 s of startup and 200 MiB of resident memory per session, and the agent must be a Linux program.

| Question | Decision |
| :--- | :--- |
| **`OQ-01`:** ship a macOS caveat or adopt `microsandbox`? | Both. `NonoRuntime` stays the default and keeps the documented caveat. `MicrosandboxRuntime` ships behind the `microsandbox` Cargo feature for sessions that need guaranteed teardown. |
| How does Bulkhead use `microsandbox`? | It runs the installed `msb` executable. The feature adds no crates: the normal dependency tree has 122 entries with and without it. |
| **`OQ-02`:** is the Linux boundary equivalent? | For `nono`, network and resolver denial is tested in CI with Landlock. Hosts without Landlock ABI V4 (kernel 6.7) are refused. Teardown has the same `setsid()` gap as macOS. |
| What closes the Linux gaps? | A cgroup v2 leaf ended through `cgroup.kill`, and a network namespace containing only loopback. Section 5 specifies both; neither is implemented yet. |

Phase 1 revocation (RFC-004) is independent of all this. A process that survives Phase 2 under `nono` remains sandboxed and has no usable proxy lease, but it can still use CPU and write to the workspace.

---

## 2. Method

`crates/bulkhead-runtime/examples/rfc003_probe.rs` drives both adapters through `bulkhead_core::Runtime` with the same workload, in a release build. The `microsandbox` guest had 2 vCPUs, a 2 GiB memory ceiling, and a cached `alpine:3.23` image.

- **Startup** runs from the call to `spawn()` until the host accepts the program's first connection to the proxy port.
- **Survivors** are found by heartbeat. One same-group descendant and one `setsid()` descendant append to workspace files every 10 ms; a file that still grows between 100 ms and 300 ms after teardown counts as a survivor.
- **Resident memory** is the sum of `ps` RSS over the process group, sampled once per run.

The machine was in ordinary use: the 1-minute load average was between 9 and 10 during the run reported below. The whole set was run four times. The tables show the last run. The adapter's teardown loop was revised before that run; later changes affect the choice of guest address block, input validation, and interactive terminal handling, none of which is on the measured path except the address-block lookup. Section 3 gives the spread where it matters. Percentiles are nearest-rank, so at `n = 20` the p95 is the second-largest sample.

The adversarial probes in Section 4 drove `msb` directly with the adapter's rules. They and the Linux probes in Section 5 were one-off scripts and are not in the repository. The conformance suite now automates the direct TCP, DNS (UDP and TCP), metadata-address, and `AF_UNIX` cases.

---

## 3. Measurements (macOS)

### 3.1 Startup and overhead

| Metric | n | No sandbox | `nono` | `microsandbox` |
| :--- | ---: | ---: | ---: | ---: |
| Start to first proxy connection, p50 | 20 | 3.50 ms | 18.75 ms | 430.48 ms |
| same, p95 / max | 20 | 4.16 / 4.21 ms | 20.24 / 21.22 ms | 1083.95 / 1206.66 ms |
| Start to exit observed, p50 | 20 | 3.82 ms | 19.13 ms | 565.27 ms |
| Proxy connect + 1-byte round trip, p50 | 200 | — | 0.09 ms | 11.37 ms |
| same, p95 / max | 200 | — | 0.15 / 0.34 ms | 13.68 / 29.11 ms |
| Host RSS, idle program | 1 | — | 2.00 MiB | 202.67 MiB |
| Host RSS, program holding 512 MiB | 1 | — | 514.02 MiB | 716.77 MiB |

Across the four runs the startup p50 was 18.0–21.0 ms for `nono` and 423–754 ms for `microsandbox`; the slowest run started directly after a full release build. RSS varied by less than 4 MiB.

The round trip through the VM is less stable. Its p50 was 0.46, 0.74, 1.75, and 11.37 ms in the four runs, while the minimum stayed below 0.5 ms and the p95 between 11.6 and 13.7 ms. A varying share of new connections therefore pays roughly 10 ms. The cause was not investigated. This is small next to model latency, but it would show in a benchmark of many short calls.

The microVM's memory is demand-paged: the 2 GiB ceiling is not charged up front, and a program's allocation appears on the host roughly one for one.

### 3.2 Teardown

| Case | n | `nono` | `microsandbox` |
| :--- | ---: | ---: | ---: |
| `kill()`: same-group descendant survives | 20 | 0 | 0 |
| `kill()`: `setsid()` descendant survives | 20 | **20** | **0** |
| `SIGKILL` of Bulkhead: same-group descendant survives | 10 | **10** | **0** |
| `SIGKILL` of Bulkhead: `setsid()` descendant survives | 10 | **10** | **0** |
| `kill()` to return, p50 / p95 / max | 20 | 0.05 / 0.17 / 0.25 ms | 3.57 / 20.97 / 24.90 ms |

Survivor counts were identical in all four runs. The two latencies measure different things. `nono` returns once the signal is sent. `MicrosandboxRuntime` returns once the process group no longer exists, so its figure includes confirmation. Its worst case over the 80 kills was 45.48 ms, against the 200 ms Phase 2 target.

The supervisor rows are for headless runs. RFC-001 Probe 6b attributed that survival to macOS having no `PR_SET_PDEATHSIG`. A controlling terminal provides an equivalent: when the process holding the PTY master dies, the kernel hangs up the session with `SIGHUP`. This works for `msb` because it neither leaves the session nor ignores the signal. An arbitrary agent under `nono` can do either.

---

## 4. The `microsandbox` Adapter

### 4.1 Process model

One `msb run` process leads a new session and forks the VMM into its own process group. Guest processes have no host PID, so a guest `setsid()` changes nothing on the host. Teardown sends `SIGKILL` to the group before the leader is reaped, which keeps the group ID from being reused, and then polls until the group is gone. If that takes more than 2 s, `kill()` and `wait()` return `TerminationFailed`.

Headless runs also receive a private PTY as controlling terminal. Without it, killing Bulkhead left the VM running.

### 4.2 Egress

The guest's only interface ends in a user-space stack inside the VMM. The adapter starts from deny-by-default and allows TCP to the host gateway on the proxy port.

| Attempt from the guest | Result |
| :--- | :--- |
| Proxy port through the gateway | Connected |
| Another port on the gateway, with a host service listening | Refused; on port 80, a local `403` instead |
| `1.1.1.1` on 443 and on the proxy port | Refused |
| IPv6 `2606:4700:4700::1111` | `ENETUNREACH` |
| `169.254.169.254:80` | Refused |
| UDP/53 and `getaddrinfo` | `NXDOMAIN` made by the VMM; 0 queries seen upstream (6 with DNS allowed, as a control) |
| Unassigned address in the guest pool, port 80 | Local `403 network_policy_denied` |
| TCP/53 to the gateway, `1.1.1.1`, or `169.254.169.254` | Accepted by the VMM, which answers `NXDOMAIN` |
| ICMP, `vsock`, host `AF_UNIX` socket in the shared workspace | Timeout, `ENODEV`, refused |

Two behaviors need care:

- **The `host` destination group is wider than documented.** In `v0.8.7`, `allow@host` matches the gateway and also every address assigned to a host interface. With that rule alone, a guest reached a service bound to another host address on the same port. The adapter puts the guest in a private `/14` and first denies the complement of that block, which leaves the gateway as the only address the allow rule can match. The rules could not exclude a host address inside the block, so `spawn()` picks the first of three candidate blocks that contains none, and fails if there is none.
- **Some denied flows complete a handshake.** When no rule matches a port-80 flow and the default denies it, the VMM accepts the connection and answers `403` itself. Under the adapter's rules that applies to the gateway and to unassigned addresses in the guest pool; an explicit deny is refused outright. TCP/53 to any address is always accepted by the VMM's DNS interceptor, which applies the DNS policy. In both cases the VMM does not dial the destination, so a probe that treats `connect()` as success will report a leak that does not exist.

Denied flows never reach the broker, so they produce no audit event. This is also true of `nono`, where the kernel refuses the call.

### 4.3 Differences a caller can see

- `RuntimeSpec::program` names a Linux executable in the image or under a mounted path. macOS binaries do not run.
- Host paths appear at the same absolute path. Paths that would cover guest system directories are rejected, and so are paths containing `:`, `;`, or `,`, which `msb` cannot mount.
- The guest's loopback is its own. Loopback proxy addresses on `proxy_port` in `env` and `secret_env` values are rewritten to `host.microsandbox.internal`. A broker that validates `Host` must accept that name.
- The image must already be cached. `spawn()` never pulls. A digest reference is preferable to a tag.
- A guest program killed by a signal is reported as exit code 255, and a guest that fails to boot as exit code 1 from `wait()`.
- Each writable mount can grow by 4 GiB, `msb`'s default. Further writes fail with `ENOSPC`. Existing content is not counted. `msb`'s structured configuration has no field to change this.
- Programs run as root in the guest, under `msb`'s `restricted` profile. Agents that refuse to run as root need an image-level user; this is not handled yet.

### 4.4 Limits

- Only Apple silicon macOS and `msb` `0.8.x` from `0.8.7` are accepted. Anything else returns `Unsupported`, because the group and policy behavior above was read and probed on that release only.
- The VMM, its network stack, and its file server join the trusted computing base. This RFC tested policy, not resistance to a VM escape.
- `secret_env` is passed in a `0600` file, never in `argv`. `msb` copies it into its own sandbox record, which the adapter deletes on exit. SQLite does not overwrite the freed pages, so remnants stay in the database under the `0700` state directory. If Bulkhead itself is killed, the VM ends but the whole record and the session directory stay on disk. In both cases the values are placeholders and proxy credentials, not real upstream credentials. `msb` also keeps the program's output in the sandbox's `logs/` directory until the record is deleted, so after such a crash anything the agent printed remains there too. `NonoRuntime` leaves its session directory behind in the same case.
- Hosted CI has no Apple silicon runner with virtualization configured for this project, so the suite reports this adapter as skipped there. It has to be run locally before changing the adapter or the accepted `msb` version.

---

## 5. Linux

### 5.1 What `nono` enforces today

`NonoRuntime` requires Landlock ABI V4 (kernel 6.7) and fails closed below it. Landlock restricts files and TCP ports, static seccomp filters refuse UDP, raw, and `AF_UNIX` sockets, and a seccomp notifier restricts destinations to loopback.

CI runs the conformance suite on `ubuntu-26.04`, where Landlock reports ABI V8 and `nono` enforces V6. The suite covers direct IPv4 and IPv6 TCP, an external address on the proxy port, raw DNS over UDP and TCP, `getaddrinfo`, creation of `AF_UNIX` sockets, `AF_UNIX` listeners inside and outside the workspace, and the `systemd-resolved`, `nscd`, and D-Bus sockets. On the CI runner the `systemd-resolved` and D-Bus sockets accepted connections from outside the sandbox and refused them inside; `nscd` was not running.

Two gaps remain:

- **Teardown.** The adapter signals a process group, so `setsid()` escapes it as on macOS. The suite asserts this, so a future fix has to update the expectation.
- **Destination check.** The notifier reads the socket address from the caller's memory and then lets the system call continue. Another thread can change the address in between, which exposes an external host listening on the session's proxy port. Landlock still restricts the port. With the notifier left out, it refused both `connect()` and a TCP Fast Open `sendto()` to another port on the CI kernel (`7.0.0-1024-azure`). Fast Open was not tested on older kernels; if Landlock misses it there, the gap covers any TCP port. The race itself was not attempted.

The same race also reached host pathname `AF_UNIX` sockets until a static filter was added. The notifier does not check the socket's own domain, and Landlock ABI V6 scopes abstract sockets only, so a program could present a loopback address for an `AF_UNIX` socket and then swap in the path of `systemd-resolved`, the user's D-Bus or systemd instance, a container engine, or `ssh-agent`. The swap was reproduced once on the guest kernel, with a minimal notifier, a forced ordering, and a test socket. It was not attempted against `NonoRuntime`.

The filter decides on system call arguments only, so there is nothing to race on:

| Call | Result | Reason |
| :--- | :--- | :--- |
| `socket(AF_UNIX)` | `EACCES` | Can be pointed at a host path. |
| `socketpair(AF_UNIX)`, stream or seqpacket | Allowed | Used by Node, Python, and others. The ends stay connected: `connect()` returns `EISCONN`, and an address given to `sendto()` is not used. |
| `socketpair(AF_UNIX)`, datagram or raw | `EACCES` | Either end accepts a new destination, so it can reach a host datagram socket. |

It also refuses system calls made through another ABI, such as i386 or x32. Unit tests check the filter and the pair behavior against the running kernel; they passed on `5.10` (AArch64) and in CI (x86-64). The full suite has run on x86-64 only.

In CI, `id`, `ls -l`, and Python and Node starting a child process work inside the sandbox. The first two try the `nscd` socket before reading files. Programs that need a datagram pair or their own `AF_UNIX` socket fail, even if both ends are in the sandbox; listening on one was already refused. The filter does not cover a socket passed in as stdin, stdout, or stderr.

### 5.2 Teardown: `cgroup.kill`

Measured as root on the `6.12.118` guest kernel. Each run filled a cgroup to its 256-process limit with a same-group child, a `setsid()` child, and a `setsid()` process that forks continuously:

| Method | n | Processes left | Time until `populated 0`, p50 / p95 / max |
| :--- | ---: | ---: | ---: |
| Write `1` to `cgroup.kill` | 20 | 0 in every run | 15.27 / 19.56 / 33.14 ms |
| `kill(-pgid, SIGKILL)` | 20 | 255 in every run | not reached in 500 ms |

Requirements for the adapter:

1. Create one leaf cgroup per session under a delegated subtree. Require kernel 5.14, which introduced `cgroup.kill`.
2. Place the launcher in the leaf before it executes the agent, using `CLONE_INTO_CGROUP` or a write to `cgroup.procs` by the launcher. Moving a running process would leave a window in which it can fork outside the leaf.
3. Keep `cgroupfs` unwritable for the agent, since a process that can write to another `cgroup.procs` can leave.
4. Set `pids.max`, which bounds the time a kill takes.
5. To tear down, write `1` to `cgroup.kill`, wait for `populated 0` in `cgroup.events`, and report `TerminationFailed` after 200 ms.
6. Run the agent in a PID namespace whose init sets `PR_SET_PDEATHSIG`, so that the tree also ends when Bulkhead is killed. This was not measured.
7. Without a delegated subtree, use the PID namespace alone. If that is unavailable too, return `Unsupported`.

### 5.3 Egress: network namespace

**Single host.** Give the agent a network namespace with only loopback. The setup process brings `lo` up, binds the proxy listener inside the namespace, and passes the descriptor to the broker with `SCM_RIGHTS`. A socket stays in the namespace where it was created, so the broker accepts the agent's connections while its upstream connections use the host's network.

Measured once as root on the guest kernel; creating the namespace and listener took 0.41 ms:

| Attempt from the namespace | Result |
| :--- | :--- |
| Broker listener on `127.0.0.1` | Connected |
| Service on the outer loopback | `ECONNREFUSED` |
| Service on an outer interface address | `ENETUNREACH` |
| `1.1.1.1` on 443 and on the proxy port, `169.254.169.254:80`, IPv6, UDP/53 | `ENETUNREACH` |
| Outer abstract `AF_UNIX` socket | `ECONNREFUSED` |
| Outer pathname `AF_UNIX` socket | **Connected** |

With no route there is no address to race on, which closes the destination-check gap in 5.1. Pathname sockets follow the filesystem, not the network namespace. The adapter therefore also needs a mount namespace without the host's `/run`, or the static `AF_UNIX` filter described in 5.1, which `NonoRuntime` already installs. The notifier alone is not enough, because of the race. Unprivileged use needs a user namespace, which some distributions restrict; the adapter must detect that and fail closed.

**Shared namespace (sidecar).** Where the broker and agent share a network namespace, as in a pod, filter by owner. The setup step holds `CAP_NET_ADMIN`; the agent runs without capabilities, with `no_new_privs`, under a different UID than the broker.

```nft
table inet bulkhead {
  set allowed4 { type ipv4_addr . inet_service; flags timeout; }
  set allowed6 { type ipv6_addr . inet_service; flags timeout; }

  chain output {
    type filter hook output priority filter; policy drop;
    meta skuid $BROKER_UID accept
    oifname "lo" ip daddr 127.0.0.1 tcp dport $PROXY_PORT accept
    oifname "lo" ip daddr 127.0.0.1 meta l4proto { tcp, udp } th dport 53 accept
    ip daddr . tcp dport @allowed4 accept
    ip6 daddr . tcp dport @allowed6 accept
    counter reject
  }
  chain forward {
    type filter hook forward priority filter; policy drop;
  }
}
```

The port-53 rule and the two sets are needed only if a policy allows a destination that cannot go through the proxy. In that case a DNS gate on loopback resolves allowlisted names only, rejects private, link-local, and metadata answers, and adds each address with a timeout before it replies. Otherwise they should be left out, and the agent has no DNS. This ruleset is a specification; it has not been loaded or tested.

### 5.4 Parity

| Property | `nono` macOS | `microsandbox` macOS | `nono` Linux | Linux, as specified |
| :--- | :--- | :--- | :--- | :--- |
| Direct egress blocked | Yes | Yes | Yes, except for the race in 5.1 | Yes, no route |
| DNS blocked | Yes | Yes | Yes, except for the race in 5.1 | Yes, with `AF_UNIX` refused or host sockets hidden |
| `setsid()` descendant ends on `kill()` | No | Yes | No | Yes (`cgroup.kill`) |
| Tree ends if Bulkhead is killed | No | Yes | Not measured | PID namespace; not measured |
| Runs host binaries | Yes | No | Yes | Yes |

---

## 6. Conformance

`crates/bulkhead-runtime/tests/sandbox_conformance.rs` runs the same probes inside each adapter. Expectations differ in two places: how a denial appears (a kernel error, or an absent resource), and whether a `setsid()` descendant ends on `kill()`. Both adapters pass on the test machine.

To check that the suite detects regressions, the adapter was altered one control at a time:

| Change to `MicrosandboxRuntime` | Suite |
| :--- | :--- |
| Allow any port on the host | Fails |
| Allow DNS | Fails |
| Allow egress by default | Fails |
| Mount read grants writable | Fails |
| Do not escape `${NAME}`, which `msb` would expand | Fails |
| Signal only the leader on `kill()` | Passes |

The last one passes because the protection is redundant: the actor signals the whole group again before reaping, and the VMM exits when its parent does.

The issue refers to a shared `redteam/` suite. That directory does not exist yet; this test is the suite both adapters share.

---

## 7. Follow-Up

1. Implement the Linux adapter in Section 5: cgroup leaf, PID namespace, loopback-only network namespace, and either hidden host sockets or the existing `AF_UNIX` filter. Until the network namespace exists, the external-host half of the race in 5.1 stays open.
2. At the next start, remove what a killed Bulkhead leaves behind: session directories and `msb` records. `msb`'s per-sandbox lock files also accumulate in normal use.
3. Support a non-root guest user for agents that refuse to run as root.
4. Have the broker accept `host.microsandbox.internal:<port>` when it validates `Host`.
5. Report the `host` group behavior in 4.2 to the `microsandbox` project, and ask for a quota field in its structured mounts.
6. Done: the PTY threads in `pty.rs` no longer block while the host's stdout is not being read or the program does not read its terminal input. In that state, `kill()` takes about 0.1 s with either adapter on the test machine. Once the program exits or is killed, remaining output is dropped if stdout accepts nothing for 100 ms, or after 500 ms in total. A thread can still block when another process fills a shared stdout pipe, or takes the input from a shared terminal, between the readiness check and the call, or when stdout is a terminal that cannot be reopened. Shutdown then stops waiting after 750 ms, and the thread holds the PTY open until its call returns. `MicrosandboxRuntime`'s `kill()` can still return `TerminationFailed` in those cases.
7. In CI, build rustdoc with the `microsandbox` feature and check the library with default features. The workflow file was outside this change's scope.
