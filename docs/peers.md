# Peers: using VMs on other hosts (experimental)

Peering is experimental. Pair hosts that you control. Pairing establishes trust between their Scuro services. For a connection between VMs on paired hosts, both policies must allow the route. Use test data that you can lose.

The Scuro link within the SSH transport uses hybrid TLS key exchange
and ML-DSA-65 authentication. See [Secure channels](channels.md).

Each host has one long-lived ML-DSA-65 identity, kept by the root helper in `/var/lib/scuro/peer-identity.key` (mode 0600,
made on first start). The daemon holds only the public half and has the root helper sign each handshake, so a compromised
daemon cannot copy the key. Hosts become peers only when you pair them. After that each pins the other's key, and every
connection is mutual TLS 1.3. A host that is not paired gets no reply. Nothing is discovered or trusted automatically.

Peering uses a reachable SSH service on the destination and requires no separate Scuro listener.

## Set it up

1. On each host, stop running VMs and use the installed CLI. Source, archive
   and distro packages use the same commands.

   ```sh
   scuro peer id &&
   sudo scuro peer enable &&
   scuro peer id &&
   sudo scuro doctor -peers
   ```

   The two fingerprints should match. The command checks the helper identity,
   preserves the trust store and applies a persistent systemd drop-in for the
   stock daemon command. It updates the watcher and firewall and restarts
   the daemon. It refuses custom start options. If a step fails it attempts
   to restore the previous settings. Inspect `systemctl cat scuro.service`
   and `sudo scuro doctor -peers` after any failure. An update of Scuro
   keeps the setting. Use `sudo scuro peer disable` to remove the grants and
   keep paired identities. With the managed drop-in installed, change this
   setting through the CLI.

   Once setup begins, Ctrl+C, terminal hangup and normal termination signals
   allow the change or rollback to finish before VM starts resume.
   A forced kill during setup can leave `/run/scuro-peer-setup`, which
   blocks VM starts. Check that the command is no longer running and inspect
   the service and firewall settings before clearing that marker and retrying.

2. Pair them. On the host that will be called (host B):

   ```
   scuro peer pair
   ```

   It prints a one-time code and waits five minutes for a login over ssh from the same user. Three wrong codes close the
   window. On the calling host (host A):

   ```
   scuro peer add ssh://USER@HOST
   ```

   `USER` is the account that ran `scuro peer pair` on host B, and `HOST` is its name or address. ssh asks for your
   password or key as usual. Enter the code when asked. Both screens then show the same six check digits: answer `y` on
   both hosts only if they match.

   Each side saves the other's key in `/var/lib/scuro/peers.json` and asks for sudo to do it, so run pairing as your
   normal user. If one of the two saves fails, pairing can end up saved on only one host. Check `scuro peer ls` on both
   and remove the incomplete entry before you retry.

3. Check the link: `scuro peer ping NAME`.

Pairing also lets host B's ssh accept host A's key for the peer link and nothing else (one restricted line in
`~/.ssh/authorized_keys`: no shell, terminal or forwarding), so there is no further setup. Share the code privately and
never log it. It has 50 bits and is stretched with 600,000 rounds, which slows guessing, but only the short window and
the matching check digits make it safe.

## Commands

| Command | What it does |
|---|---|
| `sudo scuro peer enable` or `disable` | Set up or stop peering on an idle host |
| `scuro peer id` | Show this host's fingerprint |
| `scuro peer ls [-json]` | List paired peers |
| `scuro peer pair [-as NAME]` | Wait for a host to pair, through ssh |
| `scuro peer add [-name NAME] [-code CODE] ssh://USER@HOST` | Pair with a host that is waiting |
| `scuro peer rm NAME` | Remove a peer (needs administrator permission) and close its live links |
| `scuro peer ping NAME` | Check the pinned link to a peer |
| `scuro peer via NAME ADDRESS` | Change its address: `ssh://USER@HOST[:PORT]` |
| `scuro peer ssh-key` | Show this host's ssh key for peers, and the command to run on the host it will call |
| `scuro peer ssh-allow KEY` | Allow a peer's ssh key to open the peer link as you, and nothing else (no sudo needed) |

Only the administrator's CLI writes the trusted list. The daemon reads it, and its helper interface has no way to change
trust. Being allowed to run VMs (`scuro user ls`) does not let you change host trust.

### Doing the ssh part by hand

Pairing sets this up for you. To do it yourself, on host A run `scuro peer ssh-key`, which prints a key line. On host B,
as the user host A logs in as (who must be allowed to use scuro), run `scuro peer ssh-allow 'ssh-ed25519 AAAA...'`. That
adds `restrict,command="/usr/local/bin/scuro peer bridge"` to that user's `authorized_keys`. Then on host A:

```
scuro peer via NAME ssh://USER@HOST
scuro peer ping NAME
```

The ssh host key is not checked and no `known_hosts` is kept. What authenticates the other host is its pinned key inside
the TLS session, which runs inside the ssh channel. A network observer sees an ordinary ssh connection. The caller needs
`openssh-client`. A host without an ssh service cannot be a peer, and a host that only calls out (a laptop, WSL) needs
nothing open. WSL in its default NAT mode can call other hosts but cannot receive calls.

## Reach a VM on another host

Both hosts must say yes. On the calling host, the VM's policy lists the remote VM:

```json
"network": { "remote": [ { "peer": "lab", "vm": "model-server", "port": 8080 } ] }
```

The VM then connects to `model-server.lab.scuro:8080` (`NAME.PEER.scuro`, where `PEER` is the nickname in
`scuro peer ls`). On the host running the called VM, that VM's policy names the caller as `PEER/NAME`, where `PEER` is
the calling host's nickname on that host:

```json
"network": { "listen": [ { "port": 8080, "from": [ "workstation/app" ] } ] }
```

Either side saying no is enough, and a caller gets the same refusal whether the VM exists or not. A stream is cut at
once when either host's policy stops allowing it.

- **End-to-end encryption spans hosts.** With `end_to_end` at its default in both VMs, neither router reads the stream.
  Each host's helper vouches for its VMs' keys with its peer key, and the other host's helper checks that against the
  key you pinned. A router only carries these statements and cannot make or change one. A statement counts only for the
  host it was made for, and for an hour, and so does the certificate that the VM gets for it. Keep the clocks of both
  hosts and of the VMs right. Both VMs need it on, or both `off_insecure`. A route where they differ is refused. Both
  images need a current agent. A vault tied to its boot can refuse a changed image, so keep the original image and back
  up first ([storage](storage.md#back-up-a-vault)).
- **The firewall** opens only the address and ssh port of each paired host, shortly after you pair or change one. A peer
  requires an IP address for the firewall rule. Use the peer's IP address. If a firewall load fails, read the service log
  and run `sudo scuro firewall refresh`. Do pairing, address changes and firewall edits one at a time.
- **Logs.** The policy router logs each remote stream with `audit=true`. The log names the peer, calling VM, receiving VM, and port.
  The policy router also logs refusals (once per caller and target every 10 seconds). It sends "not allowed" to the other host.
- **Limits.** Incoming streams are capped at 64 per peer, plus each target VM's own cap. The listener and the ssh bridge
  each admit at most 32 links at once. These are resource bounds, not fairness: one peer can use up shared capacity.

## Ending trust

Remove a peer on both hosts: `scuro peer rm NAME`. The CLI asks the daemon to reload right away, with a one-second
watcher as a fallback. New handshakes recheck the file, and existing links close on removal, replacement or unreadable
metadata. This is enforced by the daemon, not by revoking certificates already issued to guests.

Removal does not edit anyone's `authorized_keys`. When you retire ssh access, also remove that peer's restricted line on
the receiving account. It cannot pass the TLS check once the peer is removed.

## What peering does not do

| Area | Behavior |
|---|---|
| Names and routes | Local routes keep their names. Remote names are `VM.PEER.scuro`. Both guests need current agents and matching end-to-end settings. No network card is added |
| Policy and owners | Each host authorizes each connection on its own. A host pin is global administrator-managed trust, not an image-signing key or a per-user peer |
| Live changes | Removing either remote permission cuts the stream. The dashboard shows `Remote` when a permission is configured. It does not ask the other host whether it is healthy |
| Controls | Network blocks cover traffic to and from the owner's local VMs, including remote routes. Pausing a VM is separate |
| Daemon restart | Remote rules are part of the live policy. Streams drop on a restart, and new ones re-authenticate |
| Credentials | Credential swap and `network.local_ports` work with local VM names only. Peering does not share the secret store |
| Vaults, scratch and volumes | Stay on their own host. Peering carries application streams only |
| Imported guests | Without the guest agent they cannot route. With it they need the same channel settings |
| Quotas and inspection | Remote streams use route authorization and connection limits. Internet byte budgets and HTTP inspection do not apply across hosts, and end-to-end content stays opaque to both routers |

Certificates identify VM names and keys, not a particular run of a VM, its boot measurement or its current policy. They
are not remote attestation. A paired host's helper can vouch for false keys for its own VMs, so pair only hosts you
control.

## Diagnose peer connections

`scuro doctor -peers` checks the running daemon and the configured start
command separately. It also checks the published identity and watcher,
then attempts authenticated pings to configured outgoing peers with a shared
ten-second budget. The dashboard performs passive checks only. With sudo
the command also checks the live nftables sets for expected private peer
addresses and ports. Use `scuro peer ping NAME` to retry one connection.

For an SSH permission error, verify the destination account and restricted
bridge key. Check changed SSH host fingerprints directly on that host before
changing your known hosts. Scuro's own pinned identity is separate. If the
helper cannot read it, preserve the private key, public record and peer list,
check the helper journal and restore a known good backup. Generating a new
identity changes the fingerprint and requires re-pairing on every host.
Neither enable nor disable rotates keys.
