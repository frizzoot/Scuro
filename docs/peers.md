# Peers: using VMs on other hosts (experimental)

Peering is experimental. Pair hosts that you control. Pairing establishes trust between their Scuro services. For a connection between VMs on paired hosts, both policies must allow the route. Use only data of which you have a copy.

The Scuro link within the SSH transport uses hybrid TLS key exchange
and ML-DSA-65 authentication. See [Secure channels](channels.md).

Each host has one long-lived ML-DSA-65 identity, kept by the root helper in `/var/lib/scuro/peer-identity.key` (mode 0600,
made on first start). The daemon holds only the public half and has the root helper sign each handshake, so a compromised
daemon cannot copy the key. Two hosts are peers only after you pair them. Each host then saves the key of the other one, and both
check these keys in each TLS 1.3 connection. A host that is not paired gets no reply. Scuro does not search for hosts and trusts none automatically.

Peering uses the SSH service of the other host. Scuro itself opens no network port.

## Set it up

1. On each host, stop running VMs and use the installed CLI. Source, archive
   and distro packages use the same commands.

   ```sh
   scuro peer id &&
   sudo scuro peer enable &&
   scuro peer id &&
   sudo scuro doctor -peers
   ```

   Both fingerprints must be equal. `peer enable` adds a systemd drop-in file for
   `scuro.service`, updates the firewall and restarts the daemon. An update of
   Scuro keeps this setting. The command refuses a daemon with start options that
   you changed. If a step fails, it tries to restore the previous settings. Then
   examine `systemctl cat scuro.service` and `sudo scuro doctor -peers`.

   `sudo scuro peer disable` turns peering off and keeps the paired hosts. Do not
   edit the drop-in file. Use these two commands.

   If you press Ctrl-C or close the terminal, the command still completes the
   change or restores the previous settings. No VM can start during this time.

2. Pair them. On the host that will be called (host B):

   ```
   scuro peer pair
   ```

   It prints a one-time code and waits five minutes for a login over SSH from the same user. After three wrong codes, it
   stops. On the calling host (host A):

   ```
   scuro peer add ssh://USER@HOST
   ```

   `USER` is the account that ran `scuro peer pair` on host B. `HOST` is its name or address.
   Pairing uses your normal SSH client and `known_hosts` settings. Verify the host key and
   sign in as usual. Enter the code when asked. Answer `y` on both hosts only if both
   screens show the same six check digits.

   Each side saves the other's key in `/var/lib/scuro/peers.json` and asks for sudo to do it, so run pairing as your
   normal user. If one of them cannot save the key, only one host has the pairing. Run `scuro peer ls` on both hosts,
   and remove the single entry before you try again.

3. Check the link: `scuro peer ping NAME`.

Pairing also lets host B's SSH server accept host A's key for the peer link and nothing else (one restricted line in
`~/.ssh/authorized_keys`: no shell, terminal or forwarding), so there is no further setup. Share the code privately and
do not write it to a log. The code is short. The time limit, the limit of three attempts and the six check digits protect
it.

## Commands

| Command | What it does |
|---|---|
| `sudo scuro peer enable` or `disable` | Set up or stop peering on an idle host |
| `scuro peer id` | Show this host's fingerprint |
| `scuro peer ls [-json]` | List paired peers |
| `scuro peer pair [-as NAME]` | Wait for a host to pair, through SSH |
| `scuro peer add [-name NAME] [-code CODE] ssh://USER@HOST` | Pair with a host that is waiting |
| `scuro peer rm NAME` | Remove a peer and close its connections. Scuro requests sudo to update the trusted list. |
| `scuro peer ping NAME` | Check the connection to a peer and its key |
| `scuro peer via NAME ADDRESS` | Change its address: `ssh://USER@HOST[:PORT]` |
| `scuro peer ssh-key` | Show this host's SSH key for peers, and the command to run on the host it will call |
| `scuro peer ssh-allow KEY` | Allow a peer's SSH key to open the peer link as you, and nothing else (no sudo needed) |

Only root can change the list of trusted hosts. The daemon can only read it. A user who can run VMs (`scuro user ls`)
cannot change it without `sudo`.

### Doing the SSH part by hand

Pairing sets this up for you. To do it yourself, on host A run `scuro peer ssh-key`, which prints a key line. On host B,
as the user host A logs in as (who must be allowed to use scuro), run `scuro peer ssh-allow 'ssh-ed25519 AAAA...'`. That
adds a restricted command to that user's `authorized_keys`. The command is
`/usr/bin/scuro peer bridge` for a package or `/usr/local/bin/scuro peer bridge`
for a standalone installation. Then on host A run the following command.

```
scuro peer via NAME ssh://USER@HOST
scuro peer ping NAME
```

After pairing, the daemon's SSH tunnel does not check or save SSH host keys in `known_hosts`.
Scuro checks the saved key of the peer in the TLS session. The calling host
needs an SSH client. Only a host that receives calls needs a reachable SSH service.
WSL in its default NAT mode can call other hosts but cannot receive calls.

## Reach a VM on another host

Both hosts must allow the connection. On the calling host, the VM's policy lists the remote VM:

```json
"network": { "remote": [ { "peer": "lab", "vm": "model-server", "port": 8080 } ] }
```

The VM then connects to `model-server.lab.scuro:8080` (`NAME.PEER.scuro`, where `PEER` is the nickname in
`scuro peer ls`). On the host running the called VM, that VM's policy names the caller as `PEER/NAME`, where `PEER` is
the calling host's nickname on that host:

```json
"network": { "listen": [ { "port": 8080, "from": [ "workstation/app" ] } ] }
```

If one of them does not allow it, the connection fails. The caller gets the same error when the VM does not exist. If a
policy changes and no longer allows the route, Scuro closes the open connections immediately.

- **End-to-end encryption works between hosts.** With the default `end_to_end` in both VMs, neither router can read the
  stream. The root helper of each host signs the keys of its VMs with its peer key, and the other host checks this
  signature with the key that it saved. A router cannot create or change a signature. Each one is valid for one hour and
  for one host, so the clocks of both hosts and of the VMs must be correct. Both VMs need it on, or both `off_insecure`. A route where they differ is refused. Both
  images need a current guest agent. A vault tied to its boot can refuse a changed image, so keep the original image and back
  up first ([storage](storage.md#back-up-a-vault)).
- **The firewall.** For a private peer, use a literal IP address so Scuro can open only that
  address and SSH port. Public addresses already have access. If a firewall load fails,
  read `journalctl -u scuro-firewall-refresh` and run `sudo scuro firewall refresh`. Pair hosts, change addresses
  and edit firewall rules one after the other.
- **Logs.** The policy router logs each remote stream with `audit=true`. The log names the peer, calling VM, receiving VM, and port.
  The policy router also logs refusals (once per caller and target every 10 seconds). It sends "not allowed" to the other host.
- **Limits.** The SSH bridge accepts up to 32 simultaneous links. Each peer can open up to
  64 incoming streams, subject to the target VM's limit. One peer can use all 32 links.

## Ending trust

Remove a peer on both hosts: `scuro peer rm NAME`. The daemon reads the list again
immediately, or after one second if the command cannot reach it. It closes the connections to a host that you removed or
replaced, and all of them if it cannot read the list. The certificates in the VMs stay valid, but the daemon no longer
allows the connections.

Scuro does not remove the SSH key of the peer from `authorized_keys`. Without the pairing, this key cannot open a
connection to Scuro. To end its SSH access too, delete its line on the receiving host.

## What peering does not do

| Area | Behavior |
|---|---|
| Names and routes | Local routes keep their names. Remote names are `VM.PEER.scuro`. Both guests need current agents and matching end-to-end settings. No network card is added |
| Policy and owners | Each host checks each connection itself. A paired host is trusted for all users, and only root can change this. Pairing does not trust the images of the other host |
| Live changes | If you remove the permission on one of the hosts, open connections close. The dashboard shows `Remote` when a permission is configured. It does not ask the other host whether it is healthy |
| Controls | Network blocks cover traffic to and from the owner's local VMs, including remote routes. Pausing a VM is separate |
| Daemon restart | The remote rules stay. Open connections close, and a new connection checks the keys again |
| Credentials | Credential swap and `network.local_ports` work with local VM names only. Peering does not share the secret store |
| Vaults, scratch and volumes | Stay on their own host. Peering carries application streams only |
| Imported guests | Without the guest agent they cannot route. With it they need the same channel settings |
| Quotas and inspection | Remote streams use route authorization and connection limits. Internet byte budgets and HTTP inspection do not apply across hosts, and neither router can read end-to-end content |

Certificates identify VM names and keys, not a particular run of a VM, its boot measurement or its current policy. They
are not remote attestation. Root on a paired host can replace the keys of its own VMs, so pair only hosts you
control.

## Diagnose peer connections

If `peer enable` or `peer disable` is killed, the file `/run/scuro-peer-setup` can stay and prevent VM starts.
Make sure that the command no longer runs, and check the service and the firewall. Then delete
the file and run the command again.

`scuro doctor -peers` checks the running daemon, its start options and the
identity of this host. Then it connects to each peer that this host can call,
for ten seconds at most. With `sudo`, it also checks that the nftables rules
allow the private addresses of the peers. The dashboard shows only the state of
the last connections. Use `scuro peer ping NAME` to check one peer.

For an SSH permission error, check the destination account and restricted bridge key.
If `scuro peer add` reports a changed SSH fingerprint, verify it on the destination host
before you update `known_hosts`. This SSH fingerprint is not the Scuro fingerprint.

If the root helper cannot read its peer identity, do not delete the files in
`/var/lib/scuro`. Read the journal with `sudo journalctl -u scuro-helper`, and
restore the key from a backup. A new identity has another fingerprint, so you must
pair this host with every peer again. `peer enable` and `peer disable` do not
change the key.
