# Host access

A VM has no virtual network card. By default, the host firewall blocks VM access to host services, host loopback, the local network, and cloud metadata. This guide shows how to allow specific access and how to transfer files between a VM and the host.

Both the VM policy and the host firewall must allow access. The firewall still blocks
other ports if the policy router fails or a QEMU process is compromised.

## The host firewall

The policy router checks every destination in code. The host firewall enforces the same rules in
the kernel. The installer writes the rules (in their own nftables table, `inet scuro`) to
`/etc/scuro/firewall.nft`, and `scuro-firewall.service` loads them. The daemon requires that
service, so the policy router never runs without the firewall.

The rules only match outgoing traffic from two kinds of process, so other users, other
services, ufw and SSH are not affected:

| Who | Allowed | Refused |
|---|---|---|
| VM processes | Nothing | All IP traffic |
| The policy router (the `scuro` user) | DNS to the resolvers in `/etc/resolv.conf` and TCP to public addresses | UDP and other protocols. Private, loopback, link-local, multicast, and other special ranges. Ports 53 and 853 at other destinations. |

Guests have no network card at all. They reach the policy router over vsock, which the firewall
does not see. To look at or reload the rules:

```sh
scuro firewall ls
sudo nft list table inet scuro
sudo systemctl reload scuro-firewall
```

If the host's DNS resolvers change, run `sudo scuro firewall refresh`. It reads the
current `/etc/resolv.conf` and loads the new firewall rules.

## Reaching the local network

For every VM, the policy router refuses private ranges (10/8, 172.16/12, 192.168/16, 100.64/10,
fc00::/7), loopback, link-local (including cloud metadata at 169.254.169.254), multicast,
reserved ranges, the metadata addresses of the big clouds, and the networks this host is
directly connected to (re-read every 30 seconds). A name that resolves to any of them is
refused too.

To let a VM reach a service on your LAN, two settings must allow it:

1. The policy has an egress rule with a `cidr` inside the private range, `"access": "full"` and
   `"internal": true`, for example
   `{ "cidr": "10.1.2.0/24", "ports": [8080], "access": "full", "internal": true }`.
2. The host firewall lists that range:

   ```sh
   scuro firewall allow-internal 10.1.2.0/24
   scuro firewall deny-internal 10.1.2.0/24      # closes it again
   ```

The choice is saved in `/etc/scuro/firewall.json`, so a later install keeps it. Metadata
addresses, loopback and this host's own addresses stay closed even inside an opened range.
You can open only IP ranges this way, not host names. So a wrong DNS answer cannot give access to your LAN.

## Reaching a service on the host

A `host_services` entry opens one TCP port for one VM. Use it for a model server, a
database or a dev server you run on the machine that runs Scuro.

```sh
scuro firewall allow-host-port 8080       # asks for sudo; checks and loads the new rules
scuro firewall deny-host-port 8080
scuro firewall ls
```

No reinstall is needed and running VMs are not touched. Then in the policy:

```json
"network": {
  "host_services": [ { "port": 8080 } ],
  "secrets": [ { "name": "host-llm", "env": "HOST_LLM_KEY",
                 "hosts": ["host.scuro"],
                 "header": "Authorization", "format": "Bearer {secret}" } ]
}
```

- `port` is the TCP port the service listens on.
- `address` (optional) is where it listens: `127.0.0.1` by default, or another address of this
  machine, such as `192.168.1.20` when the server is bound to the LAN address. Anything that
  is not loopback or one of this machine's addresses is refused.
- For a program that uses the VM's HTTP proxy, use `http://host.scuro:8080/` for a plain HTTP service.
  For a program that ignores the proxy or needs a direct TCP connection, add a local port under `network`.

  ```json
  "local_ports": [ { "local": 8081, "to": "host", "port": 8080 } ]
  ```

  The VM can then reach the service at `http://127.0.0.1:8081/`. The `to` field can also
  name another VM if you add a matching route. Local ports are fixed at startup.
  [Apply the edited policy while the VM is stopped](policy.md#change-a-stopped-vms-settings).
- Nothing else on the host is reachable. A read-only rule for `*` does not cover
  `host.scuro`, and a bare `127.0.0.1` still fails.

### An API key the VM never holds

Store the key on the host once, then name it in `secrets` as above:

```sh
scuro secret set host-llm
```

The VM gets `HOST_LLM_KEY=scuro-<random>` and sends that. The policy router puts the real key into
the `Authorization` header on the way out, so a compromised VM cannot read or reuse it
([secrets](secrets.md)). Start your server with the same key, for example llama.cpp's
`--api-key`. Without a `secrets` entry the VM can still reach the port, and the server sees
whatever key the workload sends.

### What it does not do

- It opens one TCP port, and not the host. But a VM that can reach a service can also attack it.
  So open only a port that you would also open to a person whom you do not trust.
- Without credential swap, the router passes TCP traffic through, including TLS.
  Credential swap for a host service requires plain HTTP.
- Speed limits and byte budgets count this traffic like the traffic to an internet host.
- With credential swap, the last bytes of a response can arrive a moment later than the other bytes.

`scuro policy show` lists the entry in the **This Host** row, and `scuro ps -v` shows
`host.scuro:PORT` among the VM's destinations. A failed connection is logged with a hint to
check the service and the firewall port.

## Moving files between the host and a VM

Scuro does not mount a host directory into a VM. A VM sees only its own disks: the read-only
image, optional signed read-only volumes, its scratch disk and its vault. Files move like this:

| You want to | Use |
|---|---|
| Give a VM read-only data (models, datasets) | A signed volume (`volumes` in the policy), checked before the VM starts |
| Copy a file or directory in or out | `scuro cp -transport agent` or `scuro cp -transport ssh` ([running VMs](running-vms.md#run-commands-and-copy-files)). Copying out is explicit and per path, so a VM cannot push files onto the host by itself |
| Keep data between runs | The vault ([storage](storage.md)) |
| Reach a service in the VM | `scuro forward` |
| Reach a service on the host from the VM | `host_services`, above |

Do not trust files that come out of a VM. Look at them before you run or merge them, as you do
with a pull request from a person whom you do not know.
