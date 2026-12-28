# Secrets

In an HTTPS credential swap, Scuro keeps the credential on the host. The workload receives a placeholder at startup. The policy router sends the credential to the specified destination after it verifies TLS. A VM-to-VM credential swap can give the credential to the calling guest agent. A verification rule can give it to the receiving workload.

The [Debian machine](debian.md) supports HTTPS credential swap on the host.
Only a native workload can make a VM-to-VM call with credential swap.
Imported disk VMs (`fullvm`) cannot use `network.secrets`, even with the guest agent installed.
[Compare guest profiles](architecture.md#guest-profiles)

## Store a secret

The value is read from a hidden prompt or from standard input, never from the command line.

```
scuro secret set github                       # prompts, hidden
printf %s "$TOKEN" | scuro secret set github
scuro secret ls                               # names, types, versions, never values
scuro secret rm github                       # asks first; -y answers for a script
```

Every secret has a type that says what it holds:

| Type | Holds | Set with |
|---|---|---|
| General | One value | `scuro secret set NAME` (the default) |
| API key | One access token | `-type api_key` |
| Login | A username and password | `-type login` |

General and API key are both a single value. The API key type lets a policy require "this
must be an API key". A Login stores both fields together for HTTP Basic sign-in over HTTPS.
Website forms, cookies, MFA and SSH keys are not supported.

Setting a name again rotates it. Every replacement raises the saved version (shown by
`scuro secret ls`). To change a secret only if nobody else changed it meanwhile, add
`-if-revision N`. To use a different secret type, create a secret with a new name.

Values must be 1 to 4096 bytes of valid text without control characters. To read a value
from a file, use `-file FILE` (or `-file -` for standard input). Scuro removes one final
line break, which `echo` and most editors add. It keeps every other byte, spaces included. For scripts, pipe
structured input with `-json FILE` or `-json -`, and keep credentials out of command
arguments:

```json
{"schema":1,"type":"api_key","fields":{"value":"example-only"}}
{"schema":1,"type":"login","fields":{"username":"user","password":"pass"}}
```

The type is written the same way everywhere: `general`, `api_key` or `login`, in the CLI (`-type`), in
these files and in a policy's `type`. Output with `-json` (`scuro secret ls -json`) shows the stored identifiers
`opaque` for General and `username_password` for Login, and both spellings are accepted as input.

For a Login, the username cannot contain a colon. Unknown, missing or duplicate fields are
refused without echoing what was supplied. You can also manage secrets in the
[dashboard](dashboard.md#access), where the password is hidden as you type.

A secret belongs to the user who set it. A VM can use only the secrets of the user who
starts it (root can use any), and only the owner or root can change or remove one. Values
never go into a policy, a log or an error message.

Secret names are shared by every user of the host. If one user holds `github`, another user
cannot create a secret with that name and must choose another. Each user can hold 64 secrets,
and the host holds 256.

## Let a VM use a secret

Name the secret in the VM's policy, next to the permission to reach the host:

```json
"network": {
  "egress": [ { "host": "api.github.com", "ports": [443], "access": "full" } ],
  "secrets": [
    { "name": "github", "env": "GITHUB_TOKEN",
      "hosts": ["api.github.com"],
      "header": "Authorization", "format": "Bearer {secret}" }
  ]
}
```

Start the VM. The program finds `GITHUB_TOKEN=scuro-<random>` in its environment and sends
that value as it would send a real token. The server receives the real one.

- `name` is the secret, `env` the variable that holds the placeholder, `hosts` the only hosts
  the real value may go to (names or `*.suffix`), and `header` where it goes.
- Without `format`, the placeholder inside the header the program sent is replaced. With
  `format`, the whole header becomes `format` with `{secret}` filled in, so the program may
  send the bare placeholder.
- `type` (optional) requires an exact secret type: `"general"` or `"api_key"`. Leave
  it out to accept any single-value secret.
- A secret opens no door by itself: the VM still needs an egress rule for the host. A host
  with a secret rule is inspected by the policy router, even if its egress rule is `full`.
- The `secrets` section is fixed when the VM starts, so `scuro policy apply` refuses to change
  it on a running VM. Stop the VM, apply the edited policy while it is stopped, then start it
  (see [change a stopped VM's settings](policy.md#change-a-stopped-vms-settings)). A stop and
  start without the apply uses the saved policy. Rotating a secret's value with
  `scuro secret set` is separate: it takes effect on the next request for swaps on the host.

Starting a VM whose policy names a secret that is not set fails and says which one.

### Internet hosts

For an internet host, the program must use TLS to connect to the policy router.
The policy router verifies the destination certificate before it sends the request.
It rejects plain HTTP for credential swap, even on port 443.

The policy router returns HTTP 403 if a request puts the placeholder in a URL or another header.
It also rejects a destination outside `hosts`. It records the secret name and omits the value.

### A Login (HTTP Basic)

```json
"secrets": [{
  "name": "service-login", "type": "login", "env": "SERVICE_LOGIN",
  "hosts": ["api.example.com"], "header": "Authorization", "format": "Basic {secret}"
}]
```

The program gets one random placeholder. With curl, `curl --user "$SERVICE_LOGIN:"
https://api.example.com/private` works (the colon stops curl prompting for a password). A
program that sets headers itself can send `Authorization: Basic $SERVICE_LOGIN`. The policy router
swaps in the real pair. A Login must use exactly this header and format, and works for HTTPS
hosts only, not for VM-to-VM swaps, `verify` or `host.scuro`.

### A service on the host

The same works for services on the host (`host.scuro`), including a model server. See
[host access](host-access.md#an-api-key-the-vm-never-holds).

### Between VMs

Calls from one VM to another are encrypted end to end ([channels](channels.md)), so the
router cannot read them and cannot swap anything. Here the calling VM's own agent does the
swap, before the encryption starts. Name the other VM as `NAME.scuro` (it needs a route):

```json
"routes": [ { "to": "model-server", "port": 8080 } ],
"secrets": [ { "name": "llm-token", "env": "LLM_TOKEN",
               "hosts": ["model-server.scuro"],
               "header": "Authorization", "format": "Bearer {secret}" } ]
```

The calling VM must use a native workload image with a restricted workload user.
In a [Debian machine](debian.md), programs with root access could read the credential from the guest agent.
The guest agent rejects startup if a policy requests this credential swap for a VM whose root filesystem is in a vault.

The VM that checks the credential says so, and gets the real value in its environment
instead of a placeholder:

```json
"secrets": [ { "name": "llm-token", "env": "LLAMA_API_KEY", "verify": true } ]
```

Here **the real value is inside the calling VM**: the host sends it to the caller's agent at
start. The guest agent is a separate, privileged program, so a compromised workload cannot read it,
but a compromised agent or root inside that guest can. So use VM-to-VM swaps only for VMs you
would trust with the token anyway. The guest agent keeps the value in locked memory where the
system allows it, which is best effort. Only plain HTTP requests are swapped. The whole
header value is replaced. The `Host` header of every request must name the VM the
connection goes to (`model-server.scuro`, with or without the port). On a port from
`network.local_ports`, `127.0.0.1` and `localhost` are accepted too. The guest agent refuses any other
name and closes the connection. Restart the VMs involved after rotating the secret.

## What the router does to responses

A server that echoes the credential back (a debug page, an error message) does not hand it
to the VM: the policy router replaces the real value in response headers and bodies with the
placeholder, and logs it. It keeps doing so for later requests on the same connection. On
connections to a host that credentials go to, it also looks for the VM's other secrets, and for
secrets of 16 bytes or more that other running VMs may send to that host. It masks those with
asterisks. Shorter secrets of other VMs are left out, because a VM could otherwise use the
masking to test guesses at them. The guest agent does the same with all the credentials it
holds for VM-to-VM requests. A response with the secret in the *name* of a header is refused,
because a name cannot be replaced safely. The user name of a login is replaced in values and
bodies only, since it can be a word that servers use in their own header names. A user name with
fewer than 8 characters, such as `git`, is not replaced at all: that would break the server's own
text and files. The password, and the user name and password together, always are. For values
and bodies this matches the value byte for byte. A server that encodes it first
(base64, URL escaping, JSON escapes) is not caught. The policy router asks for uncompressed responses
from hosts that the VM has a credential for. Once a connection has carried a credential, it
refuses a response with a body if any `Content-Encoding` value is not `identity`, and sends
responses in chunks because their length can change. An encoded response on another connection
passes without a check of its body.

Requests that ask for a protocol switch, or whose path starts with two slashes
(`https://api.example.com//v1`), are refused before a credential is put in. A server could read
the text after two slashes as the name of another site. A slash written as `%2F`, a
backslash and the Unicode forms of both, such as the fullwidth slash (U+FF0F), count as slashes
here.

Every refusal and every replacement is logged with `audit=true`: `journalctl -u scuro | grep
audit=true` lists them, including read-only egress refusals.

## How secrets are stored

If the host has a TPM (`/dev/tpmrm0`. The installer gives the `scuro` user access), the
daemon makes a random store key, seals it in the TPM to the Secure Boot state, and keeps
every secret encrypted with it (AES-256-GCM, tied to the secret's name and owner). A copied
disk, a backup or a drive taken out of the machine then reveals nothing. `scuro secret ls`
shows which secrets are sealed. Existing plain secrets are rewritten sealed the first time.

This does not protect against root on the running host: the daemon holds the store key in
memory, because swapping needs it. Without a TPM, secrets are private files (mode 0600) and
the daemon says so at start. Two daemon flags: `-require-secret-seal` refuses to start with a
plain store, and `-insecure-no-secret-seal` keeps plain files even with a TPM. A locked store
(below) does not stop the daemon, even with `-require-secret-seal`, because a reset needs it.

### When the store is locked

If a sealed store cannot be opened later, the daemon still starts but the store is **locked**.
Either the TPM cannot be used, or the Secure Boot state it was sealed to has changed. A firmware
update that replaces Secure Boot certificates or revocation lists (`db`, `KEK`, `dbx`) does this,
and so does a change of Secure Boot settings. Secure Boot certificate updates are routine, so
expect it to happen on some host at some time.

A locked store shows in `scuro secret ls` (protection `Locked`), in `scuro doctor`, in
`scuro report` and in the dashboard. VMs that name a secret will not start, and nothing falls back
to plain files.

The store key cannot be had again, and there is no recovery key. If the old Secure Boot settings
can be put back, do that, and the store opens at the next daemon start. If they cannot, start a
new store:

```
sudo scuro secret reset
```

Only root can reset the store. Scuro asks first, then prepares an empty store
and checks its new TPM-sealed key before making it active. If preparation
fails, the old store stays in place. The replacement becomes active in one
operation. Scuro deletes the previous store after the change is durable.
If cleanup fails, Scuro reports the private directory that may still hold
the previous store. A system interruption can also leave a private
`.scuro-secret-reset-*` directory beside the store. Inspect any such directory
before you remove it. A reset without a TPM can create a plain store only if
the host permits it.

### What the TPM binding covers

The store key is bound to the Secure Boot state (PCR 7), not to the operating system. It
protects a copied disk, a backup and a drive taken out of the machine. It does not protect a
machine that is started from other media signed by the same vendor, for example an Ubuntu live
USB on an Ubuntu host: that boot has the same PCR 7, so root in it can unseal the key and read an
unencrypted disk. Use full-disk encryption on the host where theft of the whole machine matters.
Binding to more PCRs would lock the store at every kernel update.

Secret names and the number of secrets are shared by every user of the host. The daemon allows
64 secrets for each user and 256 in all.

Updating Scuro: keep the host's CLI, daemon and helper at the same version.

## Vault recovery

A [vault backup](storage.md#back-up-a-vault) has its own recovery
identity. Store `identity.key` separately from the backup and use the public
fingerprint to match it to a backup when you have several keys.

Scuro protects the TPM recovery data with X-Wing HPKE. This combines
X25519 with post-quantum ML-KEM-768. Use the matching private recovery key
to verify or restore the backup. Keep the exact boot software and policy
so the restored VM can unlock the disk.

## Limits

- Headers only. Not URLs, request bodies or signing schemes like AWS SigV4, which need the
  key itself. Use such services through a `full` egress rule without a secret.
- A placeholder sent in a request body, or over an opaque `full` rule, cannot be seen. It is
  a random string, so that leaks nothing.
- The policy router sees the plain text of inspected hosts. With `scuro daemon -no-inspect`,
  credential swap is off too, and connections to hosts that have a secret are refused.
- While a request is being prepared, the real value is an ordinary string in the daemon's
  memory, not locked memory.
