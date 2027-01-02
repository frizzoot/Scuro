# Secrets

In an HTTPS credential swap, Scuro keeps the credential on the host. The workload receives a placeholder at startup. The policy router sends the credential to the specified destination after it verifies TLS. A VM-to-VM credential swap can give the credential to the calling guest agent. A verification rule can give it to the receiving workload.

The [Debian machine](debian.md) supports HTTPS credential swap on the host.
Only a native workload can make a VM-to-VM call with credential swap.
Imported disk VMs (`fullvm`) cannot use `network.secrets`, even with the guest agent installed.
See [Compare guest profiles](architecture.md#guest-profiles).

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

To replace the value of a secret, set it again with the same name. Each replacement gives it a
higher version, which `scuro secret ls` shows. With `-if-revision N`, Scuro replaces the value only
if the secret still has version N. To use a different secret type, create a secret with a new name.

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
  send only the placeholder.
- `type` (optional) requires an exact secret type: `"general"` or `"api_key"`. Leave
  it out to accept any single-value secret.
- A secret does not give access to a host. The VM also needs an egress rule for the host. A host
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
replaces the placeholder with the real user name and password. A Login must use exactly this header and format, and works for HTTPS
hosts only. It does not work for VM-to-VM swaps, `verify` or `host.scuro`.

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
but a compromised agent or root inside that guest can. So use VM-to-VM swaps only for VMs that
you trust with the token. If the system allows it, the guest agent keeps the value in locked memory. Only plain HTTP requests are swapped. The whole
header value is replaced. The `Host` header of every request must name the VM the
connection goes to (`model-server.scuro`, with or without the port). On a port from
`network.local_ports`, `127.0.0.1` and `localhost` are accepted too. The guest agent refuses any other
name and closes the connection. Restart the VMs involved after rotating the secret.

## What the router does to responses

- **Echoed credentials.** The router replaces the exact credential in response headers
  and bodies with the placeholder and logs the replacement. The check continues on
  later requests on that connection.
- **Encoded copies.** For a credential of at least 8 bytes, the router also replaces its
  Base64, hexadecimal, percent-encoded and JSON-escaped forms. It finds a credential of at
  least 12 bytes inside a longer Base64 value too. Shorter credentials, login user names and
  any other transformation, such as a reversed or split value, are not found.
- **Other credentials.** For a host that receives credentials, the router masks the VM's
  other secrets with asterisks. It also masks secrets of at least 16 bytes that other
  running VMs may send to that host. The minimum prevents a VM from testing guesses
  at short secrets. The guest agent masks the credentials it holds for VM-to-VM requests.
- **Headers and logins.** The router refuses a response with a secret in a header name.
  It replaces a login user name only in values and bodies, and only if the name has at
  least 8 characters. It always replaces the password and the combined user name and password.
- **Encoding.** The router requests uncompressed responses from hosts with a credential.
  It refuses a response with a body if any `Content-Encoding` value differs from
  `identity`, once the connection carried a credential or when the VM has a credential for
  that host. It sends responses in chunks because their length can change. A compressed
  response from a host that only other VMs have a credential for can pass without a body check.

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
and so does a change of Secure Boot settings. Updates of Secure Boot certificates are normal, so
this can occur on each host.

A locked store shows in `scuro secret ls` (protection `Locked`), in `scuro doctor`, in
`scuro report` and in the dashboard. VMs that name a secret will not start, and nothing falls back
to plain files.

Nobody can restore the store key, and there is no recovery key. If you can restore the old Secure
Boot settings, do this. The store then opens at the next start of the daemon. If you cannot, start a
new store:

```
sudo scuro secret reset
```

Only root can reset the store. Scuro asks first, then prepares an empty store
and checks its new TPM-sealed key before making it active. If preparation
fails, the old store stays in place. The new store replaces the old one in
one step. Then Scuro deletes the old store. If this fails, Scuro shows the
directory that can still have the old store. After a power failure, a
directory with a name that starts with `.scuro-secret-reset-` can also remain
beside the store. Look into such a directory before you remove it. On a host
without a TPM, a reset creates a plain store, but only if the host permits
plain stores.

### What the TPM binding covers

The store key is bound to the Secure Boot state (PCR 7), not to the operating system. It
protects a copied disk, a backup and a drive taken out of the machine. It does not protect a
machine that is started from other media signed by the same vendor, for example an Ubuntu live
USB on an Ubuntu host: that boot has the same PCR 7, so root in it can unseal the key and read an
unencrypted disk. To protect against the theft of the whole computer, use full-disk encryption on the host.
Binding to more PCRs would lock the store at every kernel update.

## Vault recovery

A [vault backup](storage.md#back-up-a-vault) has its own recovery
key pair. Store the private key, `identity.key`, separately from the backup. If you have
several keys, compare the public fingerprint to find the key of a backup.

Scuro protects the TPM recovery data with X-Wing HPKE. This combines
X25519 with post-quantum ML-KEM-768. Use the matching private recovery key
to verify or restore the backup. Keep the exact image build, kernel and policy
of the VM, because the restored vault opens only with them.

## Limits

- Credential swap works only in headers, not in URLs or request bodies. It does not work with
  signatures such as AWS SigV4, because the program needs the key for them. Use such services
  through a `full` egress rule without a secret.
- The router does not find a placeholder in a request body, or in a connection that it does not
  inspect. This is not dangerous, because the placeholder is a random string and not the secret.
- The policy router sees the plain text of inspected hosts. With `scuro daemon -no-inspect`,
  credential swap is off too, and connections to hosts that have a secret are refused.
- While a request is being prepared, the real value is an ordinary string in the daemon's
  memory, not locked memory.
