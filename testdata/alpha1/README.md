# Data of v0.1.0-alpha.1

`files` has what alpha 1 keeps on a host: VMs, secrets, vaults, images, disks, kernels, peers, settings, a vault backup, and the question that a new package asks the daemon that still runs. The code of alpha 1 wrote all of it. The names, secrets and keys are made up and protect nothing.

Tests named `Old` read it with the code of today. They take a copy from `internal/olddata`, and they also read the data of [alpha 4](../alpha4/README.md).

**Do not change a file here to make a test pass.** Such a failure means that an upgrade from alpha 1 would lose something. Keep the old form readable, or change the data to a new form when Scuro first reads it, with a test for that.

| Directory | On a host |
| --- | --- |
| `daemon` | `/var/lib/scuro-daemon`: VMs, held VMs and networks, secrets without a TPM |
| `sealed-secrets` | The secrets on a host with a TPM. The tests use a stand-in for the TPM |
| `helper` | `/var/lib/scuro`: images, vaults, VM disks, volumes, kernels, peers |
| `etc` | `/etc/scuro`: firewall settings, users, trusted keys |
| `user` | Dashboard settings and a project |
| `backup` | A vault backup and the key that opens it |
| `messages` | The upgrade check: the question, and both answers |

Not here: what is inside an encrypted vault, and a real TPM. A test on a real machine covers these.

`make.sh` made the files, with the programs in `make`. Each run makes new keys, so run it only to add data that is missing, and look at the difference.
