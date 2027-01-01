# Data of v0.1.0-alpha.4

`files` has the same as [the data of alpha 1](../alpha1/README.md), written by the code of alpha 4, and what alpha 2, 3 and 4 write for the first time. The names, secrets and keys are made up and protect nothing. The same rule applies: **do not change a file here to make a test pass.**

| New file | What is new |
| --- | --- |
| `daemon/open.json` | A VM whose policy gives full access to any public site |
| `etc/limits.json` | The limits for all VMs of the host together |
| `user/terminal-theme.json` | Dashboard settings with the theme `Terminal` |
| `arm64` | A kernel, an image and a vault of a host with 64-bit ARM. They name their architecture |

On x86-64, alpha 2 to alpha 4 write images, kernels, vaults and backups in the form of alpha 1.

`make.sh` made the files. It runs the programs of `../alpha1/make` and then those in `make`.
