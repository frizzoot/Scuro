# Scuro Desktop

[Scuro Desktop](https://github.com/frizzoot/Scuro-Desktop) is a graphical app for
managing Scuro VMs on Linux and Windows 11. It is a **separate, optional download**
and requires an existing Scuro installation. The command line and the
[terminal dashboard](dashboard.md) work without Desktop.

## Choose the host

1. [Install Scuro](getting-started.md) on Linux or in a
   [WSL2 distribution on Windows 11](getting-started.md#windows-with-wsl2).
2. Check that your Linux account can run `scuro doctor` without `sudo`.
3. Follow the [Desktop installation instructions](https://github.com/frizzoot/Scuro-Desktop#install).
   On Windows 11, open `scuro-desktop.exe` and select the host in the window
   header to choose the WSL2 distribution that contains Scuro.

Desktop runs `scuro` commands under your Linux account. It uses the same VMs,
projects, and policies that you see in the terminal. If you make a change in
the terminal, press **F5** in Desktop to refresh the list.

## Open a VM

If you already created the Debian VM in the quick start, select it on **Home**
or **Machines**. Select **Start** if it is stopped. Wait for SSH to respond,
then select **Open Terminal**. Debian installation can take a few minutes on first boot.
The VM continues to run when you close Desktop.

To create a VM, select **New Machine** and enter a label. Select **Review** to
check the image, storage, and access rules. Select **Create and Start** to run
the VM now or **Save Stopped** to start it later.

## Work with VMs

- **Copy files.** Select **Copy Files** on a running VM. Its policy must allow
  SSH from the host or host commands. Desktop uses SSH if both are available.
- **Connect VMs.** Open a [project](projects.md) on **Home**. Select
  **Connect Machines** and review the changes to both VM policies.
- **Check a connection.** Open **Network**, then **Routes**. Select a blocked
  route to see which permission is missing. For [paired hosts](peers.md),
  **Peers** shows the host address, key fingerprint, and connections.
- **Review access.** Under **Access**, select **Policies**. Compare a policy
  with a VM to see which changes take effect now and which apply at the next start.

See the [Desktop user guide](https://github.com/frizzoot/Scuro-Desktop/blob/main/docs/guide.md)
for all screens and keyboard shortcuts.
