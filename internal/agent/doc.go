// Package agent is the guest side of Scuro: PID 1 inside every VM.
//
// It mounts the basic filesystems, brings up loopback, loads kernel
// modules the image lists, formats and mounts the scratch disk, starts the
// workload as an unprivileged user, proxies the workload's outbound
// connections to the host router over vsock, delivers VM-to-VM connections
// from the router to local ports, reaps orphans, and powers the VM off when
// the workload exits.
//
// What to run comes from /etc/scuro/workload.json inside the verity-
// protected image, not from the host, so a compromised host daemon cannot
// change what a signed image executes.
package agent
