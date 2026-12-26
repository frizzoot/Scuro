package app

import (
	"fmt"

	"scuro/internal/helperipc"
	"scuro/internal/term"
)

// StartPlanRows presents the same capacity results in the command and dashboard.
func StartPlanRows(plan *helperipc.StartPlan) [][2]string {
	c := plan.Capacity
	image := plan.Image
	if plan.Release != 0 {
		image += fmt.Sprintf(" release %d", plan.Release)
	}
	rows := [][2]string{
		{"Image", image},
		{"Memory", fmt.Sprintf("%s guest + about %s QEMU", term.HumanBytes(c.GuestMemoryMiB<<20), term.HumanBytes(c.QEMUOverheadMiB<<20))},
	}
	available := "Unknown"
	if c.AvailableMemoryKiB != 0 {
		available = term.HumanBytes(c.AvailableMemoryKiB << 10)
	}
	rows = append(rows, [2]string{"Host memory available", available})
	if plan.KernelSHA256 != "" {
		kernel := plan.KernelSHA256[:min(12, len(plan.KernelSHA256))]
		if plan.Kernel != "" {
			kernel = plan.Kernel + " (" + kernel + ")"
		}
		rows = append(rows, [2]string{"Kernel", kernel})
	}
	if plan.DriverVolume != "" {
		rows = append(rows, [2]string{"GPU driver volume", plan.DriverVolume})
	}
	if plan.ImportedDiskSize != 0 {
		rows = append(rows, [2]string{"Imported template size", term.HumanBytes(plan.ImportedDiskSize) + " logical"})
	}
	if plan.VaultMiB != 0 {
		rows = append(rows, [2]string{"Vault", fmt.Sprintf("%s requested, %s already allocated", term.HumanBytes(uint64(plan.VaultMiB)<<20), term.HumanBytes(uint64(plan.ExistingVaultMiB)<<20))})
	}
	for _, filesystem := range c.Filesystems {
		if len(filesystem.Disks) == 0 {
			continue
		}
		free := "free space unknown"
		if filesystem.Measured {
			free = term.HumanBytes(filesystem.FreeBytes) + " free"
		}
		rows = append(rows, [2]string{"Filesystem", fmt.Sprintf("%s needed plus %s reserve, %s on %s",
			term.HumanBytes(filesystem.RequiredBytes), term.HumanBytes(filesystem.ReserveBytes), free, filesystem.Disks[0].Dir)})
		for _, disk := range filesystem.Disks {
			rows = append(rows, [2]string{"", fmt.Sprintf("%s for %s", term.HumanBytes(disk.Bytes), disk.What)})
		}
	}
	return rows
}
