package gpu

// Release is ReleaseKeeping with nothing kept on vfio-pci.
func (s Sysfs) Release(addrs []string) error { return s.ReleaseKeeping(addrs, nil) }
