//go:build !linux

package cli

func importSandboxAvailable() bool { return false }

func importSandboxNet() bool { return false }
