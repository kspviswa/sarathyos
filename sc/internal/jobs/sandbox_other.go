//go:build !darwin

package jobs

// SandboxAvailable always refuses here. The Linux rules are still to be written
// and tried on a real machine (ToDo.md, T2).
func SandboxAvailable() error { return ErrNoSandbox }

func sandboxArgv(Command, string, string) ([]string, error) { return nil, ErrNoSandbox }
