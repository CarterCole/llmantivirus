//go:build darwin && !cgo

package rootkit

// Without cgo there's no dlsym or proc_listallpids: the in-process hook
// checks and the libproc process view are skipped.

func symbols() []symInfo        { return nil }
func imageAt(uint64) string     { return "" }
func libprocPIDs() map[int]bool { return nil }
func selfInterposers() []string { return nil }
