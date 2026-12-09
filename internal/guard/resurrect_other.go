//go:build !darwin && !windows

package guard

func installResurrector(Dir) error { return nil }
func removeResurrector() error     { return nil }
func lockFile(string)              {}
func unlockFile(string)            {}
