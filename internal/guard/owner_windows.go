//go:build windows

package guard

// ownedByRoot: on Windows every stop is confirmed in person (folders under
// ProgramData can be written by ordinary users).
func ownedByRoot(string) bool { return false }
