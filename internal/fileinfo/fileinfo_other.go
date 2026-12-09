//go:build !darwin && !windows

package fileinfo

func hiddenAttr(string) bool             { return false }
func bundleMainExecutable(string) string { return "" }
func plistText(string) string            { return "" }
func codeSignature(string) *Signature    { return nil }
func downloadOrigin(string) string       { return "" }
func gatekeeper(string) string           { return "" }

func verifyRunning(int32) bool { return false }
