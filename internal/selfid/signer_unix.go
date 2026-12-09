//go:build !windows && !darwin

package selfid

func signer(string) string { return "" }
