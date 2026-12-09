//go:build !darwin && !windows

package firewall

import "errors"

func available() (bool, string) { return false, "not supported on this system yet" }
func apply(*State, change) error {
	return errors.New("firewall control is not supported on this system yet")
}
func dropConnections(string) int { return 0 }
