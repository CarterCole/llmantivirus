//go:build (darwin && !cgo) || (!darwin && !windows)

package tray

import "errors"

type platform struct{}

func (platform) run(func()) error {
	return errors.New("the tray needs macOS (built with cgo) or Windows; use the dashboard instead (llmantivirus monitor)")
}
func (platform) setState(int, string)         {}
func (platform) setURLs(string, string)       {}
func (platform) popup(string, string, string) {}
func (platform) quit()                        {}
