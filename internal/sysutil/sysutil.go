// Package sysutil wraps the OS: running tools with timeouts, detached
// processes, file locks.
package sysutil

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"os"
	"os/exec"
	"strings"
	"time"
	"unicode/utf16"
)

// Result is the outcome of Run.
type Result struct {
	Stdout string
	Stderr string
	Code   int
	Err    error
}

// OK reports a clean exit.
func (r Result) OK() bool { return r.Err == nil && r.Code == 0 }

// Run executes a program (never through a shell) with a timeout.
func Run(timeout time.Duration, name string, args ...string) Result {
	return RunEnv(timeout, nil, nil, name, args...)
}

// RunEnv is Run with extra environment variables and optional stdin.
func RunEnv(timeout time.Duration, env []string, stdin []byte, name string, args ...string) Result {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, name, args...)
	hideWindow(cmd)
	if env != nil {
		cmd.Env = append(os.Environ(), env...)
	}
	if stdin != nil {
		cmd.Stdin = bytes.NewReader(stdin)
	}
	var out, errb bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &errb
	err := cmd.Run()
	res := Result{Stdout: out.String(), Stderr: errb.String()}
	var ee *exec.ExitError
	switch {
	case err == nil:
	case errors.As(err, &ee):
		res.Code = ee.ExitCode()
	default:
		res.Err = err
		res.Code = -1
	}
	if ctx.Err() != nil {
		res.Err = ctx.Err()
	}
	return res
}

// Which reports whether a program is on PATH.
func Which(name string) bool {
	_, err := exec.LookPath(name)
	return err == nil
}

// Trim shortens text for messages.
func Trim(s string, n int) string {
	s = strings.Join(strings.Fields(s), " ")
	if len(s) > n {
		return s[:n] + "…"
	}
	return s
}

// PowerShell runs a script with Windows PowerShell. The script travels as
// -EncodedCommand, and anything variable should be passed through env
// ("NAME=value", read as $env:NAME) so it is never parsed as code.
func PowerShell(timeout time.Duration, script string, env ...string) Result {
	u := utf16.Encode([]rune("$ProgressPreference='SilentlyContinue'; $ErrorActionPreference='Stop'\n" + script))
	b := make([]byte, len(u)*2)
	for i, c := range u {
		b[2*i] = byte(c)
		b[2*i+1] = byte(c >> 8)
	}
	return RunEnv(timeout, env, nil, "powershell.exe", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass",
		"-EncodedCommand", base64.StdEncoding.EncodeToString(b))
}
