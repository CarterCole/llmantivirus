package presence

import "testing"

func TestMethodAndOverride(t *testing.T) {
	t.Logf("confirmation method here: %q", Method())
	t.Setenv("LLMANTIVIRUS_TEST_PRESENCE", "yes") // must have no effect
	Override = func(string) error { return ErrDenied }
	defer func() { Override = nil }()
	if Confirm("test") != ErrDenied {
		t.Error("override")
	}
}
