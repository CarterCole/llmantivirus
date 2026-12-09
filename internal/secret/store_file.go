//go:build !windows && !(darwin && cgo)

package secret

func load(home string) ([]byte, string, error) {
	k, err := fileKey(home, plain, plain)
	return k, "a file only its owner can read (" + home + ")", err
}

// Delete forgets the cached key (the file stays with the home folder).
func Delete(home string) {
	mu.Lock()
	delete(cache, home)
	delete(failed, home)
	mu.Unlock()
}

func restrict(string) {}
