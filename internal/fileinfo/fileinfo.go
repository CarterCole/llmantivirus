// Package fileinfo inspects a file: hash, type, entropy, readable text or
// strings, code signature and download origin.
package fileinfo

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"math"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
	"unicode/utf8"
)

// Signature is a code-signing summary.
type Signature struct {
	// Status: unsigned, adhoc, platform (Apple or Microsoft), store, developer, other, unknown
	Status      string   `json:"status"`
	Valid       bool     `json:"valid"`
	Signer      string   `json:"signer,omitempty"`
	TeamID      string   `json:"team_id,omitempty"`
	Authorities []string `json:"authorities,omitempty"`
	Error       string   `json:"error,omitempty"`
}

// Info is what we learned about a file.
type Info struct {
	Path       string     `json:"path"`
	Name       string     `json:"name"`
	Exists     bool       `json:"exists"`
	IsDir      bool       `json:"is_dir,omitempty"`
	IsBundle   bool       `json:"is_bundle,omitempty"`
	MainExe    string     `json:"main_executable,omitempty"`
	Size       int64      `json:"size"`
	Mode       string     `json:"mode,omitempty"`
	Modified   float64    `json:"modified,omitempty"`
	SHA256     string     `json:"sha256,omitempty"`
	Type       string     `json:"type,omitempty"` // macho, pe, elf, script, plist, zip, pkg, dmg, pdf, msi, lnk, text, data
	Executable bool       `json:"executable,omitempty"`
	Scriptish  bool       `json:"scriptish,omitempty"`
	Hidden     bool       `json:"hidden,omitempty"`
	Entropy    float64    `json:"entropy,omitempty"`
	Text       string     `json:"text,omitempty"`
	Strings    []string   `json:"strings,omitempty"`
	Signature  *Signature `json:"signature,omitempty"`
	Origin     string     `json:"origin,omitempty"` // quarantine xattr / Mark-of-the-Web
	Gatekeeper string     `json:"gatekeeper,omitempty"`
	Head       []byte     `json:"-"`
	ReadError  string     `json:"read_error,omitempty"`
}

var scriptExts = map[string]bool{
	".sh": true, ".bash": true, ".zsh": true, ".command": true, ".tool": true, ".py": true, ".rb": true,
	".pl": true, ".js": true, ".mjs": true, ".applescript": true, ".scpt": false, ".ps1": true, ".psm1": true,
	".bat": true, ".cmd": true, ".vbs": true, ".vbe": true, ".jse": true, ".wsf": true, ".hta": true,
	".php": true, ".lua": true, ".terminal": true, ".plist": true, ".desktop": true, ".reg": true, ".lnk": false,
}

var bundleExts = map[string]bool{".app": true, ".bundle": true, ".plugin": true, ".appex": true, ".framework": true,
	".xpc": true, ".kext": true, ".saver": true, ".prefpane": true, ".qlgenerator": true, ".mdimporter": true}

// IsBundle reports whether a directory name is a macOS bundle.
func IsBundle(name string) bool { return bundleExts[strings.ToLower(filepath.Ext(name))] }

// SHA256 hashes a file.
func SHA256(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// Entropy is Shannon entropy in bits per byte.
func Entropy(b []byte) float64 {
	if len(b) == 0 {
		return 0
	}
	var counts [256]int
	for _, c := range b {
		counts[c]++
	}
	e := 0.0
	n := float64(len(b))
	for _, c := range counts {
		if c > 0 {
			p := float64(c) / n
			e -= p * math.Log2(p)
		}
	}
	return math.Round(e*100) / 100
}

// DetectType sniffs the format from magic bytes and the name.
func DetectType(head []byte, name string) string {
	ext := strings.ToLower(filepath.Ext(name))
	switch {
	case len(head) >= 4 && (bytes.Equal(head[:4], []byte{0xcf, 0xfa, 0xed, 0xfe}) || bytes.Equal(head[:4], []byte{0xce, 0xfa, 0xed, 0xfe}) ||
		bytes.Equal(head[:4], []byte{0xfe, 0xed, 0xfa, 0xcf}) || bytes.Equal(head[:4], []byte{0xfe, 0xed, 0xfa, 0xce})):
		return "macho"
	case len(head) >= 8 && bytes.Equal(head[:4], []byte{0xca, 0xfe, 0xba, 0xbe}):
		// fat Mach-O and Java classes share a magic; Java's next word is a version >= 45
		if head[4] == 0 && head[5] == 0 && head[6] == 0 && head[7] < 30 {
			return "macho"
		}
		return "java"
	case len(head) >= 2 && head[0] == 'M' && head[1] == 'Z':
		return "pe"
	case len(head) >= 4 && bytes.Equal(head[:4], []byte{0x7f, 'E', 'L', 'F'}):
		return "elf"
	case bytes.HasPrefix(head, []byte("#!")):
		return "script"
	case bytes.HasPrefix(head, []byte("bplist")) || bytes.Contains(head[:min(len(head), 200)], []byte("<!DOCTYPE plist")):
		return "plist"
	case bytes.HasPrefix(head, []byte("FasdUAS")):
		return "applescript_compiled"
	case bytes.HasPrefix(head, []byte("PK\x03\x04")):
		return "zip"
	case bytes.HasPrefix(head, []byte("xar!")):
		return "pkg"
	case bytes.HasPrefix(head, []byte("%PDF")):
		return "pdf"
	case len(head) >= 8 && bytes.Equal(head[:8], []byte{0xd0, 0xcf, 0x11, 0xe0, 0xa1, 0xb1, 0x1a, 0xe1}):
		if ext == ".msi" {
			return "msi"
		}
		return "ole"
	case len(head) >= 4 && bytes.Equal(head[:4], []byte{0x4c, 0, 0, 0}):
		return "lnk"
	case ext == ".dmg":
		return "dmg"
	}
	if scriptExts[ext] {
		return "script"
	}
	if utf8.Valid(head) && !bytes.ContainsRune(head, 0) {
		return "text"
	}
	return "data"
}

// ExtractStrings returns printable runs (like `strings`), capped.
func ExtractStrings(b []byte, minLen, maxCount int) []string {
	var out []string
	start := -1
	for i := 0; i <= len(b); i++ {
		printable := i < len(b) && b[i] >= 0x20 && b[i] < 0x7f
		if printable {
			if start < 0 {
				start = i
			}
			continue
		}
		if start >= 0 && i-start >= minLen {
			out = append(out, string(b[start:i]))
			if len(out) >= maxCount {
				return out
			}
		}
		start = -1
	}
	return out
}

type sigKey struct {
	path  string
	mtime int64
	size  int64
}

var (
	sigMu    sync.Mutex
	sigCache = map[sigKey]*Signature{}
)

// RunningSignature is the signature of a running process's program. When
// the file on disk fails verification, the running code is checked too
// (macOS): some of Apple's components (Cryptexes, Rapid Security Responses)
// can't be verified from their mounted paths, and only a change to the
// code the kernel is actually running means tampering.
func RunningSignature(pid int32, exe string) *Signature {
	sig := CodeSignature(exe)
	if sig == nil || sig.Valid || sig.Status == "unsigned" || pid <= 0 {
		return sig
	}
	if verifyRunning(pid) {
		c := *sig
		c.Valid, c.Error = true, ""
		return &c
	}
	return sig
}

// CodeSignature checks a file or bundle's signature, cached by mtime and size.
func CodeSignature(path string) *Signature {
	st, err := os.Stat(path)
	if err != nil {
		return nil
	}
	k := sigKey{path, st.ModTime().UnixNano(), st.Size()}
	sigMu.Lock()
	if s, ok := sigCache[k]; ok {
		sigMu.Unlock()
		return s
	}
	sigMu.Unlock()
	s := codeSignature(path)
	sigMu.Lock()
	sigCache[k] = s
	sigMu.Unlock()
	return s
}

// Inspect looks at a file. deep adds the signature, origin and strings.
func Inspect(path string, maxBytes int, deep bool) *Info {
	info := &Info{Path: path, Name: filepath.Base(path)}
	info.Hidden = strings.HasPrefix(info.Name, ".") || hiddenAttr(path)
	st, err := os.Stat(path)
	if err != nil {
		info.ReadError = err.Error()
		return info
	}
	info.Exists = true
	info.Mode = st.Mode().String()
	info.Modified = float64(st.ModTime().Unix())
	target := path
	if st.IsDir() {
		info.IsDir = true
		if !IsBundle(path) {
			return info
		}
		info.IsBundle = true
		exe := bundleMainExecutable(path)
		if exe == "" {
			return info
		}
		info.MainExe = exe
		target = exe
		if st2, err := os.Stat(exe); err == nil {
			st = st2
		}
	}
	info.Size = st.Size()
	info.Executable = st.Mode()&0o111 != 0
	f, err := os.Open(target)
	if err != nil {
		info.ReadError = err.Error()
		return info
	}
	defer f.Close()
	head := make([]byte, maxBytes)
	n, _ := io.ReadFull(f, head)
	head = head[:n]
	info.Head = head[:min(n, 4096)]
	info.Type = DetectType(head, target)
	if info.Type == "pe" || info.Type == "msi" {
		info.Executable = true
	}
	info.Entropy = Entropy(head)
	ext := strings.ToLower(filepath.Ext(target))
	info.Scriptish = st.Size() > 0 && (info.Type == "script" || scriptExts[ext] ||
		(info.Type == "text" && info.Executable))
	if info.Scriptish || info.Type == "text" || info.Type == "plist" {
		if info.Type == "plist" && bytes.HasPrefix(head, []byte("bplist")) {
			info.Text = plistText(target)
		} else {
			info.Text = strings.ToValidUTF8(string(head), "�")
		}
	}
	if sum, err := SHA256(target); err == nil {
		info.SHA256 = sum
	}
	if deep {
		switch info.Type {
		case "macho", "pe", "elf", "applescript_compiled", "ole", "lnk", "java":
			info.Strings = ExtractStrings(head, 6, 4000)
		}
		if info.Type == "macho" || info.Type == "pe" || info.Type == "msi" || info.IsBundle || info.Type == "pkg" || info.Type == "dmg" {
			info.Signature = CodeSignature(path)
		}
		info.Origin = downloadOrigin(path)
		if info.IsBundle || info.Type == "macho" {
			info.Gatekeeper = gatekeeper(path)
		}
	}
	return info
}

// Age is how long ago the file changed.
func (i *Info) Age() time.Duration {
	return time.Since(time.Unix(int64(i.Modified), 0))
}
