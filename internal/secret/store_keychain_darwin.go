//go:build darwin && cgo

package secret

/*
#cgo LDFLAGS: -framework Security -framework CoreFoundation
#include <Security/Security.h>
#include <stdlib.h>
#include <string.h>

static CFStringRef llmavStr(const char *s) {
	return CFStringCreateWithCString(NULL, s, kCFStringEncodingUTF8);
}

// Reads the item's data; returns an OSStatus.
static int llmavKeychainGet(const char *service, const char *account, void **out, int *outLen) {
	CFStringRef s = llmavStr(service), a = llmavStr(account);
	const void *keys[] = {kSecClass, kSecAttrService, kSecAttrAccount, kSecReturnData, kSecMatchLimit};
	const void *vals[] = {kSecClassGenericPassword, s, a, kCFBooleanTrue, kSecMatchLimitOne};
	CFDictionaryRef q = CFDictionaryCreate(NULL, keys, vals, 5, &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);
	CFTypeRef res = NULL;
	OSStatus st = SecItemCopyMatching(q, &res);
	CFRelease(q); CFRelease(s); CFRelease(a);
	if (st == errSecSuccess && res != NULL) {
		CFDataRef d = (CFDataRef)res;
		*outLen = (int)CFDataGetLength(d);
		*out = malloc(*outLen);
		memcpy(*out, CFDataGetBytePtr(d), *outLen);
		CFRelease(res);
	}
	return (int)st;
}

// Adds the item. Created by this program without an explicit access list,
// macOS trusts only this program to read it; others get a prompt.
static int llmavKeychainAdd(const char *service, const char *account, const char *label, const void *data, int len) {
	CFStringRef s = llmavStr(service), a = llmavStr(account), l = llmavStr(label);
	CFDataRef d = CFDataCreate(NULL, data, len);
	const void *keys[] = {kSecClass, kSecAttrService, kSecAttrAccount, kSecAttrLabel, kSecValueData};
	const void *vals[] = {kSecClassGenericPassword, s, a, l, d};
	CFDictionaryRef q = CFDictionaryCreate(NULL, keys, vals, 5, &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);
	OSStatus st = SecItemAdd(q, NULL);
	CFRelease(q); CFRelease(s); CFRelease(a); CFRelease(l); CFRelease(d);
	return (int)st;
}

static int llmavKeychainDelete(const char *service, const char *account) {
	CFStringRef s = llmavStr(service), a = llmavStr(account);
	const void *keys[] = {kSecClass, kSecAttrService, kSecAttrAccount};
	const void *vals[] = {kSecClassGenericPassword, s, a};
	CFDictionaryRef q = CFDictionaryCreate(NULL, keys, vals, 3, &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);
	OSStatus st = SecItemDelete(q);
	CFRelease(q); CFRelease(s); CFRelease(a);
	return (int)st;
}
*/
import "C"

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"unsafe"
)

// Service is the keychain item's service name.
const Service = "com.cartertech.llmantivirus"

const (
	errSecItemNotFound          = -25300
	errSecDuplicateItem         = -25299
	errSecInteractionNotAllowed = -25308
	errSecAuthFailed            = -25293
	errSecUserCanceled          = -128
)

// account names the key per home folder, so test or demo homes get their own.
func account(home string) string {
	h := sha256.Sum256([]byte(home))
	return "integrity-key-" + hex.EncodeToString(h[:6])
}

func keychainGet(acct string) ([]byte, int) {
	cs, ca := C.CString(Service), C.CString(acct)
	defer C.free(unsafe.Pointer(cs))
	defer C.free(unsafe.Pointer(ca))
	var out unsafe.Pointer
	var n C.int
	st := int(C.llmavKeychainGet(cs, ca, &out, &n))
	if st != 0 {
		return nil, st
	}
	defer C.free(out)
	return C.GoBytes(out, n), 0
}

func keychainAdd(acct, label string, data []byte) int {
	cs, ca, cl := C.CString(Service), C.CString(acct), C.CString(label)
	defer C.free(unsafe.Pointer(cs))
	defer C.free(unsafe.Pointer(ca))
	defer C.free(unsafe.Pointer(cl))
	return int(C.llmavKeychainAdd(cs, ca, cl, unsafe.Pointer(&data[0]), C.int(len(data))))
}

// Delete removes the keychain item for a home folder (tests, uninstall).
func Delete(home string) {
	cs, ca := C.CString(Service), C.CString(account(home))
	defer C.free(unsafe.Pointer(cs))
	defer C.free(unsafe.Pointer(ca))
	C.llmavKeychainDelete(cs, ca)
	mu.Lock()
	delete(cache, home)
	delete(failed, home)
	mu.Unlock()
}

func load(home string) ([]byte, string, error) {
	if useFile() || os.Geteuid() == 0 {
		k, err := fileKey(home, plain, plain)
		return k, "a file only its owner can read (" + home + ")", err
	}
	acct := account(home)
	for i := 0; i < 2; i++ {
		k, st := keychainGet(acct)
		switch st {
		case 0:
			return k, "your login keychain (item \"llmantivirus integrity key\")", nil
		case errSecItemNotFound:
			switch add := keychainAdd(acct, "llmantivirus integrity key", newKey()); add {
			case 0, errSecDuplicateItem:
				continue // read back what's stored
			default:
				return nil, "", fmt.Errorf("couldn't add the key to the keychain (OSStatus %d)", add)
			}
		case errSecInteractionNotAllowed:
			return nil, "", fmt.Errorf("the keychain is locked or can't ask you here (for example over SSH)")
		case errSecAuthFailed, errSecUserCanceled:
			return nil, "", fmt.Errorf("access to llmantivirus's keychain item was refused")
		default:
			return nil, "", fmt.Errorf("keychain error (OSStatus %d)", st)
		}
	}
	return nil, "", fmt.Errorf("couldn't read back the keychain item")
}

func restrict(string) {}
