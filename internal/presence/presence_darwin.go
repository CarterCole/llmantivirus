//go:build darwin && cgo

package presence

/*
#cgo CFLAGS: -x objective-c -fobjc-arc
#cgo LDFLAGS: -framework LocalAuthentication -framework Foundation
#import <Foundation/Foundation.h>
#import <LocalAuthentication/LocalAuthentication.h>
#include <stdlib.h>

// 0 confirmed, 1 denied, 2 unavailable.
static int llmavConfirm(const char *reason, int timeoutSec, char *msg, int msgLen) {
	@autoreleasepool {
		LAContext *ctx = [[LAContext alloc] init];
		NSError *err = nil;
		if (![ctx canEvaluatePolicy:LAPolicyDeviceOwnerAuthentication error:&err]) {
			snprintf(msg, msgLen, "%s", err.localizedDescription.UTF8String ?: "unavailable");
			return 2;
		}
		__block int result = 1;
		__block NSString *why = nil;
		dispatch_semaphore_t done = dispatch_semaphore_create(0);
		[ctx evaluatePolicy:LAPolicyDeviceOwnerAuthentication
		    localizedReason:[NSString stringWithUTF8String:reason]
		              reply:^(BOOL ok, NSError *e) {
			if (ok) {
				result = 0;
			} else {
				why = e.localizedDescription;
				result = (e.code == LAErrorNotInteractive) ? 2 : 1;
			}
			dispatch_semaphore_signal(done);
		}];
		if (dispatch_semaphore_wait(done, dispatch_time(DISPATCH_TIME_NOW, (int64_t)timeoutSec * NSEC_PER_SEC)) != 0) {
			[ctx invalidate];
			snprintf(msg, msgLen, "timed out");
			return 1;
		}
		if (why) snprintf(msg, msgLen, "%s", why.UTF8String);
		return result;
	}
}

static int llmavCanConfirm(void) {
	LAContext *ctx = [[LAContext alloc] init];
	return [ctx canEvaluatePolicy:LAPolicyDeviceOwnerAuthentication error:nil] ? 1 : 0;
}

static int llmavHasBiometrics(void) {
	LAContext *ctx = [[LAContext alloc] init];
	return [ctx canEvaluatePolicy:LAPolicyDeviceOwnerAuthenticationWithBiometrics error:nil] ? 1 : 0;
}
*/
import "C"

import (
	"fmt"
	"strings"
	"time"
	"unsafe"

	"github.com/CarterCole/llmantivirus/internal/sysutil"
)

// guiSession: a prompt can only appear in a logged-in desktop session.
func guiSession() bool {
	r := sysutil.Run(3*time.Second, "/bin/launchctl", "managername")
	return strings.TrimSpace(r.Stdout) == "Aqua"
}

func confirm(reason string) error {
	if !guiSession() {
		return ErrUnavailable
	}
	cr := C.CString(reason)
	defer C.free(unsafe.Pointer(cr))
	buf := make([]byte, 256)
	switch C.llmavConfirm(cr, C.int(Timeout/time.Second), (*C.char)(unsafe.Pointer(&buf[0])), C.int(len(buf))) {
	case 0:
		return nil
	case 2:
		return fmt.Errorf("%w: %s", ErrUnavailable, cstr(buf))
	}
	return fmt.Errorf("%w (%s)", ErrDenied, cstr(buf))
}

func cstr(b []byte) string {
	if i := strings.IndexByte(string(b), 0); i >= 0 {
		return string(b[:i])
	}
	return string(b)
}

func method() string {
	if !guiSession() || C.llmavCanConfirm() == 0 {
		return ""
	}
	if C.llmavHasBiometrics() == 1 {
		return "Touch ID or your password"
	}
	return "your Mac password"
}
