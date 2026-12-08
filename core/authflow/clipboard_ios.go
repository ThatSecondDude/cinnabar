//go:build ios

package authflow

/*
#cgo CFLAGS: -x objective-c
#cgo LDFLAGS: -framework UIKit
#import <UIKit/UIKit.h>

static const char* readIOSClipboard(void) {
	@autoreleasepool {
		NSString *str = [UIPasteboard generalPasteboard].string;
		if (str == nil) {
			return NULL;
		}
		return strdup([str UTF8String]);
	}
}
*/
import "C"
import "unsafe"

func readClipboard() string {
	ptr := C.readIOSClipboard()
	if ptr == nil {
		return ""
	}
	defer C.free(unsafe.Pointer(ptr))
	return C.GoString(ptr)
}
