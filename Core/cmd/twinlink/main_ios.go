// SPDX-License-Identifier: GPL-3.0-or-later
package main

/*
#include <stdlib.h>
*/
import "C"
import (
	core "app.twinlink/core"
	"unsafe"
)

//export TLRequest
func TLRequest(p *C.char) *C.char { return C.CString(core.Call(C.GoString(p))) }

//export TLFree
func TLFree(s *C.char) { C.free(unsafe.Pointer(s)) }

//export TLSend
func TLSend(p unsafe.Pointer, n C.int) {
	if p != nil && n > 0 && n <= 65535 {
		core.SendPacket(unsafe.Slice((*byte)(p), int(n)))
	}
}

//export TLRead
func TLRead(p unsafe.Pointer, n C.int, mesh *C.int) C.int {
	if p == nil || n < 1 || n > 65535 {
		return 0
	}
	count, private := core.ReadPacket(unsafe.Slice((*byte)(p), int(n)))
	if mesh != nil {
		*mesh = 0
		if private {
			*mesh = 1
		}
	}
	return C.int(count)
}

//export TLRejected
func TLRejected(mesh C.int) { core.RejectPacket(mesh != 0) }

func main() {}
