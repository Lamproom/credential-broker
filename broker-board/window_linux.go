package main

// /* gtk4-layer-shell must come before libwayland-client when linking. */
// #cgo LDFLAGS: -lm
// #cgo pkg-config: gtk4-layer-shell-0 gtk4 webkitgtk-6.0
// #include <stdlib.h>
// #include "window.h"
import "C"

import (
	"os"
	"syscall"
	"unsafe"

	"github.com/Lamproom/credential-broker/broker-board/outside"
)

func platformInit() {
	// Keep WebKit's AcceleratedBackingStore enabled but transfer frames over
	// SHM instead of DMA-BUF. Disabling the DMA-BUF renderer outright
	// (WEBKIT_DISABLE_DMABUF_RENDERER=1) drops WebKit to its legacy
	// partial-repaint BackingStore, which loses unchanged areas of a
	// transparent GTK 4 layer surface (erasing them under Cairo and cycling
	// broken swapchain frames into flicker under Vulkan). Forcing SHM keeps
	// full-frame compositing across Vulkan, GL, and Cairo while still
	// avoiding NVIDIA's DMA-BUF explicit-sync protocol error ("Missing
	// acquire timeline").
	if _, ok := os.LookupEnv("WEBKIT_DMABUF_RENDERER_FORCE_SHM"); !ok {
		if _, disabled := os.LookupEnv("WEBKIT_DISABLE_DMABUF_RENDERER"); !disabled {
			os.Setenv("WEBKIT_DMABUF_RENDERER_FORCE_SHM", "1")
		}
	}
	// The panel is a layer-shell surface, which only Wayland has.
	if _, ok := os.LookupEnv("GDK_BACKEND"); !ok {
		os.Setenv("GDK_BACKEND", "wayland")
	}
}

// protocolOut keeps the real stdout for the protocol and points fd 1 at
// stderr, so nothing GTK or WebKit prints can corrupt it.
func protocolOut() (*os.File, error) {
	fd, err := syscall.Dup(1)
	if err != nil {
		return nil, err
	}
	out := os.NewFile(uintptr(fd), "protocol")
	if err := syscall.Dup3(2, 1, 0); err != nil {
		return nil, err
	}
	return out, nil
}

func newWindow(html string, consoleMode bool) {
	s := C.CString(html)
	cm := C.int(0)
	if consoleMode {
		cm = 1
	}
	C.window_create(s, cm)
	C.free(unsafe.Pointer(s))
}

func runWindow()  { C.window_run() }
func quitWindow() { C.window_quit() }
func hideWindow() { C.window_hide() }

// layerWindow is the window as the outside package sees it.
type layerWindow struct{}

func (layerWindow) SetInput(in outside.Input, rects []outside.Rect) {
	var flat []C.double
	for _, r := range rects {
		flat = append(flat, C.double(r.X), C.double(r.Y), C.double(r.W), C.double(r.H))
	}
	C.window_input(C.int(in), unsafe.SliceData(flat), C.int(len(rects)))
}

func (layerWindow) SetKeyboard(k outside.Keyboard) { C.window_keyboard(C.int(k)) }

func (layerWindow) HasTouch() bool { return C.window_has_touch() != 0 }

func showWindow(monitor string) {
	s := C.CString(monitor)
	C.window_show(s)
	C.free(unsafe.Pointer(s))
}

func evalPage(js string) {
	s := C.CString(js)
	C.window_eval(s)
	C.free(unsafe.Pointer(s))
}

//export goMessage
func goMessage(s *C.char) { onMessage(C.GoString(s)) }

//export goHidden
func goHidden() { onHidden() }
