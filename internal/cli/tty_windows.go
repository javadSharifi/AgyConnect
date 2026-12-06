//go:build windows

package cli

import (
	"os"

	"github.com/mattn/go-isatty"
	"golang.org/x/sys/windows"
)

func isInteractiveTTY() bool {
	return isatty.IsTerminal(os.Stdin.Fd()) && isatty.IsTerminal(os.Stdout.Fd())
}

func enableRawTTY() (func(), bool) {
	if !isInteractiveTTY() {
		return func() {}, false
	}
	inHandle := windows.Handle(os.Stdin.Fd())
	outHandle := windows.Handle(os.Stdout.Fd())

	var origIn, origOut uint32
	if err := windows.GetConsoleMode(inHandle, &origIn); err != nil {
		return func() {}, false
	}
	hasOut := windows.GetConsoleMode(outHandle, &origOut) == nil
	if hasOut {
		_ = windows.SetConsoleMode(outHandle, origOut|windows.ENABLE_VIRTUAL_TERMINAL_PROCESSING)
	}

	rawIn := origIn &^ (windows.ENABLE_LINE_INPUT | windows.ENABLE_ECHO_INPUT)
	if err := windows.SetConsoleMode(inHandle, rawIn); err != nil {
		if hasOut {
			_ = windows.SetConsoleMode(outHandle, origOut)
		}
		return func() {}, false
	}

	return func() {
		_ = windows.SetConsoleMode(inHandle, origIn)
		if hasOut {
			_ = windows.SetConsoleMode(outHandle, origOut)
		}
	}, true
}
