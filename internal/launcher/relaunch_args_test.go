package launcher

import (
	"reflect"
	"testing"
)

func TestFilterRelaunchArgs(t *testing.T) {
	input := []string{
		"--remote-debugging-port=9222",
		"--remote-debugging-port", "9223",
		"--remote-debugging-address=127.0.0.1",
		"--remote-debugging-pipe",
		`--user-data-dir=C:\Users\O'Brien\My Data`,
		"--disable-gpu",
		"--proxy-server=http://evil:1234",
		"--no-proxy-server",
		"--host-resolver-rules=bad",
		"--open-url", "antigravity://oauth?code=123",
		"--updated",
		"--squirrel-firstrun",
		`D:\proj`,
		"--remote-debugging-port=abc",
		"--remote-debugging-port=0",
		"--remote-debugging-port", "0",
		"--user-data-dir=C:\\bad\npath",
		"--locale=en\r-US",
	}
	want := []string{
		"--remote-debugging-port=9222",
		"--remote-debugging-port", "9223",
		"--remote-debugging-address=127.0.0.1",
		"--remote-debugging-pipe",
		`--user-data-dir=C:\Users\O'Brien\My Data`,
		"--disable-gpu",
	}
	got := FilterRelaunchArgs(input)
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("FilterRelaunchArgs() = %#v, want %#v", got, want)
	}
}

func TestIsChildProcessArgs(t *testing.T) {
	for _, args := range [][]string{
		{"--type=renderer"},
		{"--type=gpu-process"},
		{"--ms-enable-electron-run-as-node"},
		{"--import=file:///C:/sdk/sidecar_sdk/register_loader.js"},
		{`C:\app\resources\app\out\bootstrap-fork.js`},
		{"--utility-sub-type=network.mojom.NetworkService"},
	} {
		if !IsChildProcessArgs(args) {
			t.Errorf("IsChildProcessArgs(%v) = false, want true", args)
		}
	}
	for _, args := range [][]string{
		nil,
		{"--remote-debugging-port=9222", "--disable-gpu"},
		{"--user-data-dir", `C:\profiles\main.mjs`},
		{`--user-data-dir=C:\profiles\bootstrap-fork.js`},
	} {
		if IsChildProcessArgs(args) {
			t.Errorf("IsChildProcessArgs(%v) = true, want false", args)
		}
	}
}

func TestWindowsArgQuotingRoundTrip(t *testing.T) {
	args := []string{
		"--remote-debugging-port=9222",
		`--user-data-dir=C:\Users\O'Brien\My Data\`,
		`--enable-features=Foo"Bar`,
		`trailing\`,
		"plain",
	}
	formatted := FormatWindowsArgs(args)
	got := SplitWindowsArgs(formatted)
	if !reflect.DeepEqual(got, args) {
		t.Fatalf("round-trip mismatch:\nformatted=%q\ngot=%#v\nwant=%#v", formatted, got, args)
	}
}

func TestFilterUnattachedRootProcesses_SkipsChildWorkersAndInstallDirChildren(t *testing.T) {
	procs := []rootProcCandidate{
		{PID: 100, ParentPID: 1, ImagePath: `C:\Programs\Antigravity IDE\Antigravity IDE.exe`, Args: []string{"--disable-gpu"}, Attached: true},
		{PID: 101, ParentPID: 999, ImagePath: `C:\Programs\Antigravity IDE\Antigravity IDE.exe`, Args: []string{"--type=renderer"}, Attached: false},
		{PID: 102, ParentPID: 105, ImagePath: `C:\Programs\Antigravity IDE\Antigravity IDE.exe`, Args: []string{"--locale=en"}, Attached: false},
		{PID: 105, ParentPID: 100, ImagePath: `C:\Programs\Antigravity IDE\resources\helper.exe`, Args: nil, Attached: false},
		{PID: 200, ParentPID: 1, ImagePath: `C:\Programs\Antigravity IDE\Antigravity IDE.exe`, Args: []string{"--disable-gpu"}, Attached: false},
	}
	got := selectUnattachedRootPIDs(procs)
	want := []int{200}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("selectUnattachedRootPIDs() = %v, want %v", got, want)
	}

	// Duplicate entries for the same PID must be returned only once.
	dupes := []rootProcCandidate{
		{PID: 200, ParentPID: 1, ImagePath: `C:\Programs\Antigravity IDE\Antigravity IDE.exe`, Args: nil, Attached: false},
		{PID: 200, ParentPID: 1, ImagePath: `C:\Programs\Antigravity IDE\Antigravity IDE.exe`, Args: nil, Attached: false},
	}
	if gotDup := selectUnattachedRootPIDs(dupes); !reflect.DeepEqual(gotDup, []int{200}) {
		t.Fatalf("selectUnattachedRootPIDs(dupes) = %v, want [200]", gotDup)
	}

	// Lookup-only parent entries (ParentOnly=true) must never be returned even if unattached.
	parentOnly := []rootProcCandidate{
		{PID: 300, ParentPID: 1, ImagePath: `C:\Programs\Antigravity\Antigravity.exe`, Args: nil, Attached: false, ParentOnly: true},
		{PID: 301, ParentPID: 300, ImagePath: `C:\Programs\Antigravity\Antigravity.exe`, Args: []string{"--disable-gpu"}, Attached: false},
	}
	if gotParent := selectUnattachedRootPIDs(parentOnly); len(gotParent) != 0 {
		t.Fatalf("selectUnattachedRootPIDs(parentOnly) = %v, want empty (ParentOnly must never be returned, and its child is not root)", gotParent)
	}

	// An unattached updater/helper inside the install dir must not hide an unattached Antigravity root it launched.
	fromUpdater := []rootProcCandidate{
		{PID: 400, ParentPID: 1, ImagePath: `C:\Programs\Antigravity\updater.exe`, Args: nil, Attached: false, ParentOnly: true},
		{PID: 401, ParentPID: 400, ImagePath: `C:\Programs\Antigravity\Antigravity.exe`, Args: []string{"--disable-gpu"}, Attached: false},
	}
	if gotUpd := selectUnattachedRootPIDs(fromUpdater); !reflect.DeepEqual(gotUpd, []int{401}) {
		t.Fatalf("selectUnattachedRootPIDs(fromUpdater) = %v, want [401]", gotUpd)
	}
}
