package engine

import (
	"net"
	"slices"
	"testing"

	"github.com/CFM503/goPass/internal/process"
)

func TestProcessStatusesUseExistingMappings(t *testing.T) {
	tracker := NewConnTracker(60, 600, 7893)
	defer tracker.Close()
	i := NewInterceptor(tracker, "", 1080, 7893, []string{"browser.exe"})
	defer i.Close()
	i.selfPID = 42
	if _, ok := tracker.Set(net.ParseIP("10.0.0.1"), 5001, net.ParseIP("192.0.2.7"), 443, 0, 0); !ok {
		t.Fatal("mapping not created")
	}

	entry := func(port uint16) process.Entry {
		return process.Entry{PID: 10, Name: "Browser.exe", Flow: process.Flow{
			LocalIP: 0x0100000a, LocalPort: port, RemoteIP: 0x070200c0, RemotePort: 443,
		}}
	}
	own := entry(5004)
	own.PID, own.Name = i.selfPID, "gopass.exe"
	entries := []process.Entry{
		entry(5001), entry(5002), entry(5003), own,
		{PID: 20, Name: "listener.exe", Flow: process.Flow{LocalPort: 8080}},
	}
	check := func() {
		t.Helper()
		got := i.processStatuses(entries)
		if len(got) != 2 || got[0].Status != "proxy" || got[0].Connections != 1 ||
			got[1].Status != "direct" || got[1].Connections != 2 ||
			!slices.Equal(got[1].Targets, []string{"192.0.2.7:443"}) {
			t.Fatalf("unexpected statuses: %+v", got)
		}
	}
	check()
	i.SetWhitelist(nil)
	check()
}

func TestProcessStatusTargetsAreStableAndComplete(t *testing.T) {
	tracker := NewConnTracker(60, 600, 7893)
	defer tracker.Close()
	i := &Interceptor{tracker: tracker}
	var entries []process.Entry
	for port := uint16(85); port >= 80; port-- {
		entries = append(entries, process.Entry{PID: 10, Name: "test.exe", Flow: process.Flow{
			RemoteIP: 0x070200c0, RemotePort: port,
		}})
	}
	got := i.processStatuses(entries)
	if len(got) != 1 || len(got[0].Targets) != 6 || !slices.IsSorted(got[0].Targets) {
		t.Fatalf("unexpected targets: %+v", got)
	}
}
