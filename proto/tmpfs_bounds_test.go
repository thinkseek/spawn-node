package proto_test

import (
	"testing"

	"github.com/thinkseek/spawn-node/proto"
)

// tmpfs_budget_mb on the wire is 0 <= free <= total <= MaxWireSize.
func TestHeartbeatTmpfsBudgetBounds(t *testing.T) {
	for _, tc := range []struct {
		ft proto.FreeTotal
		ok bool
	}{
		{proto.FreeTotal{Free: 0, Total: 0}, true},
		{proto.FreeTotal{Free: 0, Total: 16384}, true},
		{proto.FreeTotal{Free: 16384, Total: 16384}, true},
		{proto.FreeTotal{Free: proto.MaxWireSize, Total: proto.MaxWireSize}, true},
		{proto.FreeTotal{Free: -1, Total: 16384}, false},
		{proto.FreeTotal{Free: 16385, Total: 16384}, false},
		{proto.FreeTotal{Free: 0, Total: -1}, false},
		{proto.FreeTotal{Free: 0, Total: proto.MaxWireSize + 1}, false},
	} {
		hb := buildBeat(t)
		hb.TmpfsBudgetMB = tc.ft
		if err := proto.ValidateHeartbeat(hb); (err == nil) != tc.ok {
			t.Errorf("%+v: ValidateHeartbeat = %v, want ok %v", tc.ft, err, tc.ok)
		}
		raw, err := hb.Marshal()
		if err != nil {
			t.Fatal(err)
		}
		if _, err := proto.ParseHeartbeat(raw); (err == nil) != tc.ok {
			t.Errorf("%+v: ParseHeartbeat = %v, want ok %v", tc.ft, err, tc.ok)
		}
	}
}
