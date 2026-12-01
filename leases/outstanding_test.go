package leases_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/thinkseek/spawn-node/leases"
)

// Outstanding counts only a version 1 table, keys exactly as written and
// none twice; anything else is an error,
// so a re-enrollment fails closed on a table it does not understand. No
// table at all is none.
func TestOutstandingValidatesTheTable(t *testing.T) {
	dir := t.TempDir()
	if r, f, err := leases.Outstanding(dir); err != nil || r+f != 0 {
		t.Fatalf("no table: %d %d %v", r, f, err)
	}
	for _, tc := range []struct {
		body              string
		running, finished int
		ok                bool
	}{
		{`{"v":1,"leases":[]}`, 0, 0, true},
		{`{"v":1,"leases":[],"gc":[{"job_id":"j","lease_epoch":1}]}`, 0, 0, true},
		{`{"v":1,"leases":[{"job_id":"a","lease_epoch":1,"state":"running"},{"job_id":"b","lease_epoch":1,"state":"finished"}]}`, 1, 1, true},
		{`null`, 0, 0, false},
		{`{}`, 0, 0, false},
		{`{"v":2,"leases":[]}`, 0, 0, false},
		{`{"leases":[]}`, 0, 0, false},
		{`[]`, 0, 0, false},
		{`"v"`, 0, 0, false},
		{`{"v":1,"leases":[`, 0, 0, false},
		{`{"v":1}`, 0, 0, false},
		{`{"v":1,"leases":null,"gc":[]}`, 0, 0, false},
		{`{"v":1,"leases":{},"gc":[]}`, 0, 0, false},
		{`{"v":1,"leases":[],"gc":"invalid"}`, 0, 0, false},
		{`{"v":1,"leases":[],"gc":{}}`, 0, 0, false},
		{`{"v":1,"leases":[],"gc":[{"job_id":1}]}`, 0, 0, false},
		{`{"v":1,"leases":[],"gc":null}`, 0, 0, true}, // written before gc was always []
		{`{"v":1,"leases":[]}`, 0, 0, true},
		{"{\n  \"v\": 1,\n  \"leases\": [],\n  \"gc\": []\n}", 0, 0, true}, // a live table
		{`{"v":1,"leases":[{"job_id":"a","lease_epoch":1,"state":"running"}],"leases":[]}`, 0, 0, false},
		{`{"V":1,"leases":[]}`, 0, 0, false},
		{`{"v":1,"Leases":[{"job_id":"a","lease_epoch":1,"state":"running"}]}`, 0, 0, false},
		{`{"v":1,"v":1,"leases":[]}`, 0, 0, false},
		{`{"v":1.0,"leases":[]}`, 0, 0, false},
	} {
		if err := os.WriteFile(filepath.Join(dir, leases.FileName), []byte(tc.body), 0o600); err != nil {
			t.Fatal(err)
		}
		r, f, err := leases.Outstanding(dir)
		if (err == nil) != tc.ok || r != tc.running || f != tc.finished {
			t.Errorf("%s: running %d finished %d err %v; want %d %d ok %v", tc.body, r, f, err, tc.running, tc.finished, tc.ok)
		}
	}
}

// What a Manager writes is what Outstanding reads.
func TestOutstandingReadsAManagersTable(t *testing.T) {
	dir := t.TempDir()
	m, err := leases.Open(dir, filepath.Join(dir, "results"), leases.Options{})
	if err != nil {
		t.Fatal(err)
	}
	m.Close()
	if r, f, err := leases.Outstanding(dir); err != nil || r+f != 0 {
		t.Fatalf("empty manager table: %d %d %v", r, f, err)
	}
	if b, _ := os.ReadFile(filepath.Join(dir, leases.FileName)); !strings.Contains(string(b), `"gc": []`) && !strings.Contains(string(b), `"gc":[]`) {
		t.Fatalf("the manager wrote gc as something other than []: %s", b)
	}
}
