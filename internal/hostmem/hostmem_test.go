package hostmem

import (
	"errors"
	"runtime"
	"testing"
)

const gib = 1 << 30

// The ephemeral RAM budget is what is available beyond Reserve(total),
// saturating at 0: >= 64 GiB hosts reserve max(32 GiB, total/4); 28..64 GiB
// bare-metal hosts (e.g. 31 GiB desktop) reserve total/2 (continuous at
// 64 GiB = 32 GiB); hosts below 28 GiB (e.g. 24 GiB Mac24) reserve 32 GiB
// and lend tmpfs nothing.
func TestEphemeralBudget(t *testing.T) {
	for _, c := range []struct {
		name         string
		total, avail uint64
		reserve      uint64
		budget       uint64
	}{
		{"N252, 2 TiB, 1.8 TiB available", 2048 * gib, 1843 * gib, 512 * gib, 1331 * gib},
		{"N252 under load, 600 GiB available", 2048 * gib, 600 * gib, 512 * gib, 88 * gib},
		{"N252 at its reserve", 2048 * gib, 512 * gib, 512 * gib, 0},
		{"N199-class (assumed 512 GiB), 480 GiB available", 512 * gib, 480 * gib, 128 * gib, 352 * gib},
		{"Mac24, 24 GiB: under the 28 GiB small-host floor", 24 * gib, 20 * gib, 32 * gib, 0},
		{"27 GiB host: just under SmallHostMinRAM", 27 * gib, 24 * gib, 32 * gib, 0},
		{"28 GiB boundary: half reserved", 28 * gib, 20 * gib, 14 * gib, 6 * gib},
		{"desktop, 31 GiB bare-metal, 25 GiB available", 31 * gib, 25 * gib, 31 * gib / 2, 25*gib - 31*gib/2},
		{"32 GiB host, 26 GiB available", 32 * gib, 26 * gib, 16 * gib, 10 * gib},
		{"48 GiB host, 40 GiB available", 48 * gib, 40 * gib, 24 * gib, 16 * gib},
		{"64 GiB host, 60 GiB available", 64 * gib, 60 * gib, 32 * gib, 28 * gib},
		{"128 GiB: the quarter meets the floor", 128 * gib, 100 * gib, 32 * gib, 68 * gib},
		{"one byte over the floor", 64 * gib, 32*gib + 1, 32 * gib, 1},
		{"available over the total (a racing read)", 64 * gib, 80 * gib, 32 * gib, 48 * gib},
		{"nothing measured", 0, 0, 32 * gib, 0},
	} {
		t.Run(c.name, func(t *testing.T) {
			s := Sample{TotalBytes: c.total, AvailBytes: c.avail}
			if got := Reserve(c.total); got != c.reserve {
				t.Errorf("Reserve = %d bytes, want %d bytes", got, c.reserve)
			}
			if got := s.EphemeralBudget(); got != c.budget {
				t.Errorf("EphemeralBudget = %d bytes, want %d", got, c.budget)
			}
		})
	}
}

// Telemetry keeps the beat's bounds: available within the total, the
// budget within available, sizes below 2^53.
func TestTelemetry(t *testing.T) {
	m := Sample{TotalBytes: 64 * gib, AvailBytes: 80 * gib}.Telemetry()
	if m.MemAvailBytes != 64*gib || m.EphemeralRAMBudgetBytes != 32*gib {
		t.Fatalf("available over the total not clamped: %+v", m)
	}
	m = Sample{TotalBytes: 1 << 60, AvailBytes: 1 << 60}.Telemetry()
	if m.MemTotalBytes != 1<<53-1 || m.MemAvailBytes != 1<<53-1 || m.EphemeralRAMBudgetBytes != 1<<53-1 {
		t.Fatalf("sizes not capped below 2^53: %+v", m)
	}
}

const meminfo = `MemTotal:       2112081088 kB
MemFree:        1012342400 kB
MemAvailable:   1932455936 kB
Buffers:          123456 kB
Cached:         812345678 kB
HugePages_Total:       0
Hugepagesize:       2048 kB
`

func TestParseMeminfo(t *testing.T) {
	s, err := ParseMeminfo([]byte(meminfo))
	if err != nil {
		t.Fatal(err)
	}
	if s.TotalBytes != 2112081088<<10 || s.AvailBytes != 1932455936<<10 {
		t.Fatalf("parsed %+v", s)
	}
	for name, text := range map[string]string{
		"no MemAvailable (kernel before 3.14)": "MemTotal: 1024 kB\nMemFree: 512 kB\n",
		"no MemTotal":                          "MemAvailable: 512 kB\n",
		"empty":                                "",
		"not a number":                         "MemTotal: x kB\nMemAvailable: 1 kB\n",
		"negative":                             "MemTotal: -1 kB\nMemAvailable: 1 kB\n",
		"over 2^53 kB":                         "MemTotal: 18014398509481985 kB\nMemAvailable: 1 kB\n",
	} {
		if _, err := ParseMeminfo([]byte(text)); err == nil {
			t.Errorf("%s: parsed, want an error", name)
		}
	}
}

// Read probes the machine the test runs on: Linux and darwin measure,
// anything else says it cannot.
func TestRead(t *testing.T) {
	s, err := Read()
	switch runtime.GOOS {
	case "linux", "darwin":
		if err != nil {
			t.Fatal(err)
		}
		if s.TotalBytes == 0 || s.AvailBytes > s.TotalBytes {
			t.Fatalf("implausible sample %+v", s)
		}
	default:
		if !errors.Is(err, ErrUnsupported) {
			t.Fatalf("Read on %s: %v, want ErrUnsupported", runtime.GOOS, err)
		}
	}
}
