package hostcpu

import (
	"context"
	"errors"
	"runtime"
	"testing"
	"time"
)

func TestParseProcStatAndDeltaTenths(t *testing.T) {
	raw1 := "cpu  1000 100 500 8000 400 0 0 0 0 0\ncpu0 500 50 250 4000 200 0 0 0 0 0\n"
	raw2 := "cpu  1250 100 650 8500 500 0 0 0 0 0\n"
	t1, i1, ok := ParseProcStat(raw1)
	if !ok || t1 != 10000 || i1 != 8400 {
		t.Fatalf("ParseProcStat(raw1) = (%d, %d, %v), want (10000, 8400, true)", t1, i1, ok)
	}
	t2, i2, ok := ParseProcStat(raw2)
	if !ok || t2 != 11000 || i2 != 9000 {
		t.Fatalf("ParseProcStat(raw2) = (%d, %d, %v), want (11000, 9000, true)", t2, i2, ok)
	}
	// dt = 1000, didle = 600 => busy = 400 => 40.0% => 400 tenths.
	got, ok := DeltaTenths(t1, i1, t2, i2)
	if !ok || got != 400 {
		t.Fatalf("DeltaTenths = (%d, %v), want (400, true)", got, ok)
	}
	if _, ok := DeltaTenths(100, 50, 100, 50); ok {
		t.Fatal("DeltaTenths accepted zero dt")
	}
	if _, _, ok := ParseProcStat("intr 1 2 3\n"); ok {
		t.Fatal("ParseProcStat accepted missing cpu line")
	}
}

func TestParseDarwinIostat(t *testing.T) {
	sample := `      cpu    load average
 us sy id   1m   5m   15m
 24  7 69  3.94 7.78 9.35
  9  9 82  3.94 7.78 9.35
`
	got, ok := ParseDarwinIostat(sample)
	if !ok || got != 180 {
		t.Fatalf("ParseDarwinIostat = (%d, %v), want (180, true)", got, ok)
	}
	singleRow := `      cpu    load average
 us sy id   1m   5m   15m
 24  7 69  3.94 7.78 9.35
`
	if _, ok := ParseDarwinIostat(singleRow); ok {
		t.Fatal("ParseDarwinIostat accepted single boot-average row")
	}
}

func TestProcStatSamplerCachesWithinSecond(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	samples := []string{
		"cpu  1000 0 0 9000 0 0 0 0\n",
		"cpu  1250 0 0 9750 0 0 0 0\n",
		"cpu  1250 0 0 9750 0 0 0 0\n",
	}
	idx := 0
	s := &Sampler{
		readProcStat: func() (string, error) {
			raw := samples[idx]
			if idx+1 < len(samples) {
				idx++
			}
			return raw, nil
		},
		now: func() time.Time { return now },
	}
	if _, err := s.sampleProcStat(); !errors.Is(err, ErrWarmup) {
		t.Fatalf("first sample err = %v, want ErrWarmup", err)
	}
	now = now.Add(5 * time.Second)
	got, err := s.sampleProcStat()
	if err != nil || got != 250 {
		t.Fatalf("second sample = (%d, %v), want (250, nil)", got, err)
	}
	// Rapid follow-up (e.g. BeatFits) returns cached tenths without zero-dt error.
	now = now.Add(100 * time.Millisecond)
	got, err = s.sampleProcStat()
	if err != nil || got != 250 {
		t.Fatalf("cached sample = (%d, %v), want (250, nil)", got, err)
	}
}

func TestSamplerLivePlatform(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	s := NewSampler(ctx)
	switch runtime.GOOS {
	case "darwin":
		deadline := time.Now().Add(4 * time.Second)
		for time.Now().Before(deadline) {
			got, err := s.ReadTenths()
			if err == nil {
				if got < 0 || got > maxTenths {
					t.Fatalf("darwin ReadTenths = %d out of bounds", got)
				}
				return
			}
			time.Sleep(100 * time.Millisecond)
		}
		t.Fatal("darwin sampler did not warm up within 4s")
	case "linux":
		time.Sleep(1100 * time.Millisecond)
		got, err := s.ReadTenths()
		if err != nil {
			t.Fatalf("linux ReadTenths: %v", err)
		}
		if got < 0 || got > maxTenths {
			t.Fatalf("linux ReadTenths = %d out of bounds", got)
		}
	default:
		if _, err := s.ReadTenths(); !errors.Is(err, ErrUnsupported) {
			t.Fatalf("ReadTenths on %s = %v, want ErrUnsupported", runtime.GOOS, err)
		}
	}
}
