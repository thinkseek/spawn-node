package power

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/thinkseek/spawn-node/proto"
)

// sysfsDir writes text (the `supply <name>` / `<key>=<value>` fixture
// format) as a /sys/class/power_supply-shaped directory.
func sysfsDir(t *testing.T, text string) string {
	t.Helper()
	dir := t.TempDir()
	cur := ""
	for _, line := range strings.Split(text, "\n") {
		line = strings.TrimSpace(line)
		if name, ok := strings.CutPrefix(line, "supply "); ok {
			cur = name
			if err := os.MkdirAll(filepath.Join(dir, cur), 0o755); err != nil {
				t.Fatal(err)
			}
			continue
		}
		if cur == "" {
			continue
		}
		if k, v, ok := strings.Cut(line, "="); ok {
			if err := os.WriteFile(filepath.Join(dir, cur, k), []byte(v), 0o644); err != nil {
				t.Fatal(err)
			}
		}
	}
	return dir
}

func u8(v uint8) *uint8    { return &v }
func u32(v uint32) *uint32 { return &v }

func tele(onAC bool, pct *uint8, charging bool, mins *uint32) *proto.PowerTelemetry {
	return &proto.PowerTelemetry{
		OnAC:          onAC,
		BatteryPct:    pct,
		Charging:      charging,
		RemainingMins: mins,
	}
}

func TestParsePMSetMatchesAllMacOSCases(t *testing.T) {
	cases := []struct {
		text string
		want *proto.PowerTelemetry
	}{
		{
			"Now drawing from 'Battery Power'\n -InternalBattery-0 (id=4653155)\t85%; discharging; 4:32 remaining present: true",
			tele(false, u8(85), false, u32(272)),
		},
		{
			"Now drawing from 'AC Power'\n -InternalBattery-0 (id=4653155)\t57%; charging; 1:20 remaining present: true",
			tele(true, u8(57), true, u32(80)),
		},
		{
			"Now drawing from 'AC Power'\n -InternalBattery-0 (id=4653155)\t100%; charged; 0:00 remaining present: true",
			tele(true, u8(100), false, nil),
		},
		{
			"Now drawing from 'AC Power'\n -InternalBattery-0 (id=4653155)\t80%; AC attached; not charging present: true",
			tele(true, u8(80), false, nil),
		},
		{
			"Now drawing from 'Battery Power'\n -InternalBattery-0 (id=4653155)\t64%; discharging; (no estimate) present: true",
			tele(false, u8(64), false, nil),
		},
		{
			"Now drawing from 'AC Power'\n -InternalBattery-0 (id=4653155)\t98%; finishing charge; 0:10 remaining present: true",
			tele(true, u8(98), true, u32(10)),
		},
		{
			"Now drawing from 'AC Power'",
			tele(true, nil, false, nil),
		},
		{"", nil},
		{"pmset: command not found", nil},
	}
	for _, tc := range cases {
		got := ParsePMSet(tc.text)
		if !reflect.DeepEqual(got, tc.want) {
			t.Fatalf("ParsePMSet(%q) = %+v, want %+v", tc.text, got, tc.want)
		}
	}
}

func TestReadSysfsDirMatchesAllLinuxCases(t *testing.T) {
	cases := []struct {
		name string
		text string
		want *proto.PowerTelemetry
	}{
		{
			"laptop_full_on_ac",
			"supply AC\ntype=Mains\nonline=1\nsupply BAT0\ntype=Battery\nstatus=Full\ncapacity=100",
			tele(true, u8(100), false, nil),
		},
		{
			"bare_discharging",
			"supply BAT1\ntype=Battery\nstatus=Discharging\ncapacity=12\ntime_to_empty_now=1500",
			tele(false, u8(12), false, u32(25)),
		},
		{
			"charge_over_current",
			"supply BAT0\ntype=Battery\nstatus=Discharging\ncapacity=40\ncharge_now=2000000\ncurrent_now=1000000",
			tele(false, u8(40), false, u32(120)),
		},
		{
			"energy_over_power",
			"supply AC\ntype=Mains\nonline=0\nsupply BAT0\ntype=Battery\nstatus=Discharging\ncapacity=57\nenergy_now=24140000\npower_now=8610000",
			tele(false, u8(57), false, u32(168)),
		},
		{
			"charging_time_to_full",
			"supply USB0\ntype=USB_PD\nonline=1\nsupply BAT0\ntype=Battery\nstatus=Charging\ncapacity=33\ntime_to_full_now=2400",
			tele(true, u8(33), true, u32(40)),
		},
		{
			"ac_adapter_only",
			"supply ADP1\ntype=Mains\nonline=1",
			tele(true, nil, false, nil),
		},
		{"empty_desktop_vm", "", nil},
		{
			"peripheral_device_battery_ignored",
			"supply hid-mouse\ntype=Battery\nscope=Device\ncapacity=3",
			nil,
		},
		{
			"capacity_out_of_range_ignored",
			"supply BAT0\ntype=Battery\nstatus=Discharging\ncapacity=250",
			tele(false, nil, false, nil),
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := ReadSysfsDir(sysfsDir(t, tc.text))
			if !reflect.DeepEqual(got, tc.want) {
				t.Fatalf("got %+v, want %+v", got, tc.want)
			}
		})
	}
}

func TestReadSysfsDirAndPeripheralSkipping(t *testing.T) {
	dir := t.TempDir()
	// Peripheral battery must be skipped.
	mouseDir := filepath.Join(dir, "hid-mouse")
	if err := os.MkdirAll(mouseDir, 0o755); err != nil {
		t.Fatal(err)
	}
	_ = os.WriteFile(filepath.Join(mouseDir, "type"), []byte("Battery\n"), 0o644)
	_ = os.WriteFile(filepath.Join(mouseDir, "scope"), []byte("Device\n"), 0o644)
	_ = os.WriteFile(filepath.Join(mouseDir, "capacity"), []byte("3\n"), 0o644)

	if got := ReadSysfsDir(dir); got != nil {
		t.Fatalf("device-only sysfs dir = %+v, want nil", got)
	}

	// Real symlink + mains/battery supplies (mirrors Linux /sys/class/power_supply).
	backing := t.TempDir()
	acDir := filepath.Join(backing, "AC")
	batDir := filepath.Join(backing, "BAT0")
	_ = os.MkdirAll(acDir, 0o755)
	_ = os.MkdirAll(batDir, 0o755)
	_ = os.WriteFile(filepath.Join(acDir, "type"), []byte("Mains\n"), 0o644)
	_ = os.WriteFile(filepath.Join(acDir, "online"), []byte("0\n"), 0o644)
	_ = os.WriteFile(filepath.Join(batDir, "type"), []byte("Battery\n"), 0o644)
	_ = os.WriteFile(filepath.Join(batDir, "status"), []byte("Discharging\n"), 0o644)
	_ = os.WriteFile(filepath.Join(batDir, "capacity"), []byte("25\n"), 0o644)
	_ = os.WriteFile(filepath.Join(batDir, "time_to_empty_now"), []byte("1800\n"), 0o644)

	_ = os.Symlink(acDir, filepath.Join(dir, "AC"))
	_ = os.Symlink(batDir, filepath.Join(dir, "BAT0"))

	got := ReadSysfsDir(dir)
	want := tele(false, u8(25), false, u32(30))
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("ReadSysfsDir = %+v, want %+v", got, want)
	}
	if got := ReadSysfsDir(filepath.Join(dir, "missing")); got != nil {
		t.Fatalf("missing dir = %+v, want nil", got)
	}
}

func TestRemainingMinsClampedToMax(t *testing.T) {
	hugePMSet := "Now drawing from 'Battery Power'\n -InternalBattery-0 (id=1)\t50%; discharging; 99999999:00 remaining present: true"
	if got := ParsePMSet(hugePMSet); got == nil || got.RemainingMins == nil || *got.RemainingMins != MaxRemainingMins {
		t.Fatalf("pmset huge remaining_mins = %+v, want %d", got, MaxRemainingMins)
	}
	hugeSysfs := "supply BAT0\ntype=Battery\nstatus=Discharging\ncapacity=50\ntime_to_empty_now=18446744073709551615"
	if got := ReadSysfsDir(sysfsDir(t, hugeSysfs)); got == nil || got.RemainingMins == nil || *got.RemainingMins != MaxRemainingMins {
		t.Fatalf("sysfs huge time_to_empty_now = %+v, want %d", got, MaxRemainingMins)
	}
	hugeRate := "supply BAT0\ntype=Battery\nstatus=Discharging\ncapacity=50\nenergy_now=18446744073709551615\npower_now=1"
	if got := ReadSysfsDir(sysfsDir(t, hugeRate)); got == nil || got.RemainingMins == nil || *got.RemainingMins != MaxRemainingMins {
		t.Fatalf("sysfs huge energy/power = %+v, want %d", got, MaxRemainingMins)
	}
}

func TestMovedFromThresholdsAndTransitions(t *testing.T) {
	now := tele(false, u8(50), false, nil)
	if !MovedFrom(now, nil) {
		t.Fatal("nil -> non-nil must move")
	}
	if MovedFrom(nil, nil) {
		t.Fatal("nil -> nil must not move")
	}
	if !MovedFrom(nil, now) {
		t.Fatal("non-nil -> nil must move")
	}
	if MovedFrom(now, tele(false, u8(53), false, u32(9))) {
		t.Fatal("3-point delta must not move")
	}
	if !MovedFrom(now, tele(false, u8(55), false, nil)) {
		t.Fatal("5-point delta must move")
	}
	if !MovedFrom(now, tele(true, u8(50), false, nil)) {
		t.Fatal("AC transition must move")
	}
	if !MovedFrom(now, tele(false, u8(50), true, nil)) {
		t.Fatal("charging transition must move")
	}
	if !MovedFrom(now, tele(false, nil, false, nil)) {
		t.Fatal("battery appear/disappear must move")
	}
	if MovedFrom(tele(true, nil, false, nil), tele(true, nil, false, nil)) {
		t.Fatal("identical AC-only must not move")
	}
}

func TestProbePlatformSelection(t *testing.T) {
	called := false
	got := probePlatform("darwin", "/nonexistent", func() (string, bool) {
		called = true
		return "Now drawing from 'AC Power'", true
	})
	if !called || !reflect.DeepEqual(got, tele(true, nil, false, nil)) {
		t.Fatalf("darwin probe = %+v (called=%v)", got, called)
	}
	if got := probePlatform("plan9", "/nonexistent", nil); got != nil {
		t.Fatalf("unsupported OS probe = %+v, want nil", got)
	}
}
