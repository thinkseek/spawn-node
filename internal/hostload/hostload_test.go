package hostload

import (
	"errors"
	"os/exec"
	"runtime"
	"testing"

	"github.com/thinkseek/spawn-node/proto"
)

func TestParseLoadavg(t *testing.T) {
	cases := []struct {
		name string
		in   string
		want int64
	}{
		{"linux proc loadavg", "1.85 1.72 1.60 1/234 5678\n", 1850},
		{"bsd darwin braces", "{ 1.85 1.72 1.60 }\n", 1850},
		{"zero", "0.00 0.00 0.00 0/1 1\n", 0},
		{"integer only", "3 2.50 1.25\n", 3000},
		{"one decimal", "1.5 1.0 0.5\n", 1500},
		{"three decimals", "1.234 0.00 0.00\n", 1234},
		{"round up fourth decimal", "1.2345\n", 1235},
		{"round down fourth decimal", "1.2344\n", 1234},
		{"round carry across decimal", "1.9999\n", 2000},
		{"exact max wire size", "9007199254740.991", proto.MaxWireSize},
		{"fraction pushes over max wire size", "9007199254740.992", proto.MaxWireSize},
		{"integer just over max wire size", "9007199254741.000", proto.MaxWireSize},
		{"huge integer capped", "99999999999999999999999.99", proto.MaxWireSize},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := ParseLoadavg([]byte(tc.in))
			if err != nil {
				t.Fatalf("ParseLoadavg(%q) error: %v", tc.in, err)
			}
			if got != tc.want {
				t.Fatalf("ParseLoadavg(%q) = %d, want %d", tc.in, got, tc.want)
			}
		})
	}

	invalid := []struct {
		name string
		in   string
	}{
		{"empty", ""},
		{"whitespace only", "   \n\t "},
		{"empty braces", "{   }"},
		{"negative", "-1.00 0.00 0.00"},
		{"negative in braces", "{ -0.50 0.10 0.05 }"},
		{"plus sign", "+1.00"},
		{"leading dot", ".50"},
		{"trailing dot", "1."},
		{"multiple dots", "1.2.3"},
		{"exponent", "1e2"},
		{"non-digit", "abc"},
		{"trailing garbage in fraction", "1.25x"},
		{"trailing garbage after huge integer", "99999999999999999999999abc"},
		{"attached closing brace", "{1.85}"},
	}
	for _, tc := range invalid {
		t.Run("reject "+tc.name, func(t *testing.T) {
			if got, err := ParseLoadavg([]byte(tc.in)); err == nil {
				t.Fatalf("ParseLoadavg(%q) = %d, want error", tc.in, got)
			}
		})
	}
}

func TestReadMilli(t *testing.T) {
	got, err := ReadMilli()
	switch runtime.GOOS {
	case "linux", "darwin":
		if err != nil {
			t.Fatalf("ReadMilli on %s: %v", runtime.GOOS, err)
		}
		if got < 0 || got > proto.MaxWireSize {
			t.Fatalf("ReadMilli = %d out of bounds", got)
		}
		if runtime.GOOS == "darwin" {
			out, cmdErr := exec.Command("sysctl", "-n", "vm.loadavg").Output()
			if cmdErr != nil {
				t.Fatalf("sysctl -n vm.loadavg: %v", cmdErr)
			}
			cliVal, parseErr := ParseLoadavg(out)
			if parseErr != nil {
				t.Fatalf("ParseLoadavg(%q): %v", out, parseErr)
			}
			diff := got - cliVal
			if diff < 0 {
				diff = -diff
			}
			if diff > 2000 {
				t.Fatalf("ReadMilli = %d differs too far from sysctl -n vm.loadavg (%q -> %d)", got, out, cliVal)
			}
		}
	default:
		if !errors.Is(err, ErrUnsupported) {
			t.Fatalf("ReadMilli on %s: %v, want ErrUnsupported", runtime.GOOS, err)
		}
	}
}
