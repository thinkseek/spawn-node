package proto

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestBridgeAttachModeContract(t *testing.T) {
	cases := []struct {
		in      string
		want    string
		wantErr bool
		inter   bool
	}{
		{in: "", want: BridgeAttachModeObserve, inter: false},
		{in: BridgeAttachModeObserve, want: BridgeAttachModeObserve, inter: false},
		{in: BridgeAttachModeInteractive, want: BridgeAttachModeInteractive, inter: true},
		{in: "INTERACTIVE", wantErr: true},
		{in: "interactive ", wantErr: true},
		{in: "rw", wantErr: true},
		{in: "readwrite", wantErr: true},
	}
	for _, tc := range cases {
		got, err := NormalizeBridgeAttachMode(tc.in)
		if (err != nil) != tc.wantErr {
			t.Fatalf("NormalizeBridgeAttachMode(%q) = (%q, %v), wantErr=%v", tc.in, got, err, tc.wantErr)
		}
		if tc.wantErr {
			if !strings.Contains(err.Error(), "invalid") {
				t.Fatalf("error for %q should explain invalid mode: %v", tc.in, err)
			}
			continue
		}
		if got != tc.want {
			t.Fatalf("NormalizeBridgeAttachMode(%q) = %q, want %q", tc.in, got, tc.want)
		}
		if IsInteractiveAttachMode(tc.in) != tc.inter {
			t.Fatalf("IsInteractiveAttachMode(%q) = %v, want %v", tc.in, !tc.inter, tc.inter)
		}
	}
}

func TestBridgeFrameModeJSONBackwardCompatible(t *testing.T) {
	// Old gateway frames without mode must unmarshal with empty Mode and
	// normalize to observe.
	var old BridgeFrame
	if err := json.Unmarshal([]byte(`{"kind":"attach_open","stream_id":"s1","local":"tmux-p0","scope":"all","cols":80,"rows":24}`), &old); err != nil {
		t.Fatal(err)
	}
	if old.Mode != "" {
		t.Fatalf("legacy frame Mode = %q, want empty", old.Mode)
	}
	mode, err := NormalizeBridgeAttachMode(old.Mode)
	if err != nil || mode != BridgeAttachModeObserve {
		t.Fatalf("legacy mode normalize = (%q, %v)", mode, err)
	}

	// Interactive frames serialize the optional field.
	raw, err := json.Marshal(BridgeFrame{Kind: "attach_open", StreamID: "s2", Mode: BridgeAttachModeInteractive})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(raw), `"mode":"interactive"`) {
		t.Fatalf("interactive frame missing mode: %s", raw)
	}
	var got BridgeFrame
	if err := json.Unmarshal(raw, &got); err != nil {
		t.Fatal(err)
	}
	if got.Mode != BridgeAttachModeInteractive {
		t.Fatalf("roundtrip Mode = %q", got.Mode)
	}

	// Empty mode must be omitted on the wire (omitempty) so old readers are
	// unaffected.
	obsRaw, err := json.Marshal(BridgeFrame{Kind: "attach_open", StreamID: "s3", Mode: BridgeAttachModeObserve})
	if err != nil {
		t.Fatal(err)
	}
	// Explicit "observe" is carried (it is a valid new value); only the
	// zero value is omitted.
	if !strings.Contains(string(obsRaw), `"mode":"observe"`) {
		t.Fatalf("observe frame should carry explicit mode: %s", obsRaw)
	}
	emptyRaw, err := json.Marshal(BridgeFrame{Kind: "attach_open", StreamID: "s4"})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(emptyRaw), `"mode"`) {
		t.Fatalf("empty mode must be omitted: %s", emptyRaw)
	}
}

func TestBridgeResizePayloadCodec(t *testing.T) {
	p := EncodeBridgeResizePayload(120, 40)
	if len(p) != 4 {
		t.Fatalf("resize payload len = %d, want 4", len(p))
	}
	cols, rows, ok := DecodeBridgeResizePayload(p[:])
	if !ok || cols != 120 || rows != 40 {
		t.Fatalf("resize roundtrip = (%d, %d, %v)", cols, rows, ok)
	}
	// Little-endian wire order: cols first.
	if p[0] != 0x78 || p[1] != 0x00 || p[2] != 0x28 || p[3] != 0x00 {
		t.Fatalf("unexpected u16le bytes: % x", p)
	}
	for _, bad := range [][]byte{nil, {}, {1}, {1, 2, 3}, {1, 2, 3, 4, 5}} {
		if _, _, ok := DecodeBridgeResizePayload(bad); ok {
			t.Fatalf("DecodeBridgeResizePayload(% x) unexpectedly ok", bad)
		}
	}
}

func TestBridgeResizeSizeBounds(t *testing.T) {
	valid := []struct{ c, r uint16 }{
		{2, 2}, {80, 24}, {500, 200}, {500, 2}, {2, 200},
	}
	for _, v := range valid {
		if !ValidBridgeResizeSize(v.c, v.r) {
			t.Fatalf("ValidBridgeResizeSize(%d,%d) = false, want true", v.c, v.r)
		}
	}
	invalid := []struct{ c, r uint16 }{
		{0, 24}, {1, 24}, {501, 24}, {1000, 24}, {80, 0}, {80, 1}, {80, 201}, {80, 1000},
	}
	for _, v := range invalid {
		if ValidBridgeResizeSize(v.c, v.r) {
			t.Fatalf("ValidBridgeResizeSize(%d,%d) = true, want false", v.c, v.r)
		}
	}
}

// TestBridgeBinaryFrameCarriesResizeAndData proves the shared binary codec
// transports both the byte stream and the 4-byte resize frame unchanged.
func TestBridgeBinaryFrameBidirectionalModeWire(t *testing.T) {
	// Data frame roundtrip through the shared codec.
	dataRaw, err := EncodeBridgeBinaryFrame("sid-1", WireData, []byte("\x1b[?25hhello"))
	if err != nil {
		t.Fatal(err)
	}
	sid, wt, pl, err := DecodeBridgeBinaryFrame(dataRaw)
	if err != nil || sid != "sid-1" || wt != WireData || string(pl) != "\x1b[?25hhello" {
		t.Fatalf("data binary roundtrip = (%q,%d,%q,%v)", sid, wt, pl, err)
	}

	// Resize frame: WireResize with the u16le geometry payload.
	resize := EncodeBridgeResizePayload(200, 50)
	resRaw, err := EncodeBridgeBinaryFrame("sid-1", WireResize, resize[:])
	if err != nil {
		t.Fatal(err)
	}
	sid, wt, pl, err = DecodeBridgeBinaryFrame(resRaw)
	if err != nil || sid != "sid-1" || wt != WireResize {
		t.Fatalf("resize binary decode = (%q,%d,%v)", sid, wt, err)
	}
	cols, rows, ok := DecodeBridgeResizePayload(pl)
	if !ok || cols != 200 || rows != 50 {
		t.Fatalf("resize payload = (%d,%d,%v)", cols, rows, ok)
	}

	// Close frame stays a zero-payload WireClose.
	closeRaw, err := EncodeBridgeBinaryFrame("sid-1", WireClose, nil)
	if err != nil {
		t.Fatal(err)
	}
	sid, wt, pl, err = DecodeBridgeBinaryFrame(closeRaw)
	if err != nil || sid != "sid-1" || wt != WireClose || len(pl) != 0 {
		t.Fatalf("close binary decode = (%q,%d,%x,%v)", sid, wt, pl, err)
	}
}
