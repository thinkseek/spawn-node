package device

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"testing"
)

var update = flag.Bool("update", false, "rewrite testdata/android-gui-v1 and its MANIFEST.sha256")

var fixtureDir = filepath.Join("..", "testdata", "android-gui-v1")

// validActions: canonical wire bytes, written by hand, and the value each
// must parse to and marshal from.
var validActions = []struct {
	name string
	wire string
	want DeviceAction
}{
	{"screen_observe", `{"action":"screen_observe"}`, ScreenObserve{}},
	{"click_node", `{"action":"click_node","node_id":"0.3"}`, ClickNode{NodeID: "0.3"}},
	{"click_xy", `{"action":"click_xy","x":800,"y":1100}`, ClickXY{X: 800, Y: 1100}},
	{"click_xy_origin", `{"action":"click_xy","x":0,"y":0}`, ClickXY{}},
	{"click_xy_max", `{"action":"click_xy","x":65535,"y":65535}`, ClickXY{X: MaxCoord, Y: MaxCoord}},
	{"input_text", `{"action":"input_text","node_id":"0.1","text":"alice"}`, InputText{NodeID: "0.1", Text: "alice"}},
	{"input_text_empty_clears", `{"action":"input_text","node_id":"0.1","text":""}`, InputText{NodeID: "0.1"}},
	{"input_text_unescaped_html_and_cjk", `{"action":"input_text","node_id":"0.1","text":"a<b>&\"c\"\n中文"}`, InputText{NodeID: "0.1", Text: "a<b>&\"c\"\n中文"}},
	{"scroll_screen", `{"action":"scroll","direction":"down"}`, Scroll{Direction: DirectionDown}},
	{"scroll_node", `{"action":"scroll","direction":"up","node_id":"0.5"}`, Scroll{Direction: DirectionUp, NodeID: "0.5"}},
	{"scroll_left", `{"action":"scroll","direction":"left"}`, Scroll{Direction: DirectionLeft}},
	{"scroll_right", `{"action":"scroll","direction":"right"}`, Scroll{Direction: DirectionRight}},
	{"global_back", `{"action":"global_action","kind":"back"}`, GlobalAction{Kind: GlobalBack}},
	{"global_home", `{"action":"global_action","kind":"home"}`, GlobalAction{Kind: GlobalHome}},
	{"global_recents", `{"action":"global_action","kind":"recents"}`, GlobalAction{Kind: GlobalRecents}},
	{"launch_app", `{"action":"launch_app","package_name":"com.example.bank"}`, LaunchApp{PackageName: "com.example.bank"}},
}

// rejectActions: inputs that must fail at the parse boundary.
var rejectActions = []struct{ name, wire string }{
	{"not_an_object", `[]`},
	{"empty_object", `{}`},
	{"missing_action", `{"node_id":"0.3"}`},
	{"action_not_string", `{"action":1}`},
	{"action_null", `{"action":null}`},
	{"unknown_action", `{"action":"swipe"}`},
	{"action_case_sensitive", `{"action":"CLICK_NODE","node_id":"0.3"}`},
	{"screen_observe_with_node_id", `{"action":"screen_observe","node_id":"0.3"}`},
	{"click_node_missing_node_id", `{"action":"click_node"}`},
	{"click_node_with_xy", `{"action":"click_node","node_id":"0.3","x":1,"y":2}`},
	{"click_node_empty_id", `{"action":"click_node","node_id":""}`},
	{"click_node_id_with_space", `{"action":"click_node","node_id":"0 3"}`},
	{"click_node_id_not_string", `{"action":"click_node","node_id":3}`},
	{"click_xy_missing_y", `{"action":"click_xy","x":1}`},
	{"click_xy_float", `{"action":"click_xy","x":1.5,"y":2}`},
	{"click_xy_exponent", `{"action":"click_xy","x":1e2,"y":2}`},
	{"click_xy_string_number", `{"action":"click_xy","x":"1","y":2}`},
	{"click_xy_negative", `{"action":"click_xy","x":-1,"y":2}`},
	{"click_xy_over_max", `{"action":"click_xy","x":65536,"y":2}`},
	{"click_xy_with_node_id", `{"action":"click_xy","x":1,"y":2,"node_id":"0.3"}`},
	{"input_text_missing_text", `{"action":"input_text","node_id":"0.1"}`},
	{"input_text_null_text", `{"action":"input_text","node_id":"0.1","text":null}`},
	{"input_text_with_direction", `{"action":"input_text","node_id":"0.1","text":"x","direction":"up"}`},
	{"input_text_with_is_password", `{"action":"input_text","node_id":"0.1","text":"x","is_password":false}`},
	{"input_text_too_long", `{"action":"input_text","node_id":"0.1","text":"` + strings.Repeat("字", MaxTextRunes+1) + `"}`},
	{"scroll_missing_direction", `{"action":"scroll"}`},
	{"scroll_bad_direction", `{"action":"scroll","direction":"diagonal"}`},
	{"scroll_empty_node_id", `{"action":"scroll","direction":"up","node_id":""}`},
	{"scroll_with_kind", `{"action":"scroll","direction":"up","kind":"back"}`},
	{"global_action_bad_kind", `{"action":"global_action","kind":"power"}`},
	{"global_action_with_package", `{"action":"global_action","kind":"home","package_name":"com.example.bank"}`},
	{"launch_app_single_segment", `{"action":"launch_app","package_name":"settings"}`},
	{"launch_app_empty_segment", `{"action":"launch_app","package_name":"com..bank"}`},
	{"launch_app_digit_segment", `{"action":"launch_app","package_name":"com.1bank"}`},
	{"duplicate_field", `{"action":"click_node","node_id":"0.3","node_id":"0.4"}`},
	{"duplicate_discriminator", `{"action":"click_node","action":"launch_app","node_id":"0.3"}`},
	{"trailing_data", `{"action":"screen_observe"} {}`},
}

// uiTreeInput is what a device sends, password plaintext included (the
// Kotlin serializer must never do this; the Go side redacts regardless).
const uiTreeInput = `{"id":"0","class":"android.widget.FrameLayout","package":"com.example.bank","resource_id":"","text":"","description":"","bounds":{"left":0,"top":0,"right":1600,"bottom":2560},"is_password":false,"clickable":false,"editable":false,"scrollable":false,"children":[` +
	`{"id":"0.0","class":"android.widget.TextView","package":"com.example.bank","resource_id":"","text":"Sign in","description":"","bounds":{"left":0,"top":0,"right":1600,"bottom":200},"is_password":false,"clickable":false,"editable":false,"scrollable":false,"children":[]},` +
	`{"id":"0.1","class":"android.widget.EditText","package":"com.example.bank","resource_id":"com.example.bank:id/user","text":"alice","description":"User name","bounds":{"left":0,"top":200,"right":1600,"bottom":400},"is_password":false,"clickable":true,"editable":true,"scrollable":false,"children":[]},` +
	`{"id":"0.2","class":"android.widget.EditText","package":"com.example.bank","resource_id":"com.example.bank:id/password","text":"hunter2","description":"Password","bounds":{"left":0,"top":400,"right":1600,"bottom":600},"is_password":true,"clickable":true,"editable":true,"scrollable":false,"children":[]},` +
	`{"id":"0.3","class":"android.widget.Button","package":"com.example.bank","resource_id":"com.example.bank:id/login","text":"Log in","description":"","bounds":{"left":0,"top":600,"right":1600,"bottom":800},"is_password":false,"clickable":true,"editable":false,"scrollable":false,"children":[]},` +
	`{"id":"0.4","class":"android.widget.Button","package":"com.example.bank","resource_id":"","text":"Delete Account","description":"","bounds":{"left":0,"top":800,"right":1600,"bottom":1000},"is_password":false,"clickable":true,"editable":false,"scrollable":false,"children":[]},` +
	`{"id":"0.5","class":"androidx.recyclerview.widget.RecyclerView","package":"com.example.bank","resource_id":"","text":"","description":"","bounds":{"left":0,"top":1000,"right":1600,"bottom":1600},"is_password":false,"clickable":false,"editable":false,"scrollable":true,"children":[` +
	`{"id":"0.5.0","class":"android.widget.TextView","package":"com.example.bank","resource_id":"","text":"Terms <b> & conditions","description":"","bounds":{"left":0,"top":1000,"right":1600,"bottom":1200},"is_password":false,"clickable":true,"editable":false,"scrollable":false,"children":[]}]},` +
	`{"id":"0.6","class":"android.widget.EditText","package":"com.example.bank","resource_id":"com.example.bank:id/pin","text":"","description":"PIN","bounds":{"left":0,"top":1600,"right":1600,"bottom":1800},"is_password":true,"clickable":true,"editable":true,"scrollable":false,"children":[]},` +
	`{"id":"0.7","class":"android.widget.FrameLayout","package":"com.android.systemui","resource_id":"","text":"Airplane mode","description":"","bounds":{"left":0,"top":1800,"right":1600,"bottom":2000},"is_password":false,"clickable":true,"editable":false,"scrollable":false,"children":[]},` +
	`{"id":"0.8","class":"android.widget.Button","package":"dev.spawn.android","resource_id":"dev.spawn.android:id/approve","text":"Approve","description":"","bounds":{"left":0,"top":2000,"right":1600,"bottom":2200},"is_password":false,"clickable":true,"editable":false,"scrollable":false,"children":[]}]}`

// guardCases: the expected verdict of each, written by hand, against the
// canonical tree. target is ResolveTarget's node id ("" for nil).
var guardCases = []struct {
	name, policy, action, target, verdict string
}{
	{"disabled_denies_observe", "disabled", `{"action":"screen_observe"}`, "", `{"verdict":"deny","reason":"android_gui is disabled"}`},
	{"disabled_denies_input", "disabled", `{"action":"input_text","node_id":"0.1","text":"alice"}`, "0.1", `{"verdict":"deny","reason":"android_gui is disabled"}`},
	{"observe", "baseline", `{"action":"screen_observe"}`, "", `{"verdict":"allow"}`},
	{"global_back", "baseline", `{"action":"global_action","kind":"back"}`, "", `{"verdict":"allow"}`},
	{"scroll_screen", "baseline", `{"action":"scroll","direction":"down"}`, "", `{"verdict":"allow"}`},
	{"scroll_node", "baseline", `{"action":"scroll","direction":"up","node_id":"0.5"}`, "0.5", `{"verdict":"allow"}`},
	{"click_login", "baseline", `{"action":"click_node","node_id":"0.3"}`, "0.3", `{"verdict":"allow"}`},
	{"click_delete_keyword", "baseline", `{"action":"click_node","node_id":"0.4"}`, "0.4", `{"verdict":"require_confirmation","reason":"keyword \"delete\" on node \"0.4\""}`},
	{"click_stale_node", "baseline", `{"action":"click_node","node_id":"9.9"}`, "", `{"verdict":"deny","reason":"node \"9.9\" is not on the current screen"}`},
	{"input_user", "baseline", `{"action":"input_text","node_id":"0.1","text":"alice"}`, "0.1", `{"verdict":"allow"}`},
	{"input_password_denied", "baseline", `{"action":"input_text","node_id":"0.2","text":"hunter2"}`, "0.2", `{"verdict":"deny","reason":"input_text into a password field"}`},
	{"input_empty_pin_denied", "baseline", `{"action":"input_text","node_id":"0.6","text":""}`, "0.6", `{"verdict":"deny","reason":"input_text into a password field"}`},
	{"click_password_field", "baseline", `{"action":"click_node","node_id":"0.2"}`, "0.2", `{"verdict":"allow"}`},
	{"click_xy_nested_text", "baseline", `{"action":"click_xy","x":800,"y":1100}`, "0.5.0", `{"verdict":"allow"}`},
	{"click_xy_delete", "baseline", `{"action":"click_xy","x":800,"y":900}`, "0.4", `{"verdict":"require_confirmation","reason":"keyword \"delete\" on node \"0.4\""}`},
	{"click_xy_root", "baseline", `{"action":"click_xy","x":800,"y":2400}`, "0", `{"verdict":"allow"}`},
	{"click_xy_off_tree", "baseline", `{"action":"click_xy","x":1700,"y":100}`, "", `{"verdict":"require_confirmation","reason":"click_xy (1700,100) hits no known node"}`},
	{"click_systemui", "baseline", `{"action":"click_node","node_id":"0.7"}`, "0.7", `{"verdict":"require_confirmation","reason":"package com.android.systemui needs confirmation"}`},
	{"click_controller_denied", "baseline", `{"action":"click_node","node_id":"0.8"}`, "0.8", `{"verdict":"deny","reason":"package dev.spawn.android is denied"}`},
	{"click_xy_controller_denied", "baseline", `{"action":"click_xy","x":10,"y":2100}`, "0.8", `{"verdict":"deny","reason":"package dev.spawn.android is denied"}`},
	{"launch_settings", "baseline", `{"action":"launch_app","package_name":"com.android.settings"}`, "", `{"verdict":"require_confirmation","reason":"package com.android.settings needs confirmation"}`},
	{"launch_controller_denied", "baseline", `{"action":"launch_app","package_name":"dev.spawn.android"}`, "", `{"verdict":"deny","reason":"package dev.spawn.android is denied"}`},
	{"launch_bank", "baseline", `{"action":"launch_app","package_name":"com.example.bank"}`, "", `{"verdict":"allow"}`},
}

type wireCase struct {
	Name string `json:"name"`
	Wire string `json:"wire"`
}

type guardVector struct {
	Name    string `json:"name"`
	Policy  string `json:"policy"`
	Action  string `json:"action"`
	Target  string `json:"target"`
	Verdict string `json:"verdict"`
}

func indent(t *testing.T, v any) []byte {
	t.Helper()
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(v); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

// materialize returns every vector file (name -> exact bytes), the
// manifest excluded.
func materialize(t *testing.T) map[string][]byte {
	t.Helper()
	var acts struct {
		Valid  []wireCase `json:"valid"`
		Reject []wireCase `json:"reject"`
	}
	for _, c := range validActions {
		acts.Valid = append(acts.Valid, wireCase{c.name, c.wire})
	}
	for _, c := range rejectActions {
		acts.Reject = append(acts.Reject, wireCase{c.name, c.wire})
	}
	var guard struct {
		Tree     string            `json:"tree"`
		Policies map[string]string `json:"policies"`
		Cases    []guardVector     `json:"cases"`
	}
	guard.Tree = "ui_tree.canonical.json"
	guard.Policies = map[string]string{"baseline": "policy.baseline.json", "disabled": "policy.disabled.json"}
	for _, c := range guardCases {
		guard.Cases = append(guard.Cases, guardVector{c.name, c.policy, c.action, c.target, c.verdict})
	}
	root, err := ParseUiTree([]byte(uiTreeInput))
	if err != nil {
		t.Fatal(err)
	}
	canonical, err := SerializeUiTree(root)
	if err != nil {
		t.Fatal(err)
	}
	baseline, err := BaselinePolicy().MarshalJSON()
	if err != nil {
		t.Fatal(err)
	}
	return map[string][]byte{
		"actions.json":           indent(t, acts),
		"guard.json":             indent(t, guard),
		"ui_tree.input.json":     []byte(uiTreeInput + "\n"),
		"ui_tree.canonical.json": append(canonical, '\n'),
		"policy.baseline.json":   append(baseline, '\n'),
		"policy.disabled.json":   []byte(`{"mode":"disabled"}` + "\n"),
	}
}

func manifest(files map[string][]byte) []byte {
	names := make([]string, 0, len(files))
	for n := range files {
		names = append(names, n)
	}
	sort.Strings(names)
	var b bytes.Buffer
	for _, n := range names {
		fmt.Fprintf(&b, "%x  %s\n", sha256.Sum256(files[n]), n)
	}
	return b.Bytes()
}

// TestGoldenVectors: testdata/android-gui-v1 holds exactly the vector files
// and a sorted MANIFEST.sha256, byte for byte.
func TestGoldenVectors(t *testing.T) {
	want := materialize(t)
	want["MANIFEST.sha256"] = manifest(want)
	if *update {
		if err := os.MkdirAll(fixtureDir, 0o755); err != nil {
			t.Fatal(err)
		}
		for n, b := range want {
			if err := os.WriteFile(filepath.Join(fixtureDir, n), b, 0o644); err != nil {
				t.Fatal(err)
			}
		}
	}
	entries, err := os.ReadDir(fixtureDir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != len(want) {
		t.Errorf("%s has %d files, want %d", fixtureDir, len(entries), len(want))
	}
	for n, b := range want {
		got, err := os.ReadFile(filepath.Join(fixtureDir, n))
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(got, b) {
			t.Errorf("%s differs from the vectors (run go test ./device -update and review the diff)", n)
		}
	}
	t.Logf("%d golden files + MANIFEST.sha256 verified", len(want)-1)
}

func TestValidActionsRoundTrip(t *testing.T) {
	for _, c := range validActions {
		got, err := ParseDeviceAction([]byte(c.wire))
		if err != nil {
			t.Errorf("%s: %v", c.name, err)
			continue
		}
		if !reflect.DeepEqual(got, c.want) {
			t.Errorf("%s: parsed %#v, want %#v", c.name, got, c.want)
		}
		out, err := c.want.MarshalJSON()
		if err != nil {
			t.Errorf("%s: marshal: %v", c.name, err)
			continue
		}
		if string(out) != c.wire {
			t.Errorf("%s: marshal\n got %s\nwant %s", c.name, out, c.wire)
		}
	}
}

func TestRejectActions(t *testing.T) {
	for _, c := range rejectActions {
		a, err := ParseDeviceAction([]byte(c.wire))
		if !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: got %#v, %v; want ErrInvalid", c.name, a, err)
		}
	}
	big := []byte(`{"action":"screen_observe","pad":"` + strings.Repeat("x", MaxActionBytes) + `"}`)
	if _, err := ParseDeviceAction(big); !errors.Is(err, ErrInvalid) {
		t.Errorf("oversized action: %v", err)
	}
}

func TestMarshalRefusesIllegalAction(t *testing.T) {
	for _, a := range []DeviceAction{
		ClickNode{}, ClickXY{X: -1}, ClickXY{Y: MaxCoord + 1}, InputText{Text: "x"},
		InputText{NodeID: "0", Text: "\xff"}, Scroll{}, Scroll{Direction: "diagonal"},
		Scroll{Direction: DirectionUp, NodeID: "a b"}, GlobalAction{Kind: "power"}, LaunchApp{PackageName: "x"},
	} {
		if b, err := json.Marshal(a); err == nil {
			t.Errorf("marshalled illegal %#v as %s", a, b)
		}
	}
}

func TestUiTreeRedaction(t *testing.T) {
	root, err := ParseUiTree([]byte(uiTreeInput))
	if err != nil {
		t.Fatal(err)
	}
	if got := findNode(&root, "0.2").Text; got != Redacted {
		t.Errorf("parsed password text %q, want %q", got, Redacted)
	}
	if got := findNode(&root, "0.6").Text; got != Redacted {
		t.Errorf("parsed empty PIN text %q, want %q", got, Redacted)
	}
	out, err := SerializeUiTree(root)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(out, []byte("hunter2")) {
		t.Errorf("serialized tree leaks the password: %s", out)
	}
	if n := bytes.Count(out, []byte(`"text":"[REDACTED]"`)); n != 2 {
		t.Errorf("%d redacted texts, want 2", n)
	}
	if !bytes.Contains(out, []byte(`"Terms <b> & conditions"`)) {
		t.Errorf("serialized tree escapes HTML: %s", out)
	}
	again, err := ParseUiTree(out)
	if err != nil {
		t.Fatal(err)
	}
	if out2, _ := SerializeUiTree(again); !bytes.Equal(out, out2) {
		t.Error("canonical tree is not a fixed point of parse+serialize")
	}

	// A node built in memory with plaintext still never marshals it, at
	// any depth or inside another struct.
	mem := UiNode{ID: "r", Children: []UiNode{{ID: "p", IsPassword: true, Text: "hunter2"}}}
	for _, v := range []any{mem, &mem, struct{ Tree UiNode }{mem}, []UiNode{mem}} {
		b, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		if bytes.Contains(b, []byte("hunter2")) || !bytes.Contains(b, []byte(Redacted)) {
			t.Errorf("in-memory password not redacted: %s", b)
		}
	}
}

func TestParseUiTreeRejects(t *testing.T) {
	leaf := func(id, extra string) string {
		return `{"id":"` + id + `","class":"","package":"p.q","resource_id":"","text":"","description":"","bounds":{"left":0,"top":0,"right":1,"bottom":1},"is_password":false,"clickable":false,"editable":false,"scrollable":false,"children":[]` + extra + `}`
	}
	// nested(n) is a chain of n nodes, built linearly.
	nested := func(n int) string {
		var open, close strings.Builder
		for i := 0; i < n-1; i++ {
			open.WriteString(strings.TrimSuffix(leaf(fmt.Sprintf("d%d", i), ""), "]}"))
			close.WriteString("]}")
		}
		return open.String() + leaf("leaf", "") + close.String()
	}
	if _, err := ParseUiTree([]byte(nested(MaxTreeDepth))); err != nil {
		t.Fatalf("tree of depth %d: %v", MaxTreeDepth, err)
	}
	cases := map[string]string{
		"missing_is_password": strings.Replace(leaf("a", ""), `"is_password":false,`, "", 1),
		"unknown_key":         leaf("a", `,"hint":"x"`),
		"null_children":       strings.Replace(leaf("a", ""), `"children":[]`, `"children":null`, 1),
		"duplicate_key":       leaf("a", `,"id":"b"`),
		"bad_id":              leaf("a b", ""),
		"duplicate_ids":       strings.Replace(leaf("a", ""), `"children":[]`, `"children":[`+leaf("a", "")+`]`, 1),
		"inverted_bounds":     strings.Replace(leaf("a", ""), `"right":1`, `"right":-1`, 1),
		"bounds_extra_key":    strings.Replace(leaf("a", ""), `"bottom":1}`, `"bottom":1,"z":0}`, 1),
		"string_bool":         strings.Replace(leaf("a", ""), `"is_password":false`, `"is_password":"false"`, 1),
		"too_deep":            nested(MaxTreeDepth + 1),
		"very_deep_linear":    nested(4000), // ~1 MB; refused before any quadratic rescan
		"trailing":            leaf("a", "") + " {}",
	}
	for name, in := range cases {
		if _, err := ParseUiTree([]byte(in)); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: %v, want ErrInvalid", name, err)
		}
	}
}

func TestGuardVectors(t *testing.T) {
	root, err := ParseUiTree([]byte(uiTreeInput))
	if err != nil {
		t.Fatal(err)
	}
	policies := map[string]Policy{"baseline": BaselinePolicy(), "disabled": PolicyDisabled{}}
	for _, c := range guardCases {
		a, err := ParseDeviceAction([]byte(c.action))
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		target := ResolveTarget(&root, a)
		gotTarget := ""
		if target != nil {
			gotTarget = target.ID
		}
		if gotTarget != c.target {
			t.Errorf("%s: target %q, want %q", c.name, gotTarget, c.target)
		}
		v := EvaluateAction(policies[c.policy], a, target)
		b, err := v.MarshalJSON()
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		if string(b) != c.verdict {
			t.Errorf("%s:\n got %s\nwant %s", c.name, b, c.verdict)
		}
		back, err := ParseGuardVerdict([]byte(c.verdict))
		if err != nil || back != v {
			t.Errorf("%s: verdict round trip %#v, %v", c.name, back, err)
		}
	}
}

func TestGuardSafeDefaults(t *testing.T) {
	disabled := Deny{Reason: "android_gui is disabled"}
	for _, p := range []Policy{nil, PolicyDisabled{}, &PolicyEnabled{}} {
		if v := EvaluateAction(p, ScreenObserve{}, nil); v != disabled {
			t.Errorf("policy %#v: %#v, want %#v", p, v, disabled)
		}
	}
	bad := Deny{Reason: "invalid action"}
	for _, a := range []DeviceAction{nil, &ClickNode{NodeID: "0"}, ClickXY{X: -5}} {
		if v := EvaluateAction(BaselinePolicy(), a, &UiNode{ID: "0"}); v != bad {
			t.Errorf("action %#v: %#v, want %#v", a, v, bad)
		}
	}
	// A password node built in memory never matches a keyword through its
	// plaintext, and a mismatched target is refused.
	pw := &UiNode{ID: "p", Package: "a.b", IsPassword: true, Text: "delete"}
	if v := EvaluateAction(BaselinePolicy(), ClickNode{NodeID: "p"}, pw); v != (Allow{}) {
		t.Errorf("password plaintext reached the keyword match: %#v", v)
	}
	if v := EvaluateAction(BaselinePolicy(), ClickNode{NodeID: "q"}, pw); v != (Deny{Reason: `target node "p" does not match node_id "q"`}) {
		t.Errorf("mismatched target: %#v", v)
	}
}

func TestVerdictWire(t *testing.T) {
	for _, in := range []string{
		`{"verdict":"allow","reason":"x"}`, `{"verdict":"deny"}`, `{"verdict":"deny","reason":""}`,
		`{"verdict":"require_confirmation"}`, `{"verdict":"maybe","reason":"x"}`, `{"reason":"x"}`,
		`{"verdict":"deny","reason":"` + strings.Repeat("x", MaxReasonBytes+1) + `"}`,
	} {
		if v, err := ParseGuardVerdict([]byte(in)); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: %#v, %v", in, v, err)
		}
	}
	for _, v := range []GuardVerdict{Deny{}, RequireConfirmation{}} {
		if b, err := json.Marshal(v); err == nil {
			t.Errorf("marshalled reasonless %#v as %s", v, b)
		}
	}
}

func TestPolicyWire(t *testing.T) {
	b, err := os.ReadFile(filepath.Join(fixtureDir, "policy.baseline.json"))
	if err != nil {
		t.Fatal(err)
	}
	p, err := ParsePolicy(bytes.TrimSpace(b))
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(p, BaselinePolicy()) {
		t.Errorf("policy.baseline.json parses to %#v", p)
	}
	if p, err := ParsePolicy([]byte(`{"mode":"disabled"}`)); err != nil || p != (PolicyDisabled{}) {
		t.Errorf("disabled: %#v, %v", p, err)
	}
	empty, err := json.Marshal(PolicyEnabled{})
	if err != nil || string(empty) != `{"mode":"enabled","deny_packages":[],"confirm_packages":[],"confirm_keywords":[]}` {
		t.Errorf("empty enabled policy: %s, %v", empty, err)
	}
	for _, in := range []string{
		`{"mode":"disabled","deny_packages":[]}`,
		`{"mode":"enabled","deny_packages":[],"confirm_packages":[]}`,
		`{"mode":"enabled","deny_packages":["x"],"confirm_packages":[],"confirm_keywords":[]}`,
		`{"mode":"enabled","deny_packages":[],"confirm_packages":[],"confirm_keywords":["Delete"]}`,
		`{"mode":"enabled","deny_packages":[],"confirm_packages":[],"confirm_keywords":[""]}`,
		`{"mode":"off"}`, `{}`,
	} {
		if p, err := ParsePolicy([]byte(in)); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: %#v, %v", in, p, err)
		}
	}
}

func TestResolveTargetTopmostSibling(t *testing.T) {
	box := Bounds{0, 0, 100, 100}
	tree := UiNode{ID: "r", Bounds: box, Children: []UiNode{{ID: "under", Bounds: box}, {ID: "over", Bounds: box}}}
	if got := ResolveTarget(&tree, ClickXY{X: 50, Y: 50}); got == nil || got.ID != "over" {
		t.Errorf("hit %#v, want the later sibling", got)
	}
	if got := ResolveTarget(&tree, ClickXY{X: 100, Y: 50}); got != nil {
		t.Errorf("right edge is exclusive, hit %#v", got)
	}
	if got := ResolveTarget(nil, ClickNode{NodeID: "r"}); got != nil {
		t.Errorf("nil tree resolved %#v", got)
	}
}

func TestHasCapability(t *testing.T) {
	if !HasCapability([]string{"linux", "android_gui"}) || HasCapability([]string{"linux", "android"}) || HasCapability(nil) {
		t.Error("HasCapability")
	}
}

// FuzzParseDeviceAction: whatever parses marshals back to bytes that parse
// to the same action.
func FuzzParseDeviceAction(f *testing.F) {
	for _, c := range validActions {
		f.Add([]byte(c.wire))
	}
	for _, c := range rejectActions {
		f.Add([]byte(c.wire))
	}
	f.Fuzz(func(t *testing.T, b []byte) {
		a, err := ParseDeviceAction(b)
		if err != nil {
			return
		}
		out, err := a.MarshalJSON()
		if err != nil {
			t.Fatalf("parsed %#v but cannot marshal it: %v", a, err)
		}
		again, err := ParseDeviceAction(out)
		if err != nil || !reflect.DeepEqual(a, again) {
			t.Fatalf("%s -> %#v -> %s -> %#v, %v", b, a, out, again, err)
		}
	})
}
