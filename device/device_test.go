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
	"time"
	"unicode/utf8"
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
	// Canonical strings: U+2028, U+2029 and U+007F raw; \b \f short; other C0 as \u00xx.
	{"input_text_line_separators_raw", "{\"action\":\"input_text\",\"node_id\":\"0.1\",\"text\":\"a\u2028b\u2029c\\b\\f\\u0001\x7f\U0001F600\"}", InputText{NodeID: "0.1", Text: "a\u2028b\u2029c\b\f\x01\x7f\U0001F600"}},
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
	{"lone_high_surrogate", `{"action":"input_text","node_id":"0.1","text":"\ud800"}`},
	{"lone_low_surrogate", `{"action":"input_text","node_id":"0.1","text":"\udc00"}`},
	{"high_surrogate_then_ascii", `{"action":"input_text","node_id":"0.1","text":"\ud800\u0041"}`},
	{"high_surrogate_at_end", `{"action":"input_text","node_id":"0.1","text":"x\ud83d"}`},
	{"surrogate_in_key", `{"action":"screen_observe","\udc00":1}`},
	{"negative_zero", `{"action":"click_xy","x":-0,"y":0}`},
}

// invalidUTF8Action is an action whose text holds a raw 0xFF byte; it is the
// golden file action.invalid_utf8.bin, which must be refused.
const invalidUTF8Action = "{\"action\":\"input_text\",\"node_id\":\"0.1\",\"text\":\"a\xffb\"}"

// uiTreeInput is what a device sends, password plaintext included (the
// Kotlin serializer must never do this; the Go side redacts regardless).
var uiTreeInput = `{"id":"0","class":"android.widget.FrameLayout","package":"com.example.bank","resource_id":"","text":"","description":"","bounds":{"left":0,"top":0,"right":1600,"bottom":2560},"is_password":false,"clickable":false,"editable":false,"scrollable":false,"children":[` +
	`{"id":"0.0","class":"android.widget.TextView","package":"com.example.bank","resource_id":"","text":"Sign in","description":"","bounds":{"left":0,"top":0,"right":1600,"bottom":200},"is_password":false,"clickable":false,"editable":false,"scrollable":false,"children":[]},` +
	`{"id":"0.1","class":"android.widget.EditText","package":"com.example.bank","resource_id":"com.example.bank:id/user","text":"alice","description":"User name","bounds":{"left":0,"top":200,"right":1600,"bottom":400},"is_password":false,"clickable":true,"editable":true,"scrollable":false,"children":[]},` +
	`{"id":"0.2","class":"android.widget.EditText","package":"com.example.bank","resource_id":"com.example.bank:id/password","text":"hunter2","description":"Password","bounds":{"left":0,"top":400,"right":1600,"bottom":600},"is_password":true,"clickable":true,"editable":true,"scrollable":false,"children":[]},` +
	`{"id":"0.3","class":"android.widget.Button","package":"com.example.bank","resource_id":"com.example.bank:id/login","text":"Log in","description":"","bounds":{"left":0,"top":600,"right":1600,"bottom":800},"is_password":false,"clickable":true,"editable":false,"scrollable":false,"children":[]},` +
	`{"id":"0.4","class":"android.widget.Button","package":"com.example.bank","resource_id":"","text":"Delete Account","description":"","bounds":{"left":0,"top":800,"right":1600,"bottom":1000},"is_password":false,"clickable":true,"editable":false,"scrollable":false,"children":[]},` +
	`{"id":"0.5","class":"androidx.recyclerview.widget.RecyclerView","package":"com.example.bank","resource_id":"","text":"","description":"","bounds":{"left":0,"top":1000,"right":1600,"bottom":1600},"is_password":false,"clickable":false,"editable":false,"scrollable":true,"children":[` +
	`{"id":"0.5.0","class":"android.widget.TextView","package":"com.example.bank","resource_id":"","text":"Terms <b> & conditions\u2028\u2029\b\f\u0001\u007f\ud83d\ude00","description":"","bounds":{"left":0,"top":1000,"right":1600,"bottom":1200},"is_password":false,"clickable":true,"editable":false,"scrollable":false,"children":[]}]},` +
	`{"id":"0.6","class":"android.widget.EditText","package":"com.example.bank","resource_id":"com.example.bank:id/pin","text":"","description":"PIN","bounds":{"left":0,"top":1600,"right":1600,"bottom":1800},"is_password":true,"clickable":true,"editable":true,"scrollable":false,"children":[]},` +
	`{"id":"0.7","class":"android.widget.FrameLayout","package":"com.android.systemui","resource_id":"","text":"Airplane mode","description":"","bounds":{"left":0,"top":1800,"right":1600,"bottom":2000},"is_password":false,"clickable":true,"editable":false,"scrollable":false,"children":[]},` +
	`{"id":"0.8","class":"android.widget.Button","package":"dev.spawn.android","resource_id":"dev.spawn.android:id/approve","text":"Approve","description":"","bounds":{"left":0,"top":2000,"right":1600,"bottom":2200},"is_password":false,"clickable":true,"editable":false,"scrollable":false,"children":[]},` +
	`{"id":"0.9","class":"android.widget.LinearLayout","package":"com.example.bank","resource_id":"com.example.bank:id/row_account","text":"","description":"","bounds":{"left":0,"top":2200,"right":1600,"bottom":2400},"is_password":false,"clickable":true,"editable":false,"scrollable":false,"children":[` +
	`{"id":"0.9.0","class":"android.widget.TextView","package":"com.example.bank","resource_id":"","text":"Delete Account","description":"","bounds":{"left":100,"top":2250,"right":800,"bottom":2350},"is_password":false,"clickable":false,"editable":false,"scrollable":false,"children":[]},` +
	`{"id":"0.9.1","class":"android.widget.ImageView","package":"com.example.bank","resource_id":"","text":"","description":"","bounds":{"left":1400,"top":2250,"right":1500,"bottom":2350},"is_password":false,"clickable":false,"editable":false,"scrollable":false,"children":[]}]},` +
	`{"id":"0.10","class":"android.widget.Button","package":"","resource_id":"","text":"OK","description":"","bounds":{"left":0,"top":2400,"right":400,"bottom":2480},"is_password":false,"clickable":true,"editable":false,"scrollable":false,"children":[]},` +
	`{"id":"0.11","class":"android.widget.TextView","package":"com.example.bank","resource_id":"","text":"` + longText + `","description":"","bounds":{"left":400,"top":2400,"right":800,"bottom":2480},"is_password":false,"clickable":true,"editable":false,"scrollable":false,"children":[]},` +
	`{"id":"0.12","class":"android.widget.Button","package":"com.example.bank","resource_id":"","text":"ΣΤΑΣΗ","description":"","bounds":{"left":0,"top":2480,"right":400,"bottom":2560},"is_password":false,"clickable":true,"editable":false,"scrollable":false,"children":[]},` +
	`{"id":"0.13","class":"android.widget.FrameLayout","package":"dev.spawn.android","resource_id":"","text":"","description":"","bounds":{"left":800,"top":2400,"right":1200,"bottom":2560},"is_password":false,"clickable":false,"editable":false,"scrollable":false,"children":[` +
	`{"id":"0.13.0","class":"android.widget.Button","package":"com.example.bank","resource_id":"","text":"Continue","description":"","bounds":{"left":800,"top":2400,"right":1200,"bottom":2560},"is_password":false,"clickable":true,"editable":false,"scrollable":false,"children":[]}]}]}`

// longKeyword is a 504-byte keyword; a reason quoting it passes
// MaxReasonBytes and is cut on a character boundary.
var longKeyword = strings.Repeat("确认删除", 42)

var longText = strings.Repeat("确认删除", 45) + "!"

// guardCases: the expected verdict of each, written by hand, against the
// named tree (testTrees). receiver is the node rule 7 picks ("" for none).
var guardCases = []struct {
	name, tree, policy, action, receiver, verdict string
}{
	{"disabled_denies_observe", "main", "disabled", `{"action":"screen_observe"}`, "", `{"verdict":"deny","reason":"android_gui is disabled"}`},
	{"disabled_denies_input", "main", "disabled", `{"action":"input_text","node_id":"0.1","text":"alice"}`, "0.1", `{"verdict":"deny","reason":"android_gui is disabled"}`},
	{"observe", "main", "baseline", `{"action":"screen_observe"}`, "", `{"verdict":"allow"}`},
	{"global_back", "main", "baseline", `{"action":"global_action","kind":"back"}`, "", `{"verdict":"allow"}`},
	{"scroll_screen", "main", "baseline", `{"action":"scroll","direction":"down"}`, "", `{"verdict":"allow"}`},
	{"scroll_node", "main", "baseline", `{"action":"scroll","direction":"up","node_id":"0.5"}`, "0.5", `{"verdict":"allow"}`},
	{"scroll_ignores_keywords", "main", "baseline", `{"action":"scroll","direction":"up","node_id":"0.9"}`, "0.9", `{"verdict":"allow"}`},
	{"click_login", "main", "baseline", `{"action":"click_node","node_id":"0.3"}`, "0.3", `{"verdict":"allow"}`},
	{"click_delete_keyword", "main", "baseline", `{"action":"click_node","node_id":"0.4"}`, "0.4", `{"verdict":"require_confirmation","reason":"keyword \"delete\" on node \"0.4\""}`},
	{"click_stale_node", "main", "baseline", `{"action":"click_node","node_id":"9.9"}`, "", `{"verdict":"deny","reason":"node \"9.9\" is not on the current screen"}`},
	{"input_user", "main", "baseline", `{"action":"input_text","node_id":"0.1","text":"alice"}`, "0.1", `{"verdict":"allow"}`},
	{"input_password_denied", "main", "baseline", `{"action":"input_text","node_id":"0.2","text":"hunter2"}`, "0.2", `{"verdict":"deny","reason":"input_text into a password field"}`},
	{"input_empty_pin_denied", "main", "baseline", `{"action":"input_text","node_id":"0.6","text":""}`, "0.6", `{"verdict":"deny","reason":"input_text into a password field"}`},
	{"click_password_field", "main", "baseline", `{"action":"click_node","node_id":"0.2"}`, "0.2", `{"verdict":"allow"}`},
	{"click_xy_nested_text", "main", "baseline", `{"action":"click_xy","x":800,"y":1100}`, "0.5.0", `{"verdict":"allow"}`},
	{"click_xy_delete", "main", "baseline", `{"action":"click_xy","x":800,"y":900}`, "0.4", `{"verdict":"require_confirmation","reason":"keyword \"delete\" on node \"0.4\""}`},
	{"click_xy_root_scans_whole_screen", "main", "baseline", `{"action":"click_xy","x":1500,"y":2500}`, "0", `{"verdict":"deny","reason":"package dev.spawn.android is the Spawn controller"}`},
	{"click_xy_off_tree", "main", "baseline", `{"action":"click_xy","x":1700,"y":100}`, "", `{"verdict":"require_confirmation","reason":"click_xy (1700,100) hits no known node"}`},
	{"click_systemui", "main", "baseline", `{"action":"click_node","node_id":"0.7"}`, "0.7", `{"verdict":"require_confirmation","reason":"package com.android.systemui needs confirmation"}`},
	{"click_controller_denied", "main", "baseline", `{"action":"click_node","node_id":"0.8"}`, "0.8", `{"verdict":"deny","reason":"package dev.spawn.android is the Spawn controller"}`},
	{"click_xy_controller_denied", "main", "baseline", `{"action":"click_xy","x":10,"y":2100}`, "0.8", `{"verdict":"deny","reason":"package dev.spawn.android is the Spawn controller"}`},
	{"launch_settings", "main", "baseline", `{"action":"launch_app","package_name":"com.android.settings"}`, "", `{"verdict":"require_confirmation","reason":"package com.android.settings needs confirmation"}`},
	{"launch_controller_denied", "main", "baseline", `{"action":"launch_app","package_name":"dev.spawn.android"}`, "", `{"verdict":"deny","reason":"package dev.spawn.android is the Spawn controller"}`},
	{"launch_bank", "main", "baseline", `{"action":"launch_app","package_name":"com.example.bank"}`, "", `{"verdict":"allow"}`},
	// B1: a clickable row wrapping a "Delete Account" label and an icon.
	{"click_row_wrapping_delete_label", "main", "baseline", `{"action":"click_node","node_id":"0.9"}`, "0.9", `{"verdict":"require_confirmation","reason":"keyword \"delete\" on node \"0.9.0\""}`},
	{"click_row_label", "main", "baseline", `{"action":"click_node","node_id":"0.9.0"}`, "0.9", `{"verdict":"require_confirmation","reason":"keyword \"delete\" on node \"0.9.0\""}`},
	{"click_row_icon", "main", "baseline", `{"action":"click_node","node_id":"0.9.1"}`, "0.9", `{"verdict":"require_confirmation","reason":"keyword \"delete\" on node \"0.9.0\""}`},
	{"click_xy_row_padding", "main", "baseline", `{"action":"click_xy","x":50,"y":2300}`, "0.9", `{"verdict":"require_confirmation","reason":"keyword \"delete\" on node \"0.9.0\""}`},
	{"click_xy_row_icon", "main", "baseline", `{"action":"click_xy","x":1450,"y":2300}`, "0.9", `{"verdict":"require_confirmation","reason":"keyword \"delete\" on node \"0.9.0\""}`},
	// B2: the controller is denied even under an enabled policy with empty lists.
	{"empty_click_controller_denied", "main", "empty", `{"action":"click_node","node_id":"0.8"}`, "0.8", `{"verdict":"deny","reason":"package dev.spawn.android is the Spawn controller"}`},
	{"empty_click_xy_controller_denied", "main", "empty", `{"action":"click_xy","x":10,"y":2100}`, "0.8", `{"verdict":"deny","reason":"package dev.spawn.android is the Spawn controller"}`},
	{"empty_launch_controller_denied", "main", "empty", `{"action":"launch_app","package_name":"dev.spawn.android"}`, "", `{"verdict":"deny","reason":"package dev.spawn.android is the Spawn controller"}`},
	{"empty_input_password_denied", "main", "empty", `{"action":"input_text","node_id":"0.2","text":"x"}`, "0.2", `{"verdict":"deny","reason":"input_text into a password field"}`},
	{"empty_click_delete_allowed", "main", "empty", `{"action":"click_node","node_id":"0.4"}`, "0.4", `{"verdict":"allow"}`},
	{"empty_launch_settings_allowed", "main", "empty", `{"action":"launch_app","package_name":"com.android.settings"}`, "", `{"verdict":"allow"}`},
	// N4: a node with no package needs confirmation under every policy.
	{"click_no_package", "main", "baseline", `{"action":"click_node","node_id":"0.10"}`, "0.10", `{"verdict":"require_confirmation","reason":"node \"0.10\" has no package"}`},
	{"empty_click_no_package", "main", "empty", `{"action":"click_node","node_id":"0.10"}`, "0.10", `{"verdict":"require_confirmation","reason":"node \"0.10\" has no package"}`},
	// N1: a reason quoting a 504-byte keyword is cut to 510 bytes, on a character boundary.
	{"long_keyword_reason_cut", "main", "long_keyword", `{"action":"click_node","node_id":"0.11"}`, "0.11", `{"verdict":"require_confirmation","reason":"keyword \"` + strings.Repeat("确认删除", 41) + `确认删"}`},
	{"baseline_cjk_keyword", "main", "baseline", `{"action":"click_node","node_id":"0.11"}`, "0.11", `{"verdict":"require_confirmation","reason":"keyword \"删除\" on node \"0.11\""}`},
	// R1 case A: a flat row (ConstraintLayout): a textless clickable
	// background and its sibling label "Delete Account".
	{"sibling_label_click_background", "sibling_label", "baseline", `{"action":"click_node","node_id":"0.0.0"}`, "0.0.0", `{"verdict":"require_confirmation","reason":"keyword \"delete\" on node \"0.0.1\""}`},
	{"sibling_label_click_xy_padding", "sibling_label", "baseline", `{"action":"click_xy","x":900,"y":200}`, "0.0.0", `{"verdict":"require_confirmation","reason":"keyword \"delete\" on node \"0.0.1\""}`},
	{"sibling_label_click_xy_label", "sibling_label", "baseline", `{"action":"click_xy","x":100,"y":180}`, "0.0.0", `{"verdict":"require_confirmation","reason":"keyword \"delete\" on node \"0.0.1\""}`},
	{"sibling_label_click_label_node", "sibling_label", "baseline", `{"action":"click_node","node_id":"0.0.1"}`, "0.0.1", `{"verdict":"require_confirmation","reason":"keyword \"delete\" on node \"0.0.1\""}`},
	{"sibling_label_touching_row_allowed", "sibling_label", "baseline", `{"action":"click_node","node_id":"0.1"}`, "0.1", `{"verdict":"allow"}`},
	// R1 case B: a clickable "Delete Account" button under a non-clickable
	// "New" badge drawn on top of it.
	{"badge_click_xy_badge", "badge_overlay", "baseline", `{"action":"click_xy","x":950,"y":120}`, "0.0.0", `{"verdict":"require_confirmation","reason":"keyword \"delete\" on node \"0.0.0\""}`},
	{"badge_click_xy_button", "badge_overlay", "baseline", `{"action":"click_xy","x":500,"y":200}`, "0.0.0", `{"verdict":"require_confirmation","reason":"keyword \"delete\" on node \"0.0.0\""}`},
	{"badge_click_badge_node", "badge_overlay", "baseline", `{"action":"click_node","node_id":"0.0.1"}`, "0.0.1", `{"verdict":"require_confirmation","reason":"keyword \"delete\" on node \"0.0.0\""}`},
	{"badge_click_xy_neighbour_allowed", "badge_overlay", "baseline", `{"action":"click_xy","x":950,"y":400}`, "0.1", `{"verdict":"allow"}`},
	// The controller in the foreground: every action but screen_observe is
	// denied, under every enabled policy.
	{"controller_screen_observe_allowed", "controller_screen", "empty", `{"action":"screen_observe"}`, "", `{"verdict":"allow"}`},
	{"controller_screen_back_denied", "controller_screen", "empty", `{"action":"global_action","kind":"back"}`, "", `{"verdict":"deny","reason":"package dev.spawn.android is the Spawn controller"}`},
	{"controller_screen_scroll_denied", "controller_screen", "empty", `{"action":"scroll","direction":"down"}`, "", `{"verdict":"deny","reason":"package dev.spawn.android is the Spawn controller"}`},
	{"controller_screen_launch_denied", "controller_screen", "empty", `{"action":"launch_app","package_name":"com.example.bank"}`, "", `{"verdict":"deny","reason":"package dev.spawn.android is the Spawn controller"}`},
	{"controller_screen_click_other_package_denied", "controller_screen", "empty", `{"action":"click_node","node_id":"0.1"}`, "0.1", `{"verdict":"deny","reason":"package dev.spawn.android is the Spawn controller"}`},
	// An ancestor of the receiver in the controller's package.
	{"controller_ancestor_denied", "main", "empty", `{"action":"click_node","node_id":"0.13.0"}`, "0.13.0", `{"verdict":"deny","reason":"package dev.spawn.android is the Spawn controller"}`},
	// Keywords fold A-Z only: "ΣΤΑΣΗ" does not hold "σ".
	{"ascii_fold_only", "main", "ascii_fold", `{"action":"click_node","node_id":"0.12"}`, "0.12", `{"verdict":"allow"}`},
	{"ascii_fold_uppercase_ascii", "main", "baseline", `{"action":"click_node","node_id":"0.4"}`, "0.4", `{"verdict":"require_confirmation","reason":"keyword \"delete\" on node \"0.4\""}`},
}

type wireCase struct {
	Name string `json:"name"`
	Wire string `json:"wire"`
}

type guardVector struct {
	Name   string `json:"name"`
	Tree   string `json:"tree"`
	Policy string `json:"policy"`
	Action string `json:"action"`
	// Receiver is the node rule 7 of EvaluateAction picks, "" for none.
	Receiver string `json:"receiver"`
	Verdict  string `json:"verdict"`
}

// testPolicies are the policies the guard vectors name.
func testPolicies() map[string]Policy {
	return map[string]Policy{
		"baseline":     BaselinePolicy(),
		"disabled":     PolicyDisabled{},
		"empty":        PolicyEnabled{},
		"long_keyword": PolicyEnabled{ConfirmKeywords: []string{longKeyword}},
		"ascii_fold":   PolicyEnabled{ConfirmKeywords: []string{"σ"}},
	}
}

// node is a test node; clickable or not, with no children.
func node(id, pkg, text string, clickable bool, b Bounds) UiNode {
	return UiNode{ID: id, Class: "android.view.View", Package: pkg, Text: text, Bounds: b, Clickable: clickable, Children: []UiNode{}}
}

// testTrees are the trees the guard vectors name: the main tree, and the
// small layouts of the sibling cases and the controller screen.
func testTrees(t *testing.T) map[string]UiNode {
	t.Helper()
	main, err := ParseUiTree([]byte(uiTreeInput))
	if err != nil {
		t.Fatal(err)
	}
	const app = "com.example.app"
	screen := Bounds{0, 0, 1080, 2340}
	row := Bounds{0, 100, 1080, 300}
	settings := node("0.1", app, "Settings", true, Bounds{0, 300, 1080, 500})
	wrap := func(pkg string, children ...UiNode) UiNode {
		root := node("0", pkg, "", false, screen)
		root.Children = children
		return root
	}
	group := func(children ...UiNode) UiNode {
		g := node("0.0", app, "", false, row)
		g.Children = children
		return g
	}
	return map[string]UiNode{
		"main": main,
		"sibling_label": wrap(app, group(
			node("0.0.0", app, "", true, row),
			node("0.0.1", app, "Delete Account", false, Bounds{40, 150, 500, 220}),
		), settings),
		"badge_overlay": wrap(app, group(
			node("0.0.0", app, "Delete Account", true, row),
			node("0.0.1", app, "New", false, Bounds{900, 100, 1080, 160}),
		), settings),
		"controller_screen": wrap(ControllerPackage,
			node("0.0", ControllerPackage, "Approve", true, row),
			node("0.1", app, "Embedded", true, Bounds{0, 300, 1080, 500}),
		),
	}
}

// receiverID is the id of the node rule 7 picks, "" for none.
func receiverID(a DeviceAction, tree *UiNode) string {
	if p := receiverPath(a, tree); p != nil {
		return p[len(p)-1].ID
	}
	return ""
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
	return rawLineSeparators(b.Bytes())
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
		Trees    map[string]string `json:"trees"`
		Policies map[string]string `json:"policies"`
		Cases    []guardVector     `json:"cases"`
	}
	guard.Trees = map[string]string{}
	guard.Policies = map[string]string{}
	files := map[string][]byte{}
	for name, tree := range testTrees(t) {
		file := "ui_tree." + name + ".json"
		if name == "main" {
			file = "ui_tree.canonical.json"
		}
		guard.Trees[name] = file
		b, err := SerializeUiTree(tree)
		if err != nil {
			t.Fatal(err)
		}
		files[file] = append(b, '\n')
	}
	for name, p := range testPolicies() {
		file := "policy." + name + ".json"
		guard.Policies[name] = file
		b, err := p.MarshalJSON()
		if err != nil {
			t.Fatal(err)
		}
		files[file] = append(b, '\n')
	}
	for _, c := range guardCases {
		guard.Cases = append(guard.Cases, guardVector{c.name, c.tree, c.policy, c.action, c.receiver, c.verdict})
	}
	files["actions.json"] = indent(t, acts)
	files["action.invalid_utf8.bin"] = []byte(invalidUTF8Action)
	files["guard.json"] = indent(t, guard)
	files["ui_tree.input.json"] = []byte(uiTreeInput + "\n")
	return files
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
	node := func(id string) *UiNode { p := pathTo(&root, id); return p[len(p)-1] }
	if got := node("0.2").Text; got != Redacted {
		t.Errorf("parsed password text %q, want %q", got, Redacted)
	}
	if got := node("0.6").Text; got != Redacted {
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
	// Canonical strings: <>& U+2028 U+2029 U+007F and the emoji raw, \b \f
	// short, U+0001 as \u0001, all from escapes in the input.
	if !bytes.Contains(out, []byte("\"Terms <b> & conditions\u2028\u2029\\b\\f\\u0001\x7f\U0001F600\"")) {
		t.Errorf("serialized tree is not canonical: %s", out)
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
		"very_deep_linear":    nested(4000), // ~1 MB; refused at depth 65
		"trailing":            leaf("a", "") + " {}",
		"negative_zero":       strings.Replace(leaf("a", ""), `"left":0`, `"left":-0`, 1),
		"float_bound":         strings.Replace(leaf("a", ""), `"right":1`, `"right":1.0`, 1),
		"lone_surrogate":      strings.Replace(leaf("a", ""), `"text":""`, `"text":"\udfff"`, 1),
		"invalid_utf8":        strings.Replace(leaf("a", ""), `"text":""`, "\"text\":\"\xc3\"", 1),
		"bounds_not_object":   strings.Replace(leaf("a", ""), `{"left":0,"top":0,"right":1,"bottom":1}`, `[0,0,1,1]`, 1),
		"children_not_array":  strings.Replace(leaf("a", ""), `"children":[]`, `"children":{}`, 1),
		"not_an_object":       `[]`,
		"empty":               ``,
		"too_many_nodes":      `{"id":"r",` + strings.TrimPrefix(strings.Replace(leaf("x", ""), `"children":[]`, `"children":[`+strings.Repeat(leaf("c", "")+",", MaxTreeNodes)+leaf("z", "")+`]`, 1), `{"id":"x",`),
	}
	for name, in := range cases {
		if _, err := ParseUiTree([]byte(in)); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: %v, want ErrInvalid", name, err)
		}
	}
}

func TestGuardVectors(t *testing.T) {
	trees, policies := testTrees(t), testPolicies()
	for _, c := range guardCases {
		a, err := ParseDeviceAction([]byte(c.action))
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		tree, ok := trees[c.tree]
		if !ok {
			t.Fatalf("%s: no tree %q", c.name, c.tree)
		}
		if got := receiverID(a, &tree); got != c.receiver {
			t.Errorf("%s: receiver %q, want %q", c.name, got, c.receiver)
		}
		v := EvaluateAction(policies[c.policy], a, &tree)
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
	tree := &UiNode{ID: "0", Package: "a.b", Clickable: true, Bounds: Bounds{0, 0, 10, 10}}
	disabled := Deny{Reason: "android_gui is disabled"}
	for _, p := range []Policy{nil, PolicyDisabled{}, &PolicyEnabled{}, (*PolicyEnabled)(nil)} {
		if v := EvaluateAction(p, ScreenObserve{}, tree); v != disabled {
			t.Errorf("policy %#v: %#v, want %#v", p, v, disabled)
		}
	}
	// N2: nil, typed-nil pointers and non-nil pointers are no wire action;
	// they are denied, never dereferenced.
	bad := Deny{Reason: "invalid action"}
	for _, a := range []DeviceAction{
		nil, (*ClickNode)(nil), (*ClickXY)(nil), (*InputText)(nil), (*Scroll)(nil),
		(*GlobalAction)(nil), (*LaunchApp)(nil), (*ScreenObserve)(nil),
		&ClickNode{NodeID: "0"}, ClickXY{X: -5}, GlobalAction{Kind: "power"},
	} {
		if v := EvaluateAction(BaselinePolicy(), a, tree); v != bad {
			t.Errorf("action %#v: %#v, want %#v", a, v, bad)
		}
	}
	// A password node built in memory never matches a keyword through its
	// plaintext, and without a tree no node action is allowed.
	pw := &UiNode{ID: "p", Package: "a.b", IsPassword: true, Text: "delete"}
	if v := EvaluateAction(BaselinePolicy(), ClickNode{NodeID: "p"}, pw); v != (Allow{}) {
		t.Errorf("password plaintext reached the keyword match: %#v", v)
	}
	if v := EvaluateAction(BaselinePolicy(), ClickNode{NodeID: "0"}, nil); v != (Deny{Reason: `node "0" is not on the current screen`}) {
		t.Errorf("no tree: %#v", v)
	}
	if v := EvaluateAction(BaselinePolicy(), ClickXY{X: 1, Y: 1}, nil); v != (RequireConfirmation{Reason: "click_xy (1,1) hits no known node"}) {
		t.Errorf("no tree, click_xy: %#v", v)
	}
	// B2: the controller is denied whatever lists a policy carries, even
	// one that names it for confirmation only.
	ctl := &UiNode{ID: "c", Package: ControllerPackage, Clickable: true, Bounds: Bounds{0, 0, 10, 10}}
	for _, p := range []PolicyEnabled{{}, {ConfirmPackages: []string{ControllerPackage}}} {
		for _, a := range []DeviceAction{ClickNode{NodeID: "c"}, ClickXY{X: 5, Y: 5}, InputText{NodeID: "c", Text: "ok"},
			Scroll{Direction: DirectionDown, NodeID: "c"}, LaunchApp{PackageName: ControllerPackage}} {
			if v, ok := EvaluateAction(p, a, ctl).(Deny); !ok {
				t.Errorf("policy %#v, %#v on the controller: %#v", p, a, v)
			}
		}
	}
}

// TestGuardLongReasons (N1): a verdict quoting a long keyword or package
// always marshals, its reason cut on a character boundary.
func TestGuardLongReasons(t *testing.T) {
	for _, kw := range []string{strings.Repeat("a", 500), strings.Repeat("删", 167) + "a", strings.Repeat("é", 300)} {
		p := PolicyEnabled{ConfirmKeywords: []string{kw}}
		tree := &UiNode{ID: "n", Package: "a.b", Clickable: true, Text: "x" + kw + "y"}
		v := EvaluateAction(p, ClickNode{NodeID: "n"}, tree)
		rc, ok := v.(RequireConfirmation)
		if !ok {
			t.Fatalf("%d-byte keyword: %#v", len(kw), v)
		}
		if len(rc.Reason) > MaxReasonBytes || !utf8.ValidString(rc.Reason) || !strings.HasPrefix(rc.Reason, `keyword "`) {
			t.Errorf("%d-byte keyword: reason of %d bytes, valid UTF-8 %v", len(kw), len(rc.Reason), utf8.ValidString(rc.Reason))
		}
		if _, err := v.MarshalJSON(); err != nil {
			t.Errorf("%d-byte keyword: %v", len(kw), err)
		}
	}
	long := "a." + strings.Repeat("b", 1000)
	v := EvaluateAction(PolicyEnabled{}, ClickNode{NodeID: "n"}, &UiNode{ID: "n", Package: long})
	if _, err := v.MarshalJSON(); err != nil {
		t.Errorf("unchecked long node package: %#v: %v", v, err)
	}
	if cutReason(strings.Repeat("a", 511)+"é") != strings.Repeat("a", 511) {
		t.Error("cutReason split a character")
	}
}

// TestParseUiTreeLinear (N5): trees at the limits parse in one pass. The
// bound is loose (the race detector and slow CI); the quadratic version
// took about 2 s on these inputs.
func TestParseUiTreeLinear(t *testing.T) {
	leaf := func(id, text string) string {
		return `{"id":"` + id + `","class":"c","package":"p.q","resource_id":"","text":"` + text + `","description":"","bounds":{"left":0,"top":0,"right":1,"bottom":1},"is_password":false,"clickable":false,"editable":false,"scrollable":false,"children":[]}`
	}
	// A depth-64 chain with the payload at the bottom.
	var open, closing strings.Builder
	for i := 0; i < MaxTreeDepth-1; i++ {
		open.WriteString(strings.TrimSuffix(leaf(fmt.Sprintf("d%d", i), ""), "]}"))
		closing.WriteString("]}")
	}
	pad := strings.Repeat("x", MaxTreeBytes-open.Len()-closing.Len()-len(leaf("z", ""))-16)
	chain := open.String() + leaf("z", pad) + closing.String()
	// Many leaves under a depth-63 chain.
	var leaves strings.Builder
	for i := 0; i < MaxTreeNodes-MaxTreeDepth; i++ {
		if i > 0 {
			leaves.WriteByte(',')
		}
		leaves.WriteString(leaf(fmt.Sprintf("l%d", i), strings.Repeat("y", 800)))
	}
	wide := strings.TrimSuffix(open.String(), `[`) + `[` + leaves.String() + `]}` + strings.TrimSuffix(closing.String(), "]}")
	for name, in := range map[string]string{"chain": chain, "wide": wide} {
		if len(in) > MaxTreeBytes {
			t.Fatalf("%s: %d bytes", name, len(in))
		}
		start := time.Now()
		if _, err := ParseUiTree([]byte(in)); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		took := time.Since(start)
		t.Logf("%s: %d bytes in %v", name, len(in), took)
		if took > 1500*time.Millisecond {
			t.Errorf("%s: %v for %d bytes", name, took, len(in))
		}
	}
}

// TestStrictText (N6): raw invalid UTF-8 is refused everywhere, a properly
// paired surrogate escape is accepted, and escapes canonicalize.
func TestStrictText(t *testing.T) {
	if _, err := ParseDeviceAction([]byte(invalidUTF8Action)); !errors.Is(err, ErrInvalid) {
		t.Errorf("invalid UTF-8 action: %v", err)
	}
	for _, in := range []string{"{\"verdict\":\"deny\",\"reason\":\"\xff\"}", `{"verdict":"deny","reason":"\ud800"}`} {
		if _, err := ParseGuardVerdict([]byte(in)); !errors.Is(err, ErrInvalid) {
			t.Errorf("verdict %q: %v", in, err)
		}
	}
	if _, err := ParsePolicy([]byte(`{"mode":"enabled","deny_packages":[],"confirm_packages":[],"confirm_keywords":["\udc00"]}`)); !errors.Is(err, ErrInvalid) {
		t.Errorf("policy with a lone surrogate: %v", err)
	}
	a, err := ParseDeviceAction([]byte(`{"action":"input_text","node_id":"0.1","text":"\ud83d\ude00\u2028\u0041\\u2028"}`))
	if err != nil {
		t.Fatal(err)
	}
	if a != (InputText{NodeID: "0.1", Text: "\U0001F600\u2028A\\u2028"}) {
		t.Errorf("parsed %#v", a)
	}
	b, _ := a.MarshalJSON()
	if want := "{\"action\":\"input_text\",\"node_id\":\"0.1\",\"text\":\"\U0001F600\u2028A\\\\u2028\"}"; string(b) != want {
		t.Errorf("canonical\n got %s\nwant %s", b, want)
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

func TestReceiver(t *testing.T) {
	box := Bounds{0, 0, 100, 100}
	tree := UiNode{ID: "r", Bounds: box, Children: []UiNode{{ID: "under", Bounds: box}, {ID: "over", Bounds: box}}}
	if got := receiverID(ClickXY{X: 50, Y: 50}, &tree); got != "over" {
		t.Errorf("hit %q, want the later sibling", got)
	}
	if got := receiverID(ClickXY{X: 100, Y: 50}, &tree); got != "" {
		t.Errorf("right edge is exclusive, hit %q", got)
	}
	if got := receiverID(ClickNode{NodeID: "r"}, nil); got != "" {
		t.Errorf("nil tree resolved %q", got)
	}
	// A clickable earlier sibling under a non-clickable later one (a badge)
	// takes the touch; with nothing clickable, the deepest topmost node.
	badge := UiNode{ID: "r", Bounds: box, Children: []UiNode{{ID: "button", Clickable: true, Bounds: box}, {ID: "badge", Bounds: box}}}
	if got := receiverID(ClickXY{X: 5, Y: 5}, &badge); got != "button" {
		t.Errorf("badge over a button: receiver %q, want button", got)
	}
	if got := receiverID(ClickXY{X: 5, Y: 5}, &tree); got != "over" {
		t.Errorf("nothing clickable: receiver %q, want over", got)
	}
	// The nearest clickable ancestor receives a click; input_text and
	// scroll act on the named node itself.
	deep := UiNode{ID: "a", Clickable: true, Bounds: box, Children: []UiNode{{ID: "b", Clickable: true, Bounds: box, Children: []UiNode{{ID: "c", Bounds: box}}}}}
	for a, want := range map[DeviceAction]string{
		ClickNode{NodeID: "c"}: "b", ClickXY{X: 1, Y: 1}: "b", ClickNode{NodeID: "b"}: "b", ClickNode{NodeID: "a"}: "a",
		InputText{NodeID: "c"}: "c", Scroll{Direction: DirectionUp, NodeID: "c"}: "c",
	} {
		if got := receiverID(a, &deep); got != want {
			t.Errorf("%#v: receiver %q, want %s", a, got, want)
		}
	}
}

// TestGuardRefusesInvalidInputs: a policy or tree a parser would refuse is
// denied like an invalid action, never evaluated.
func TestGuardRefusesInvalidInputs(t *testing.T) {
	tree := &UiNode{ID: "0", Package: "a.b", Text: "Delete Account", Clickable: true, Bounds: Bounds{0, 0, 10, 10}}
	for _, p := range []PolicyEnabled{
		{ConfirmKeywords: []string{"Delete"}},
		{ConfirmKeywords: []string{""}},
		{ConfirmKeywords: []string{"\xff"}},
		{DenyPackages: []string{"not a package"}},
	} {
		if v := EvaluateAction(p, ClickNode{NodeID: "0"}, tree); v != (Deny{Reason: "invalid policy"}) {
			t.Errorf("policy %#v: %#v", p, v)
		}
	}
	badTrees := []*UiNode{
		{ID: "0", Package: "a.b", Text: "\xff", Clickable: true},
		{ID: "0", Children: []UiNode{{ID: "0"}}},
		{ID: "0", Bounds: Bounds{10, 0, 0, 10}},
		{ID: ""},
	}
	for _, bad := range badTrees {
		if v := EvaluateAction(BaselinePolicy(), ScreenObserve{}, bad); v != (Deny{Reason: "invalid ui tree"}) {
			t.Errorf("tree %#v: %#v", bad, v)
		}
		if b, err := SerializeUiTree(*bad); !errors.Is(err, ErrInvalid) {
			t.Errorf("serialized invalid tree %#v as %s", bad, b)
		}
		if b, err := json.Marshal(bad); err == nil {
			t.Errorf("json.Marshal wrote invalid tree %#v as %s", bad, b)
		}
	}
	if _, err := (Deny{Reason: "\xff"}).MarshalJSON(); !errors.Is(err, ErrInvalid) {
		t.Errorf("verdict with an invalid UTF-8 reason: %v", err)
	}
}

func TestASCIILower(t *testing.T) {
	for in, want := range map[string]string{"DELETE Account": "delete account", "İ": "İ", "ΣΤΑΣΗ": "ΣΤΑΣΗ", "Straße": "straße", "": ""} {
		if got := asciiLower(in); got != want {
			t.Errorf("asciiLower(%q) = %q, want %q", in, got, want)
		}
	}
}

// TestOverlapIsPositiveArea: rectangles that only touch do not overlap.
func TestOverlapIsPositiveArea(t *testing.T) {
	a := Bounds{0, 0, 10, 10}
	for b, want := range map[Bounds]bool{{10, 0, 20, 10}: false, {0, 10, 10, 20}: false, {9, 9, 20, 20}: true, {2, 2, 3, 3}: true, {5, 5, 5, 8}: false} {
		if got := a.overlaps(b); got != want {
			t.Errorf("%v overlaps %v = %v, want %v", a, b, got, want)
		}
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
