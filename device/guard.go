package device

import (
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"unicode/utf8"
)

// GuardVerdict is the closed sum Allow | RequireConfirmation | Deny. The
// wire form is {"verdict":"allow"} or {"verdict":"require_confirmation"|"deny","reason":"…"}.
type GuardVerdict interface {
	json.Marshaler
	verdictName() string
}

// Allow lets the action run.
type Allow struct{}

// RequireConfirmation holds the action until a human approves it.
type RequireConfirmation struct {
	Reason string
}

// Deny refuses the action.
type Deny struct {
	Reason string
}

// MaxReasonBytes bounds a verdict reason.
const MaxReasonBytes = 512

func (Allow) verdictName() string               { return "allow" }
func (RequireConfirmation) verdictName() string { return "require_confirmation" }
func (Deny) verdictName() string                { return "deny" }

func (v Allow) MarshalJSON() ([]byte, error) {
	return marshal(struct {
		Verdict string `json:"verdict"`
	}{v.verdictName()})
}

func (v RequireConfirmation) MarshalJSON() ([]byte, error) { return marshalReason(v, v.Reason) }
func (v Deny) MarshalJSON() ([]byte, error)                { return marshalReason(v, v.Reason) }

func marshalReason(v GuardVerdict, reason string) ([]byte, error) {
	if err := checkReason(reason); err != nil {
		return nil, err
	}
	return marshal(struct {
		Verdict string `json:"verdict"`
		Reason  string `json:"reason"`
	}{v.verdictName(), reason})
}

func checkReason(r string) error {
	if r == "" || len(r) > MaxReasonBytes {
		return invalid("reason: want 1-%d bytes", MaxReasonBytes)
	}
	return nil
}

// ParseGuardVerdict decodes one verdict strictly.
func ParseGuardVerdict(b []byte) (GuardVerdict, error) {
	o, err := readObject(b)
	if err != nil {
		return nil, err
	}
	if _, ok := o["verdict"]; !ok {
		return nil, invalid(`missing key "verdict"`)
	}
	name, err := o.str("verdict")
	if err != nil {
		return nil, err
	}
	if name == "allow" {
		if err := o.keys([]string{"verdict"}, nil); err != nil {
			return nil, err
		}
		return Allow{}, nil
	}
	if name != "require_confirmation" && name != "deny" {
		return nil, invalid("unknown verdict %q", name)
	}
	if err := o.keys([]string{"verdict", "reason"}, nil); err != nil {
		return nil, err
	}
	reason, err := o.str("reason")
	if err != nil {
		return nil, err
	}
	if err := checkReason(reason); err != nil {
		return nil, err
	}
	if name == "deny" {
		return Deny{Reason: reason}, nil
	}
	return RequireConfirmation{Reason: reason}, nil
}

// Policy is the closed sum PolicyDisabled | PolicyEnabled. A nil Policy is
// PolicyDisabled: android_gui is off until an operator enables it, and
// switching back to PolicyDisabled is the kill switch (every action denied).
type Policy interface {
	json.Marshaler
	policyMode() string
}

// PolicyDisabled denies every action.
type PolicyDisabled struct{}

// PolicyEnabled evaluates actions against package and keyword lists.
// Packages match exactly; keywords are lowercase and match a substring of
// the target node's text, description or resource id, case-insensitively.
type PolicyEnabled struct {
	DenyPackages    []string
	ConfirmPackages []string
	ConfirmKeywords []string
}

func (PolicyDisabled) policyMode() string { return "disabled" }
func (PolicyEnabled) policyMode() string  { return "enabled" }

// ControllerPackage is the Spawn Android app. EvaluateAction denies every
// action on it under every policy, so an agent can never approve its own
// confirmation; no policy list can change that.
const ControllerPackage = "dev.spawn.android"

// BaselinePolicy is the recommended enabled policy.
func BaselinePolicy() PolicyEnabled {
	return PolicyEnabled{
		DenyPackages: []string{},
		ConfirmPackages: []string{
			"com.android.settings",
			"com.android.systemui",
			"com.android.vending",
			"com.android.packageinstaller",
			"com.google.android.packageinstaller",
			"com.android.permissioncontroller",
			"com.google.android.permissioncontroller",
		},
		ConfirmKeywords: []string{
			"delete", "uninstall", "factory reset", "erase", "remove account",
			"sign out", "log out", "payment", "purchase", "buy", "pay now",
			"transfer", "send money",
			"删除", "卸载", "恢复出厂", "退出登录", "支付", "付款", "购买", "转账",
		},
	}
}

func (p PolicyDisabled) MarshalJSON() ([]byte, error) {
	return marshal(struct {
		Mode string `json:"mode"`
	}{p.policyMode()})
}

func (p PolicyEnabled) MarshalJSON() ([]byte, error) {
	if err := p.validate(); err != nil {
		return nil, err
	}
	orEmpty := func(s []string) []string {
		if s == nil {
			return []string{}
		}
		return s
	}
	return marshal(struct {
		Mode            string   `json:"mode"`
		DenyPackages    []string `json:"deny_packages"`
		ConfirmPackages []string `json:"confirm_packages"`
		ConfirmKeywords []string `json:"confirm_keywords"`
	}{p.policyMode(), orEmpty(p.DenyPackages), orEmpty(p.ConfirmPackages), orEmpty(p.ConfirmKeywords)})
}

func (p PolicyEnabled) validate() error {
	for _, pkg := range slices.Concat(p.DenyPackages, p.ConfirmPackages) {
		if err := checkPackage(pkg); err != nil {
			return err
		}
	}
	for _, k := range p.ConfirmKeywords {
		if k == "" || !utf8.ValidString(k) || k != strings.ToLower(k) {
			return invalid("confirm keyword %q: want non-empty lowercase", k)
		}
	}
	return nil
}

// ParsePolicy decodes one policy strictly.
func ParsePolicy(b []byte) (Policy, error) {
	o, err := readObject(b)
	if err != nil {
		return nil, err
	}
	if _, ok := o["mode"]; !ok {
		return nil, invalid(`missing key "mode"`)
	}
	mode, err := o.str("mode")
	if err != nil {
		return nil, err
	}
	switch mode {
	case "disabled":
		if err := o.keys([]string{"mode"}, nil); err != nil {
			return nil, err
		}
		return PolicyDisabled{}, nil
	case "enabled":
		if err := o.keys([]string{"mode", "deny_packages", "confirm_packages", "confirm_keywords"}, nil); err != nil {
			return nil, err
		}
		var p PolicyEnabled
		if p.DenyPackages, err = o.strings("deny_packages"); err != nil {
			return nil, err
		}
		if p.ConfirmPackages, err = o.strings("confirm_packages"); err != nil {
			return nil, err
		}
		if p.ConfirmKeywords, err = o.strings("confirm_keywords"); err != nil {
			return nil, err
		}
		if err := p.validate(); err != nil {
			return nil, err
		}
		return p, nil
	}
	return nil, invalid("unknown policy mode %q", mode)
}

// EvaluateAction decides whether a runs on the screen tree describes (the
// latest observation; nil when there is none). It resolves the action's
// node in tree itself, so a caller cannot pair an action with another node.
// The first rule that applies decides:
//
//  1. Policy disabled (or nil): deny.
//  2. Not one of the seven value types (a nil action, a pointer to a
//     variant), or invalid: deny.
//  3. screen_observe, global_action, scroll without node_id: allow.
//  4. launch_app: the package rules of step 8 on package_name.
//  5. A node_id not in tree: deny. A click_xy that hits no node: require
//     confirmation.
//  6. input_text into a password node: deny.
//  7. The receiver: for click_node and click_xy, the nearest clickable
//     ancestor-or-self of the named or hit node (the hit node is the
//     deepest containing the point, later siblings on top), or that node
//     when none is clickable; for input_text and scroll, the named node.
//  8. Over the receiver's subtree in preorder: deny on the first node whose
//     package is ControllerPackage (under every policy) or in DenyPackages;
//     otherwise require confirmation on the first node whose package is ""
//     (unknown, under every policy) or in ConfirmPackages, or, for
//     click_node, click_xy and input_text, whose text, description or
//     resource id holds a ConfirmKeywords entry (lowercased; a password
//     node's text reads as Redacted). Per node the checks run in that order.
//  9. Otherwise allow.
//
// A reason longer than MaxReasonBytes is cut to its longest prefix of whole
// UTF-8 characters that fits.
func EvaluateAction(policy Policy, a DeviceAction, tree *UiNode) GuardVerdict {
	p, ok := policy.(PolicyEnabled)
	if !ok {
		return deny("android_gui is disabled")
	}
	switch a.(type) {
	case ScreenObserve, ClickNode, ClickXY, InputText, Scroll, GlobalAction, LaunchApp:
	default:
		return deny("invalid action")
	}
	if a.validate() != nil {
		return deny("invalid action")
	}
	switch a := a.(type) {
	case ScreenObserve, GlobalAction:
		return Allow{}
	case Scroll:
		if a.NodeID == "" {
			return Allow{}
		}
	case LaunchApp:
		if v := p.packageVerdict(a.PackageName); v != nil {
			return v
		}
		return Allow{}
	}
	r := receiver(a, tree)
	if r == nil {
		if xy, ok := a.(ClickXY); ok {
			return confirm(fmt.Sprintf("click_xy (%d,%d) hits no known node", xy.X, xy.Y))
		}
		return deny(fmt.Sprintf("node \"%s\" is not on the current screen", nodeIDOf(a)))
	}
	if _, isInput := a.(InputText); isInput && r.IsPassword {
		return deny("input_text into a password field")
	}
	_, isScroll := a.(Scroll)
	return p.subtreeVerdict(r, !isScroll)
}

// receiver is the node a valid node action acts on in tree (rule 7), or nil
// when its node is not there or the action has none.
func receiver(a DeviceAction, tree *UiNode) *UiNode {
	if tree == nil {
		return nil
	}
	var path []*UiNode
	switch a := a.(type) {
	case ClickNode:
		path = pathTo(tree, a.NodeID)
	case ClickXY:
		path = pathAt(tree, a.X, a.Y)
	case InputText:
		path = pathTo(tree, a.NodeID)
	case Scroll:
		if a.NodeID != "" {
			path = pathTo(tree, a.NodeID)
		}
	}
	if path == nil {
		return nil
	}
	switch a.(type) {
	case ClickNode, ClickXY:
		return clickReceiver(path)
	}
	return path[len(path)-1]
}

func nodeIDOf(a DeviceAction) string {
	switch a := a.(type) {
	case ClickNode:
		return a.NodeID
	case InputText:
		return a.NodeID
	case Scroll:
		return a.NodeID
	}
	return ""
}

// subtreeVerdict applies rule 8 to root's subtree in one preorder walk.
func (p PolicyEnabled) subtreeVerdict(root *UiNode, keywords bool) GuardVerdict {
	var first GuardVerdict // the first confirmation, unless a deny comes
	var walk func(n *UiNode) GuardVerdict
	walk = func(n *UiNode) GuardVerdict {
		switch v := p.packageVerdict(n.Package).(type) {
		case Deny:
			return v
		case RequireConfirmation:
			if first == nil {
				first = v
			}
		}
		if first == nil && n.Package == "" {
			first = confirm(fmt.Sprintf("node \"%s\" has no package", n.ID))
		}
		if first == nil && keywords {
			first = p.keywordVerdict(n)
		}
		for i := range n.Children {
			if v := walk(&n.Children[i]); v != nil {
				return v
			}
		}
		return nil
	}
	if v := walk(root); v != nil {
		return v
	}
	if first != nil {
		return first
	}
	return Allow{}
}

// packageVerdict is the package rules for pkg: the controller and
// DenyPackages deny, ConfirmPackages confirm; nil when none applies.
func (p PolicyEnabled) packageVerdict(pkg string) GuardVerdict {
	switch {
	case pkg == ControllerPackage:
		return deny(fmt.Sprintf("package %s is the Spawn controller", pkg))
	case slices.Contains(p.DenyPackages, pkg):
		return deny(fmt.Sprintf("package %s is denied", pkg))
	case slices.Contains(p.ConfirmPackages, pkg):
		return confirm(fmt.Sprintf("package %s needs confirmation", pkg))
	}
	return nil
}

// keywordVerdict confirms the first ConfirmKeywords entry n holds, or nil.
func (p PolicyEnabled) keywordVerdict(n *UiNode) GuardVerdict {
	text := n.Text
	if n.IsPassword {
		text = Redacted
	}
	haystack := strings.ToLower(text + "\n" + n.Description + "\n" + n.ResourceID)
	for _, k := range p.ConfirmKeywords {
		if strings.Contains(haystack, k) {
			return confirm(fmt.Sprintf("keyword \"%s\" on node \"%s\"", k, n.ID))
		}
	}
	return nil
}

func deny(reason string) GuardVerdict    { return Deny{Reason: cutReason(reason)} }
func confirm(reason string) GuardVerdict { return RequireConfirmation{Reason: cutReason(reason)} }

// cutReason returns the longest prefix of whole UTF-8 characters of r that
// fits in MaxReasonBytes.
func cutReason(r string) string {
	if len(r) <= MaxReasonBytes {
		return r
	}
	cut := MaxReasonBytes
	for cut > 0 && !utf8.RuneStart(r[cut]) {
		cut--
	}
	return r[:cut]
}
