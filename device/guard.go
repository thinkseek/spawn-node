package device

import (
	"encoding/json"
	"fmt"
	"slices"
	"strings"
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

// ControllerPackage is the Spawn Android app. The baseline policy denies
// every action on it, so an agent can never approve its own confirmation.
const ControllerPackage = "dev.spawn.android"

// BaselinePolicy is the recommended enabled policy.
func BaselinePolicy() PolicyEnabled {
	return PolicyEnabled{
		DenyPackages: []string{ControllerPackage},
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
		if k == "" || k != strings.ToLower(k) {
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

// EvaluateAction decides whether a runs. target is ResolveTarget's result
// for a in the latest tree. Rules, first match wins:
//
//  1. policy disabled (or nil), or a nil/invalid action: deny;
//  2. screen_observe, global_action, and scroll without node_id: allow;
//  3. launch_app: the package rules below on package_name;
//  4. a node action whose node is not on the screen: deny; a click_xy that
//     hits no node: require confirmation;
//  5. input_text into a password node: deny;
//  6. target package in DenyPackages: deny; in ConfirmPackages: require
//     confirmation;
//  7. a ConfirmKeywords hit on the target node: require confirmation;
//  8. otherwise allow.
func EvaluateAction(policy Policy, a DeviceAction, target *UiNode) GuardVerdict {
	p, ok := policy.(PolicyEnabled)
	if !ok {
		return Deny{Reason: "android_gui is disabled"}
	}
	if a == nil || a.validate() != nil {
		return Deny{Reason: "invalid action"}
	}
	var nodeID string
	switch a := a.(type) {
	case ScreenObserve, GlobalAction:
		return Allow{}
	case LaunchApp:
		return p.packageVerdict(a.PackageName)
	case ClickXY:
		if target == nil {
			return RequireConfirmation{Reason: fmt.Sprintf("click_xy (%d,%d) hits no known node", a.X, a.Y)}
		}
	case Scroll:
		if a.NodeID == "" {
			return Allow{}
		}
		nodeID = a.NodeID
	case ClickNode:
		nodeID = a.NodeID
	case InputText:
		nodeID = a.NodeID
	default: // e.g. a pointer to a variant: not a wire action
		return Deny{Reason: "invalid action"}
	}
	if nodeID != "" {
		if target == nil {
			return Deny{Reason: fmt.Sprintf("node %q is not on the current screen", nodeID)}
		}
		if target.ID != nodeID {
			return Deny{Reason: fmt.Sprintf("target node %q does not match node_id %q", target.ID, nodeID)}
		}
	}
	if _, isInput := a.(InputText); isInput && target.IsPassword {
		return Deny{Reason: "input_text into a password field"}
	}
	if v := p.packageVerdict(target.Package); v != (Allow{}) {
		return v
	}
	text := target.Text
	if target.IsPassword {
		text = Redacted
	}
	haystack := strings.ToLower(text + "\n" + target.Description + "\n" + target.ResourceID)
	for _, k := range p.ConfirmKeywords {
		if strings.Contains(haystack, k) {
			return RequireConfirmation{Reason: fmt.Sprintf("keyword %q on node %q", k, target.ID)}
		}
	}
	return Allow{}
}

func (p PolicyEnabled) packageVerdict(pkg string) GuardVerdict {
	switch {
	case slices.Contains(p.DenyPackages, pkg):
		return Deny{Reason: fmt.Sprintf("package %s is denied", pkg)}
	case slices.Contains(p.ConfirmPackages, pkg):
		return RequireConfirmation{Reason: fmt.Sprintf("package %s needs confirmation", pkg)}
	}
	return Allow{}
}
