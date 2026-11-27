// Package device is the android_gui device tool-use protocol (version 1):
// the contract between Spawn and the Spawn Android app (UiTreeSerializer,
// DeviceActionGuard) for observing and driving a tablet's screen.
//
// Three closed sum types and one product type:
//
//	DeviceAction = ScreenObserve | ClickNode | ClickXY | InputText
//	             | Scroll | GlobalAction | LaunchApp
//	GuardVerdict = Allow | RequireConfirmation | Deny
//	Policy       = PolicyDisabled | PolicyEnabled
//	UiNode       = id × class × package × … × children (password text redacted)
//
// Every type parses strictly at the boundary (UTF-8 only, no lone
// surrogate escape, no duplicate or unknown key, no null, canonical
// integers) and marshals canonically (fixed key order; strings escape only
// `"`, `\` and C0 controls, so `<>&` and U+2028/U+2029 are raw, as
// kotlinx.serialization writes them). testdata/android-gui-v1 holds the
// golden vectors both languages must reproduce byte for byte.
//
// Safe by default: a nil Policy denies everything, and so does an invalid
// policy, action or tree. Under every enabled policy, input_text into a
// password field is denied; every action on the controller app
// (ControllerPackage) is denied: while it is in the foreground every action
// but screen_observe, and any action whose receiver, receiver's ancestor,
// or checked node is the controller's; and a node with no package needs
// confirmation. EvaluateAction resolves the action against the screen tree
// itself: a click lands on the topmost clickable node, and the receiver's
// subtree plus every node drawn over or beside it (overlapping its bounds)
// is checked. Keywords fold ASCII letters only.
package device

import "slices"

// Capability is the node label that advertises an attached android_gui
// device; ProtocolVersion is this package's wire version.
const (
	Capability      = "android_gui"
	ProtocolVersion = 1
)

// HasCapability reports whether a node's labels advertise android_gui.
func HasCapability(labels []string) bool {
	return slices.Contains(labels, Capability)
}
