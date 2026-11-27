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
// Every type parses strictly at the boundary and marshals canonically
// (fixed key order, no HTML escaping). testdata/android-gui-v1 holds the
// golden vectors both languages must reproduce byte for byte.
//
// Safe by default: a nil Policy denies everything, input_text into a
// password field is always denied, and the controller app itself is off
// limits under the baseline policy.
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
