package device

import (
	"encoding/json"
	"unicode/utf8"
)

// Limits shared with the Kotlin side.
const (
	MaxActionBytes  = 64 << 10 // one encoded action
	MaxTextRunes    = 2000     // input_text.text, in Unicode code points
	MaxCoord        = 65535    // click_xy.x and click_xy.y, in screen pixels
	MaxPackageBytes = 255
)

// DeviceAction is the closed sum of the seven android_gui primitives:
//
//	ScreenObserve | ClickNode | ClickXY | InputText | Scroll | GlobalAction | LaunchApp
//
// On the wire each is one flat JSON object whose "action" key names the
// variant and whose other keys are exactly that variant's fields.
// ParseDeviceAction refuses a missing field, a field of another variant, an
// unknown key, a duplicate key and a null. MarshalJSON writes the canonical
// form (action first, then the fields in declaration order, <>& unescaped);
// json.Marshal of an action is the same JSON with <>& escaped as \u003c….
type DeviceAction interface {
	json.Marshaler
	actionName() string
	validate() error
}

// ScreenObserve asks for the current redacted UI tree.
type ScreenObserve struct{}

// ClickNode taps the node with this id in the latest tree.
type ClickNode struct {
	NodeID string
}

// ClickXY taps a screen coordinate.
type ClickXY struct {
	X, Y int
}

// InputText replaces the text of an editable node. Text may be empty
// (clear the field).
type InputText struct {
	NodeID string
	Text   string
}

// Scroll scrolls one step. NodeID names the scrollable node; empty means the
// screen's primary scrollable (the wire omits node_id).
type Scroll struct {
	Direction Direction
	NodeID    string
}

// GlobalAction presses a system navigation key.
type GlobalAction struct {
	Kind GlobalKind
}

// LaunchApp starts an installed app's launcher activity.
type LaunchApp struct {
	PackageName string
}

// Direction is up | down | left | right.
type Direction string

const (
	DirectionUp    Direction = "up"
	DirectionDown  Direction = "down"
	DirectionLeft  Direction = "left"
	DirectionRight Direction = "right"
)

// GlobalKind is back | home | recents.
type GlobalKind string

const (
	GlobalBack    GlobalKind = "back"
	GlobalHome    GlobalKind = "home"
	GlobalRecents GlobalKind = "recents"
)

func (ScreenObserve) actionName() string { return "screen_observe" }
func (ClickNode) actionName() string     { return "click_node" }
func (ClickXY) actionName() string       { return "click_xy" }
func (InputText) actionName() string     { return "input_text" }
func (Scroll) actionName() string        { return "scroll" }
func (GlobalAction) actionName() string  { return "global_action" }
func (LaunchApp) actionName() string     { return "launch_app" }

func (ScreenObserve) validate() error { return nil }
func (a ClickNode) validate() error   { return checkNodeID(a.NodeID) }
func (a ClickXY) validate() error {
	if a.X < 0 || a.X > MaxCoord || a.Y < 0 || a.Y > MaxCoord {
		return invalid("click_xy (%d,%d): want 0..%d", a.X, a.Y, MaxCoord)
	}
	return nil
}
func (a InputText) validate() error {
	if err := checkNodeID(a.NodeID); err != nil {
		return err
	}
	if !utf8.ValidString(a.Text) {
		return invalid("input_text: text is not UTF-8")
	}
	if n := utf8.RuneCountInString(a.Text); n > MaxTextRunes {
		return invalid("input_text: %d code points, max %d", n, MaxTextRunes)
	}
	return nil
}
func (a Scroll) validate() error {
	switch a.Direction {
	case DirectionUp, DirectionDown, DirectionLeft, DirectionRight:
	default:
		return invalid("scroll: direction %q: want up|down|left|right", a.Direction)
	}
	if a.NodeID == "" {
		return nil
	}
	return checkNodeID(a.NodeID)
}
func (a GlobalAction) validate() error {
	switch a.Kind {
	case GlobalBack, GlobalHome, GlobalRecents:
		return nil
	}
	return invalid("global_action: kind %q: want back|home|recents", a.Kind)
}
func (a LaunchApp) validate() error { return checkPackage(a.PackageName) }

// MarshalJSON methods write the canonical wire form and refuse an invalid
// value, so an illegal action never leaves the process either.

func (a ScreenObserve) MarshalJSON() ([]byte, error) {
	return marshalAction(a, struct {
		Action string `json:"action"`
	}{a.actionName()})
}

func (a ClickNode) MarshalJSON() ([]byte, error) {
	return marshalAction(a, struct {
		Action string `json:"action"`
		NodeID string `json:"node_id"`
	}{a.actionName(), a.NodeID})
}

func (a ClickXY) MarshalJSON() ([]byte, error) {
	return marshalAction(a, struct {
		Action string `json:"action"`
		X      int    `json:"x"`
		Y      int    `json:"y"`
	}{a.actionName(), a.X, a.Y})
}

func (a InputText) MarshalJSON() ([]byte, error) {
	return marshalAction(a, struct {
		Action string `json:"action"`
		NodeID string `json:"node_id"`
		Text   string `json:"text"`
	}{a.actionName(), a.NodeID, a.Text})
}

func (a Scroll) MarshalJSON() ([]byte, error) {
	return marshalAction(a, struct {
		Action    string    `json:"action"`
		Direction Direction `json:"direction"`
		NodeID    string    `json:"node_id,omitempty"`
	}{a.actionName(), a.Direction, a.NodeID})
}

func (a GlobalAction) MarshalJSON() ([]byte, error) {
	return marshalAction(a, struct {
		Action string     `json:"action"`
		Kind   GlobalKind `json:"kind"`
	}{a.actionName(), a.Kind})
}

func (a LaunchApp) MarshalJSON() ([]byte, error) {
	return marshalAction(a, struct {
		Action      string `json:"action"`
		PackageName string `json:"package_name"`
	}{a.actionName(), a.PackageName})
}

func marshalAction(a DeviceAction, wire any) ([]byte, error) {
	if err := a.validate(); err != nil {
		return nil, err
	}
	return marshal(wire)
}

// ParseDeviceAction decodes one action, refusing every key combination that
// is not exactly one variant's fields.
func ParseDeviceAction(b []byte) (DeviceAction, error) {
	if len(b) > MaxActionBytes {
		return nil, invalid("action is %d bytes, max %d", len(b), MaxActionBytes)
	}
	o, err := readObject(b)
	if err != nil {
		return nil, err
	}
	if _, ok := o["action"]; !ok {
		return nil, invalid(`missing key "action"`)
	}
	name, err := o.str("action")
	if err != nil {
		return nil, err
	}
	a, err := parseVariant(name, o)
	if err != nil {
		return nil, err
	}
	if err := a.validate(); err != nil {
		return nil, err
	}
	return a, nil
}

func parseVariant(name string, o object) (DeviceAction, error) {
	switch name {
	case "screen_observe":
		if err := o.keys([]string{"action"}, nil); err != nil {
			return nil, err
		}
		return ScreenObserve{}, nil
	case "click_node":
		if err := o.keys([]string{"action", "node_id"}, nil); err != nil {
			return nil, err
		}
		id, err := o.str("node_id")
		return ClickNode{NodeID: id}, err
	case "click_xy":
		if err := o.keys([]string{"action", "x", "y"}, nil); err != nil {
			return nil, err
		}
		x, err := o.integer("x")
		if err != nil {
			return nil, err
		}
		y, err := o.integer("y")
		return ClickXY{X: x, Y: y}, err
	case "input_text":
		if err := o.keys([]string{"action", "node_id", "text"}, nil); err != nil {
			return nil, err
		}
		id, err := o.str("node_id")
		if err != nil {
			return nil, err
		}
		text, err := o.str("text")
		return InputText{NodeID: id, Text: text}, err
	case "scroll":
		if err := o.keys([]string{"action", "direction"}, []string{"node_id"}); err != nil {
			return nil, err
		}
		dir, err := o.str("direction")
		if err != nil {
			return nil, err
		}
		v := Scroll{Direction: Direction(dir)}
		if _, ok := o["node_id"]; ok {
			if v.NodeID, err = o.str("node_id"); err != nil {
				return nil, err
			}
			if v.NodeID == "" {
				return nil, invalid(`scroll: node_id is "" (omit it to scroll the screen)`)
			}
		}
		return v, nil
	case "global_action":
		if err := o.keys([]string{"action", "kind"}, nil); err != nil {
			return nil, err
		}
		kind, err := o.str("kind")
		return GlobalAction{Kind: GlobalKind(kind)}, err
	case "launch_app":
		if err := o.keys([]string{"action", "package_name"}, nil); err != nil {
			return nil, err
		}
		pkg, err := o.str("package_name")
		return LaunchApp{PackageName: pkg}, err
	}
	return nil, invalid("unknown action %q", name)
}
