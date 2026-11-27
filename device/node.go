package device

import (
	"bytes"
	"encoding/json"
	"io"
)

// Redacted replaces the text of every password node, empty or not, so the
// tree does not even reveal whether a password was typed.
const Redacted = "[REDACTED]"

// Tree limits shared with the Kotlin side.
const (
	MaxTreeBytes = 4 << 20
	MaxTreeNodes = 4000
	MaxTreeDepth = 64
)

// UiNode is one accessibility node of the screen (a product type: every
// field is independent and always present on the wire).
//
// Invariant: when IsPassword is true, Text never leaves or enters this
// package as anything but Redacted. MarshalJSON writes Redacted and
// UnmarshalJSON stores Redacted, whatever the Text field or the input held.
type UiNode struct {
	ID          string   `json:"id"`
	Class       string   `json:"class"`
	Package     string   `json:"package"`
	ResourceID  string   `json:"resource_id"`
	Text        string   `json:"text"`
	Description string   `json:"description"`
	Bounds      Bounds   `json:"bounds"`
	IsPassword  bool     `json:"is_password"`
	Clickable   bool     `json:"clickable"`
	Editable    bool     `json:"editable"`
	Scrollable  bool     `json:"scrollable"`
	Children    []UiNode `json:"children"`
}

// Bounds is a screen rectangle, right and bottom exclusive.
type Bounds struct {
	Left   int `json:"left"`
	Top    int `json:"top"`
	Right  int `json:"right"`
	Bottom int `json:"bottom"`
}

func (b Bounds) contains(x, y int) bool {
	return b.Left <= x && x < b.Right && b.Top <= y && y < b.Bottom
}

// uiNodeWire has UiNode's fields and no methods.
type uiNodeWire UiNode

var uiNodeKeys = []string{
	"id", "class", "package", "resource_id", "text", "description",
	"bounds", "is_password", "clickable", "editable", "scrollable", "children",
}

// MarshalJSON writes the node with its password text redacted.
func (n UiNode) MarshalJSON() ([]byte, error) {
	w := uiNodeWire(n)
	if w.IsPassword {
		w.Text = Redacted
	}
	if w.Children == nil {
		w.Children = []UiNode{}
	}
	return marshal(w)
}

// UnmarshalJSON reads one node strictly (every key present, no other key)
// and redacts a password node's text before storing it.
// Untrusted input goes through ParseUiTree, which bounds size and depth
// first; UnmarshalJSON alone rescans each subtree.
func (n *UiNode) UnmarshalJSON(b []byte) error {
	o, err := readObject(b)
	if err != nil {
		return err
	}
	if err := o.keys(uiNodeKeys, nil); err != nil {
		return err
	}
	bo, err := readObject(o["bounds"])
	if err != nil {
		return err
	}
	if err := bo.keys([]string{"left", "top", "right", "bottom"}, nil); err != nil {
		return invalid("bounds: %v", err)
	}
	var w uiNodeWire
	if err := json.Unmarshal(b, &w); err != nil {
		return invalid("ui node: %v", err)
	}
	if w.IsPassword {
		w.Text = Redacted
	}
	if w.Children == nil {
		w.Children = []UiNode{}
	}
	*n = UiNode(w)
	return nil
}

// SerializeUiTree writes the canonical, redacted encoding of a tree.
func SerializeUiTree(root UiNode) ([]byte, error) {
	if err := checkTree(root); err != nil {
		return nil, err
	}
	return marshal(root)
}

// ParseUiTree reads a tree from the device and checks the tree limits, node
// ids (valid and unique) and bounds.
func ParseUiTree(b []byte) (UiNode, error) {
	if len(b) > MaxTreeBytes {
		return UiNode{}, invalid("ui tree is %d bytes, max %d", len(b), MaxTreeBytes)
	}
	if err := checkNesting(b); err != nil {
		return UiNode{}, err
	}
	var root UiNode
	if err := json.Unmarshal(b, &root); err != nil {
		return UiNode{}, invalid("ui tree: %v", err)
	}
	if err := checkTree(root); err != nil {
		return UiNode{}, err
	}
	return root, nil
}

// checkNesting refuses a tree deeper than MaxTreeDepth in one linear pass,
// before UnmarshalJSON (which rescans each node's subtree) can go quadratic.
// A node at depth d nests 2d levels: its object, its ancestors' objects and
// children arrays, and its bounds.
func checkNesting(b []byte) error {
	dec := json.NewDecoder(bytes.NewReader(b))
	depth := 0
	for {
		t, err := dec.Token()
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return invalid("ui tree: %v", err)
		}
		switch t {
		case json.Delim('{'), json.Delim('['):
			if depth++; depth > 2*MaxTreeDepth {
				return invalid("ui tree deeper than %d", MaxTreeDepth)
			}
		case json.Delim('}'), json.Delim(']'):
			depth--
		}
	}
}

func checkTree(root UiNode) error {
	seen := map[string]bool{}
	var walk func(n UiNode, depth int) error
	walk = func(n UiNode, depth int) error {
		if depth > MaxTreeDepth {
			return invalid("ui tree deeper than %d", MaxTreeDepth)
		}
		if err := checkNodeID(n.ID); err != nil {
			return err
		}
		if seen[n.ID] {
			return invalid("duplicate node id %q", n.ID)
		}
		seen[n.ID] = true
		if len(seen) > MaxTreeNodes {
			return invalid("ui tree has more than %d nodes", MaxTreeNodes)
		}
		if n.Bounds.Left > n.Bounds.Right || n.Bounds.Top > n.Bounds.Bottom {
			return invalid("node %q: inverted bounds", n.ID)
		}
		for _, c := range n.Children {
			if err := walk(c, depth+1); err != nil {
				return err
			}
		}
		return nil
	}
	return walk(root, 1)
}

// ResolveTarget returns the node an action acts on in tree: the node named
// by node_id, or for click_xy the topmost deepest node containing the point.
// It returns nil when the action has no target node or the target is not on
// the screen; EvaluateAction decides what nil means for each action.
func ResolveTarget(tree *UiNode, a DeviceAction) *UiNode {
	if tree == nil {
		return nil
	}
	switch a := a.(type) {
	case ClickNode:
		return findNode(tree, a.NodeID)
	case InputText:
		return findNode(tree, a.NodeID)
	case Scroll:
		if a.NodeID == "" {
			return nil
		}
		return findNode(tree, a.NodeID)
	case ClickXY:
		return hitTest(tree, a.X, a.Y)
	}
	return nil
}

func findNode(n *UiNode, id string) *UiNode {
	if n.ID == id {
		return n
	}
	for i := range n.Children {
		if f := findNode(&n.Children[i], id); f != nil {
			return f
		}
	}
	return nil
}

// hitTest returns the deepest node containing (x, y), preferring later
// siblings (drawn on top).
func hitTest(n *UiNode, x, y int) *UiNode {
	if !n.Bounds.contains(x, y) {
		return nil
	}
	for i := len(n.Children) - 1; i >= 0; i-- {
		if h := hitTest(&n.Children[i], x, y); h != nil {
			return h
		}
	}
	return n
}
