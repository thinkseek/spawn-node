package device

import (
	"bytes"
	"encoding/json"
	"io"
	"strconv"
	"unicode/utf8"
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
	ID          string
	Class       string
	Package     string
	ResourceID  string
	Text        string
	Description string
	Bounds      Bounds
	IsPassword  bool
	Clickable   bool
	Editable    bool
	Scrollable  bool
	Children    []UiNode
}

// Bounds is a screen rectangle, right and bottom exclusive. Coordinates may
// be negative (a node partly off screen).
type Bounds struct {
	Left, Top, Right, Bottom int
}

func (b Bounds) contains(x, y int) bool {
	return b.Left <= x && x < b.Right && b.Top <= y && y < b.Bottom
}

// overlaps reports whether b and o share an area greater than zero
// (rectangles that only touch do not).
func (b Bounds) overlaps(o Bounds) bool {
	return max(b.Left, o.Left) < min(b.Right, o.Right) && max(b.Top, o.Top) < min(b.Bottom, o.Bottom)
}

// The wire keys, in canonical order.
var (
	uiNodeKeys = []string{
		"id", "class", "package", "resource_id", "text", "description",
		"bounds", "is_password", "clickable", "editable", "scrollable", "children",
	}
	boundsKeys = []string{"left", "top", "right", "bottom"}
)

// MarshalJSON is SerializeUiTree: a tree that breaks an invariant is
// refused, never written.
func (n UiNode) MarshalJSON() ([]byte, error) {
	return SerializeUiTree(n)
}

// UnmarshalJSON is ParseUiTree: every node decoded from JSON satisfies the
// tree's limits and invariants, its password text already redacted.
func (n *UiNode) UnmarshalJSON(b []byte) error {
	root, err := ParseUiTree(b)
	if err != nil {
		return err
	}
	*n = root
	return nil
}

// SerializeUiTree checks the tree's invariants (the limits, valid unique
// ids, bounds not inverted, every string UTF-8) and writes its canonical,
// redacted encoding in one linear pass.
func SerializeUiTree(root UiNode) ([]byte, error) {
	if err := checkTree(root); err != nil {
		return nil, err
	}
	return appendNode(nil, &root)
}

// ParseUiTree reads a tree from the device in one streaming pass: strict
// keys (all present, none other, no duplicate, no null), canonical
// integers, UTF-8 text, and the tree limits enforced as it reads, so the
// cost is linear in the input. Node ids must be valid and unique, and
// bounds not inverted.
func ParseUiTree(b []byte) (UiNode, error) {
	if len(b) > MaxTreeBytes {
		return UiNode{}, invalid("ui tree is %d bytes, max %d", len(b), MaxTreeBytes)
	}
	if err := checkText(b); err != nil {
		return UiNode{}, err
	}
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.UseNumber()
	p := treeParser{dec: dec}
	root, err := p.node(1)
	if err != nil {
		return UiNode{}, err
	}
	if _, err := dec.Token(); err != io.EOF {
		return UiNode{}, invalid("trailing data after the ui tree")
	}
	if err := checkTree(root); err != nil {
		return UiNode{}, err
	}
	return root, nil
}

type treeParser struct {
	dec   *json.Decoder
	nodes int
}

func (p *treeParser) token() (json.Token, error) {
	t, err := p.dec.Token()
	if err != nil {
		return nil, invalid("ui tree: %v", err)
	}
	return t, nil
}

func (p *treeParser) delim(want json.Delim) error {
	t, err := p.token()
	if err != nil {
		return err
	}
	if t != want {
		return invalid("ui tree: want %v, got %v", want, t)
	}
	return nil
}

// object reads one object whose keys are exactly keys, calling field for
// each value in input order.
func (p *treeParser) object(keys []string, field func(key string) error) error {
	if err := p.delim('{'); err != nil {
		return err
	}
	seen := make(map[string]bool, len(keys))
	for p.dec.More() {
		t, err := p.token()
		if err != nil {
			return err
		}
		k := t.(string)
		if seen[k] {
			return invalid("duplicate key %q", k)
		}
		seen[k] = true
		if err := field(k); err != nil {
			return err
		}
	}
	if err := p.delim('}'); err != nil {
		return err
	}
	for _, k := range keys {
		if !seen[k] {
			return invalid("missing key %q", k)
		}
	}
	return nil
}

func (p *treeParser) str(k string) (string, error) {
	t, err := p.token()
	if err != nil {
		return "", err
	}
	s, ok := t.(string)
	if !ok {
		return "", invalid("key %q: want a string", k)
	}
	return s, nil
}

func (p *treeParser) boolean(k string) (bool, error) {
	t, err := p.token()
	if err != nil {
		return false, err
	}
	v, ok := t.(bool)
	if !ok {
		return false, invalid("key %q: want a boolean", k)
	}
	return v, nil
}

func (p *treeParser) integer(k string) (int, error) {
	t, err := p.token()
	if err != nil {
		return 0, err
	}
	n, ok := t.(json.Number)
	if !ok {
		return 0, invalid("key %q: want an integer", k)
	}
	return integer(k, string(n))
}

func (p *treeParser) node(depth int) (UiNode, error) {
	if depth > MaxTreeDepth {
		return UiNode{}, invalid("ui tree deeper than %d", MaxTreeDepth)
	}
	if p.nodes++; p.nodes > MaxTreeNodes {
		return UiNode{}, invalid("ui tree has more than %d nodes", MaxTreeNodes)
	}
	var n UiNode
	err := p.object(uiNodeKeys, func(k string) (err error) {
		switch k {
		case "id":
			n.ID, err = p.str(k)
		case "class":
			n.Class, err = p.str(k)
		case "package":
			n.Package, err = p.str(k)
		case "resource_id":
			n.ResourceID, err = p.str(k)
		case "text":
			n.Text, err = p.str(k)
		case "description":
			n.Description, err = p.str(k)
		case "bounds":
			n.Bounds, err = p.bounds()
		case "is_password":
			n.IsPassword, err = p.boolean(k)
		case "clickable":
			n.Clickable, err = p.boolean(k)
		case "editable":
			n.Editable, err = p.boolean(k)
		case "scrollable":
			n.Scrollable, err = p.boolean(k)
		case "children":
			n.Children, err = p.children(depth)
		default:
			err = invalid("unexpected key %q", k)
		}
		return err
	})
	if err != nil {
		return UiNode{}, err
	}
	if n.IsPassword {
		n.Text = Redacted
	}
	return n, nil
}

func (p *treeParser) bounds() (Bounds, error) {
	var b Bounds
	err := p.object(boundsKeys, func(k string) (err error) {
		switch k {
		case "left":
			b.Left, err = p.integer(k)
		case "top":
			b.Top, err = p.integer(k)
		case "right":
			b.Right, err = p.integer(k)
		case "bottom":
			b.Bottom, err = p.integer(k)
		default:
			err = invalid("bounds: unexpected key %q", k)
		}
		return err
	})
	return b, err
}

func (p *treeParser) children(depth int) ([]UiNode, error) {
	if err := p.delim('['); err != nil {
		return nil, err
	}
	children := []UiNode{}
	for p.dec.More() {
		c, err := p.node(depth + 1)
		if err != nil {
			return nil, err
		}
		children = append(children, c)
	}
	return children, p.delim(']')
}

// appendNode writes n's canonical encoding: keys in uiNodeKeys order,
// strings through marshal, password text as Redacted.
func appendNode(b []byte, n *UiNode) ([]byte, error) {
	text := n.Text
	if n.IsPassword {
		text = Redacted
	}
	strs := []string{n.ID, n.Class, n.Package, n.ResourceID, text, n.Description}
	b = append(b, '{')
	for i, s := range strs {
		enc, err := marshal(s)
		if err != nil {
			return nil, err
		}
		b = append(b, '"')
		b = append(b, uiNodeKeys[i]...)
		b = append(b, `":`...)
		b = append(b, enc...)
		b = append(b, ',')
	}
	b = append(b, `"bounds":{"left":`...)
	b = strconv.AppendInt(b, int64(n.Bounds.Left), 10)
	b = append(b, `,"top":`...)
	b = strconv.AppendInt(b, int64(n.Bounds.Top), 10)
	b = append(b, `,"right":`...)
	b = strconv.AppendInt(b, int64(n.Bounds.Right), 10)
	b = append(b, `,"bottom":`...)
	b = strconv.AppendInt(b, int64(n.Bounds.Bottom), 10)
	b = append(b, `},"is_password":`...)
	b = strconv.AppendBool(b, n.IsPassword)
	b = append(b, `,"clickable":`...)
	b = strconv.AppendBool(b, n.Clickable)
	b = append(b, `,"editable":`...)
	b = strconv.AppendBool(b, n.Editable)
	b = append(b, `,"scrollable":`...)
	b = strconv.AppendBool(b, n.Scrollable)
	b = append(b, `,"children":[`...)
	for i := range n.Children {
		if i > 0 {
			b = append(b, ',')
		}
		var err error
		if b, err = appendNode(b, &n.Children[i]); err != nil {
			return nil, err
		}
	}
	return append(b, "]}"...), nil
}

func checkTree(root UiNode) error {
	seen := map[string]bool{}
	var walk func(n *UiNode, depth int) error
	walk = func(n *UiNode, depth int) error {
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
		for _, s := range []string{n.Class, n.Package, n.ResourceID, n.Text, n.Description} {
			if !utf8.ValidString(s) {
				return invalid("node %q: a string is not UTF-8", n.ID)
			}
		}
		for i := range n.Children {
			if err := walk(&n.Children[i], depth+1); err != nil {
				return err
			}
		}
		return nil
	}
	return walk(&root, 1)
}

// pathTo returns the nodes from the root down to the node with this id, or
// nil when it is not in the tree.
func pathTo(n *UiNode, id string) []*UiNode {
	if n.ID == id {
		return []*UiNode{n}
	}
	for i := range n.Children {
		if p := pathTo(&n.Children[i], id); p != nil {
			return append([]*UiNode{n}, p...)
		}
	}
	return nil
}

// pathAt returns the nodes from the root down to the deepest node containing
// (x, y), preferring later siblings (drawn on top), or nil when the root
// does not contain it.
func pathAt(n *UiNode, x, y int) []*UiNode {
	if !n.Bounds.contains(x, y) {
		return nil
	}
	for i := len(n.Children) - 1; i >= 0; i-- {
		if p := pathAt(&n.Children[i], x, y); p != nil {
			return append([]*UiNode{n}, p...)
		}
	}
	return []*UiNode{n}
}

// clickablePathAt returns the path to the topmost clickable node under
// (x, y): children are tried last to first (later siblings are drawn on
// top), and a branch with no clickable node under the point passes the
// touch on to the earlier siblings, then to the node itself. nil when no
// clickable node is under the point.
func clickablePathAt(n *UiNode, x, y int) []*UiNode {
	if !n.Bounds.contains(x, y) {
		return nil
	}
	for i := len(n.Children) - 1; i >= 0; i-- {
		if p := clickablePathAt(&n.Children[i], x, y); p != nil {
			return append([]*UiNode{n}, p...)
		}
	}
	if n.Clickable {
		return []*UiNode{n}
	}
	return nil
}

// clickReceiver cuts path at the node a click on its last node lands on:
// the nearest clickable ancestor-or-self, or the last node when none is
// clickable. nil stays nil.
func clickReceiver(path []*UiNode) []*UiNode {
	for i := len(path) - 1; i >= 0; i-- {
		if path[i].Clickable {
			return path[:i+1]
		}
	}
	return path
}
