// Package yaml converts the subset of YAML that relayd's configuration
// files use into JSON, so that YAML and JSON configs go through the same
// strict decoder. It has no dependencies.
//
// Supported:
//   - block mappings and sequences, including "- key: value" items and
//     sequences at their parent key's indentation;
//   - flow collections ([a, b] and {k: v}) on one line;
//   - plain, single-quoted and double-quoted scalars;
//   - literal (|) and folded (>) block scalars with chomping indicators;
//   - comments, and one document with optional "---" and "..." markers.
//
// Plain scalars resolve as in the YAML 1.2 core schema: null, true and
// false, integers (decimal, 0o octal, 0x hex) and floats; anything else is
// a string. "yes", "no", "on" and "off" are strings.
//
// Everything else is an error, never a silent misreading: anchors,
// aliases, tags, merge keys, complex keys, directives, several documents,
// duplicate keys, tabs in indentation, multi-line plain or quoted
// scalars, and flow collections spanning lines.
package yaml

import (
	"bytes"
	"encoding/json"
	"fmt"
	"math"
	"regexp"
	"strconv"
	"strings"
	"unicode/utf8"
)

// maxDepth bounds nesting, so a pathological file cannot exhaust the stack.
const maxDepth = 64

// ToJSON converts one YAML document to JSON.
func ToJSON(src []byte) ([]byte, error) {
	n, err := parse(src)
	if err != nil {
		return nil, err
	}
	var b bytes.Buffer
	if err := n.encode(&b); err != nil {
		return nil, err
	}
	return b.Bytes(), nil
}

type kind int

const (
	kNull kind = iota
	kBool
	kNumber
	kString
	kMap
	kSeq
)

type node struct {
	kind  kind
	text  string // the JSON text of a bool or number; the value of a string
	keys  []string
	vals  []*node // mapping values, in key order
	items []*node // sequence items
}

func (n *node) encode(b *bytes.Buffer) error {
	switch n.kind {
	case kNull:
		b.WriteString("null")
	case kBool, kNumber:
		b.WriteString(n.text)
	case kString:
		s, err := json.Marshal(n.text)
		if err != nil {
			return err
		}
		b.Write(s)
	case kMap:
		b.WriteByte('{')
		for i, k := range n.keys {
			if i > 0 {
				b.WriteByte(',')
			}
			s, err := json.Marshal(k)
			if err != nil {
				return err
			}
			b.Write(s)
			b.WriteByte(':')
			if err := n.vals[i].encode(b); err != nil {
				return err
			}
		}
		b.WriteByte('}')
	case kSeq:
		b.WriteByte('[')
		for i, it := range n.items {
			if i > 0 {
				b.WriteByte(',')
			}
			if err := it.encode(b); err != nil {
				return err
			}
		}
		b.WriteByte(']')
	}
	return nil
}

type line struct {
	num    int
	indent int
	text   string // the content after the indentation, trailing spaces trimmed
	raw    string // the whole line, for block scalars
	blank  bool   // empty or a comment
}

type parser struct {
	lines []line
	pos   int
	depth int
}

type syntaxError struct {
	line int
	msg  string
}

func (e *syntaxError) Error() string { return fmt.Sprintf("yaml: line %d: %s", e.line, e.msg) }

func errAt(n int, format string, a ...any) error {
	return &syntaxError{line: n, msg: fmt.Sprintf(format, a...)}
}

func parse(src []byte) (*node, error) {
	if !utf8.Valid(src) {
		return nil, fmt.Errorf("yaml: the file is not valid UTF-8")
	}
	doc := strings.TrimPrefix(string(src), "\uFEFF")
	doc = strings.ReplaceAll(doc, "\r\n", "\n")
	p := &parser{}
	docStarted, docEnded, content := false, false, false
	for i, raw := range strings.Split(doc, "\n") {
		num := i + 1
		trimmed := strings.TrimRight(raw, " \t\r")
		indent := len(trimmed) - len(strings.TrimLeft(trimmed, " "))
		text := trimmed[indent:]
		blank := text == "" || text[0] == '#'
		if !blank && text[0] == '\t' {
			return nil, errAt(num, "tabs are not allowed for indentation")
		}
		if indent == 0 && !blank {
			switch {
			case text == "---" || strings.HasPrefix(text, "--- #"):
				if docStarted || content {
					return nil, errAt(num, "several documents in one file are not supported")
				}
				docStarted = true
				continue
			case strings.HasPrefix(text, "--- "):
				return nil, errAt(num, "content on the document start line is not supported")
			case text == "..." || strings.HasPrefix(text, "... #"):
				docEnded = true
				continue
			case text[0] == '%':
				return nil, errAt(num, "directives are not supported")
			}
		}
		if docEnded && !blank {
			return nil, errAt(num, "content after the end of the document")
		}
		content = content || !blank
		p.lines = append(p.lines, line{num: num, indent: indent, text: text, raw: raw, blank: blank})
	}
	p.skipBlank()
	if p.eof() {
		return nil, fmt.Errorf("yaml: the document is empty")
	}
	root, err := p.block(p.cur().indent)
	if err != nil {
		return nil, err
	}
	p.skipBlank()
	if !p.eof() {
		return nil, errAt(p.cur().num, "unexpected content (check the indentation)")
	}
	return root, nil
}

func (p *parser) eof() bool  { return p.pos >= len(p.lines) }
func (p *parser) cur() *line { return &p.lines[p.pos] }
func (p *parser) skipBlank() {
	for !p.eof() && p.cur().blank {
		p.pos++
	}
}

func (p *parser) enter(num int) error {
	p.depth++
	if p.depth > maxDepth {
		return errAt(num, "nesting deeper than %d levels", maxDepth)
	}
	return nil
}

func (p *parser) leave() { p.depth-- }

func isSeqItem(s string) bool {
	return s == "-" || strings.HasPrefix(s, "- ") || strings.HasPrefix(s, "-\t")
}

// block parses the node starting at the current line, which is at indent.
func (p *parser) block(indent int) (*node, error) {
	l := p.cur()
	if err := p.enter(l.num); err != nil {
		return nil, err
	}
	defer p.leave()
	if isSeqItem(l.text) {
		return p.sequence(indent)
	}
	if _, _, ok, err := splitKey(l.text, l.num); err != nil {
		return nil, err
	} else if ok {
		return p.mapping(indent)
	}
	// A lone scalar, for example the value of "key:" on the next line.
	p.pos++
	return p.value(l.text, indent, l.num, false)
}

func (p *parser) mapping(indent int) (*node, error) {
	m := &node{kind: kMap}
	seen := map[string]bool{}
	for {
		p.skipBlank()
		if p.eof() || p.cur().indent < indent {
			return m, nil
		}
		l := p.cur()
		if l.indent > indent {
			return nil, errAt(l.num, "unexpected indentation (multi-line values are not supported)")
		}
		if isSeqItem(l.text) {
			return nil, errAt(l.num, "a sequence item where a mapping key was expected")
		}
		key, rest, ok, err := splitKey(l.text, l.num)
		if err != nil {
			return nil, err
		}
		if !ok {
			return nil, errAt(l.num, "expected \"key: value\"")
		}
		if seen[key] {
			return nil, errAt(l.num, "duplicate key %q", key)
		}
		seen[key] = true
		p.pos++
		v, err := p.value(rest, indent, l.num, true)
		if err != nil {
			return nil, err
		}
		m.keys = append(m.keys, key)
		m.vals = append(m.vals, v)
	}
}

func (p *parser) sequence(indent int) (*node, error) {
	s := &node{kind: kSeq}
	for {
		p.skipBlank()
		if p.eof() || p.cur().indent < indent {
			return s, nil
		}
		l := p.cur()
		if l.indent > indent {
			return nil, errAt(l.num, "unexpected indentation (multi-line values are not supported)")
		}
		if !isSeqItem(l.text) {
			return s, nil // the next key of the mapping this sequence belongs to
		}
		off := 1
		for off < len(l.text) && (l.text[off] == ' ' || l.text[off] == '\t') {
			off++
		}
		rest := l.text[off:]
		var item *node
		var err error
		isKey := false
		if rest != "" && rest[0] != '#' && !isSeqItem(rest) {
			_, _, isKey, err = splitKey(rest, l.num)
			if err != nil {
				return nil, err
			}
		}
		switch {
		case rest == "" || rest[0] == '#':
			p.pos++
			item, err = p.value("", indent, l.num, false)
		case isSeqItem(rest) || isKey:
			// A nested block that starts on the item's line ("- key: v" or
			// "- - v"): it continues at the column of its first character.
			l.indent += off
			l.text = rest
			item, err = p.block(l.indent)
		default:
			p.pos++
			item, err = p.value(rest, indent, l.num, false)
		}
		if err != nil {
			return nil, err
		}
		s.items = append(s.items, item)
	}
}

// value parses what follows "key:" or "- " on a line. parent is the
// indentation of the mapping or sequence the value belongs to.
// compactSeq allows a mapping value to be a sequence at parent's
// indentation ("key:\n- a").
func (p *parser) value(rest string, parent, num int, compactSeq bool) (*node, error) {
	rest = strings.TrimLeft(rest, " \t")
	switch {
	case rest == "" || rest[0] == '#':
		p.skipBlank()
		if !p.eof() {
			l := p.cur()
			if l.indent > parent {
				return p.block(l.indent)
			}
			if compactSeq && l.indent == parent && isSeqItem(l.text) {
				if err := p.enter(l.num); err != nil {
					return nil, err
				}
				defer p.leave()
				return p.sequence(parent)
			}
		}
		return &node{kind: kNull}, nil
	case rest[0] == '|' || rest[0] == '>':
		return p.blockScalar(rest, parent, num)
	}
	return inline(rest, num)
}

// splitKey splits "key: rest". ok is false when the line is not a
// mapping entry.
func splitKey(s string, num int) (key, rest string, ok bool, err error) {
	if s == "" {
		return "", "", false, nil
	}
	switch s[0] {
	case '"', '\'':
		k, after, err := quoted(s, num)
		if err != nil {
			return "", "", false, err
		}
		after = strings.TrimLeft(after, " \t")
		if strings.HasPrefix(after, ":") && (len(after) == 1 || after[1] == ' ' || after[1] == '\t') {
			return k, after[1:], true, nil
		}
		return "", "", false, nil
	case '[', '{':
		return "", "", false, nil
	case '?':
		if len(s) == 1 || s[1] == ' ' {
			return "", "", false, errAt(num, "complex keys (?) are not supported")
		}
	}
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '#':
			if i > 0 && (s[i-1] == ' ' || s[i-1] == '\t') {
				return "", "", false, nil // a comment before any ": "
			}
		case ':':
			if i+1 == len(s) || s[i+1] == ' ' || s[i+1] == '\t' {
				k := strings.TrimRight(s[:i], " \t")
				if k == "" {
					return "", "", false, nil
				}
				if err := checkPlainStart(k, num); err != nil {
					return "", "", false, err
				}
				if k == "<<" {
					return "", "", false, errAt(num, "merge keys (<<) are not supported")
				}
				return k, s[i+1:], true, nil
			}
		}
	}
	return "", "", false, nil
}

func checkPlainStart(s string, num int) error {
	switch s[0] {
	case '&':
		return errAt(num, "anchors (&) are not supported")
	case '*':
		return errAt(num, "aliases (*) are not supported")
	case '!':
		return errAt(num, "tags (!) are not supported")
	case '%', '@', '`':
		return errAt(num, "%q cannot start a plain scalar; quote the value", s[0])
	}
	return nil
}

// inline parses a scalar or flow collection that must end on this line.
func inline(s string, num int) (*node, error) {
	switch s[0] {
	case '[', '{':
		f := &flow{s: s, num: num}
		n, err := f.value(0)
		if err != nil {
			return nil, err
		}
		if err := endOfLine(s[f.i:], num); err != nil {
			return nil, err
		}
		return n, nil
	case '"', '\'':
		v, after, err := quoted(s, num)
		if err != nil {
			return nil, err
		}
		if err := endOfLine(after, num); err != nil {
			return nil, err
		}
		return &node{kind: kString, text: v}, nil
	}
	if isSeqItem(s) {
		return nil, errAt(num, "a sequence must start on a new line")
	}
	if err := checkPlainStart(s, num); err != nil {
		return nil, err
	}
	v := stripComment(s)
	if strings.Contains(v, ": ") || strings.HasSuffix(v, ":") {
		return nil, errAt(num, "a nested mapping must start on a new line (or quote the value)")
	}
	return resolve(v, num)
}

// endOfLine accepts the rest of a line after a value: spaces, then an
// optional comment.
func endOfLine(s string, num int) error {
	t := strings.TrimLeft(s, " \t")
	if t == "" || (t[0] == '#' && len(t) < len(s)) {
		return nil
	}
	if t[0] == '#' {
		return errAt(num, "a comment must be separated from the value by a space")
	}
	return errAt(num, "unexpected %q after the value", t)
}

func stripComment(s string) string {
	for i := 1; i < len(s); i++ {
		if s[i] == '#' && (s[i-1] == ' ' || s[i-1] == '\t') {
			return strings.TrimRight(s[:i], " \t")
		}
	}
	return strings.TrimRight(s, " \t")
}

// quoted parses a single- or double-quoted scalar at the start of s and
// returns its value and what follows it.
func quoted(s string, num int) (string, string, error) {
	var b strings.Builder
	if s[0] == '\'' {
		for i := 1; i < len(s); i++ {
			if s[i] == '\'' {
				if i+1 < len(s) && s[i+1] == '\'' {
					b.WriteByte('\'')
					i++
					continue
				}
				return b.String(), s[i+1:], nil
			}
			b.WriteByte(s[i])
		}
		return "", "", errAt(num, "unterminated single-quoted string (multi-line strings are not supported)")
	}
	for i := 1; i < len(s); i++ {
		c := s[i]
		switch c {
		case '"':
			return b.String(), s[i+1:], nil
		case '\\':
			if i+1 >= len(s) {
				return "", "", errAt(num, "unterminated double-quoted string (multi-line strings are not supported)")
			}
			i++
			switch e := s[i]; e {
			case '\\', '"', '/':
				b.WriteByte(e)
			case 'b':
				b.WriteByte('\b')
			case 'f':
				b.WriteByte('\f')
			case 'n':
				b.WriteByte('\n')
			case 'r':
				b.WriteByte('\r')
			case 't', '\t':
				b.WriteByte('\t')
			case '0':
				b.WriteByte(0)
			case ' ':
				b.WriteByte(' ')
			case 'x', 'u', 'U':
				n := map[byte]int{'x': 2, 'u': 4, 'U': 8}[e]
				if i+n >= len(s) {
					return "", "", errAt(num, "short \\%c escape", e)
				}
				r, err := strconv.ParseUint(s[i+1:i+1+n], 16, 32)
				if err != nil || !utf8.ValidRune(rune(r)) {
					return "", "", errAt(num, "bad \\%c escape", e)
				}
				b.WriteRune(rune(r))
				i += n
			default:
				return "", "", errAt(num, "unsupported escape \\%c", e)
			}
		default:
			b.WriteByte(c)
		}
	}
	return "", "", errAt(num, "unterminated double-quoted string (multi-line strings are not supported)")
}

var (
	decimalInt = regexp.MustCompile(`^[-+]?[0-9]+$`)
	octalInt   = regexp.MustCompile(`^0o[0-7]+$`)
	hexInt     = regexp.MustCompile(`^0x[0-9a-fA-F]+$`)
	float      = regexp.MustCompile(`^[-+]?(\.[0-9]+|[0-9]+(\.[0-9]*)?)([eE][-+]?[0-9]+)?$`)
	special    = regexp.MustCompile(`^[-+]?\.(inf|Inf|INF)$|^\.(nan|NaN|NAN)$`)
)

// resolve types a plain scalar by the YAML 1.2 core schema.
func resolve(s string, num int) (*node, error) {
	switch s {
	case "", "~", "null", "Null", "NULL":
		return &node{kind: kNull}, nil
	case "true", "True", "TRUE":
		return &node{kind: kBool, text: "true"}, nil
	case "false", "False", "FALSE":
		return &node{kind: kBool, text: "false"}, nil
	}
	switch {
	case decimalInt.MatchString(s):
		neg := s[0] == '-'
		digits := strings.TrimLeft(strings.TrimLeft(s, "+-"), "0")
		if digits == "" {
			digits = "0"
		}
		if neg && digits != "0" {
			digits = "-" + digits
		}
		return &node{kind: kNumber, text: digits}, nil
	case octalInt.MatchString(s), hexInt.MatchString(s):
		base := 8
		if s[1] == 'x' {
			base = 16
		}
		v, err := strconv.ParseInt(s[2:], base, 64)
		if err != nil {
			return nil, errAt(num, "integer %s out of range", s)
		}
		return &node{kind: kNumber, text: strconv.FormatInt(v, 10)}, nil
	case float.MatchString(s):
		v, err := strconv.ParseFloat(s, 64)
		if err != nil || math.IsInf(v, 0) {
			return nil, errAt(num, "number %s out of range", s)
		}
		return &node{kind: kNumber, text: strconv.FormatFloat(v, 'g', -1, 64)}, nil
	case special.MatchString(s):
		return nil, errAt(num, "%s cannot be represented in JSON", s)
	}
	return &node{kind: kString, text: s}, nil
}

// blockScalar parses a literal (|) or folded (>) scalar whose header is
// on the current line (already consumed by the caller's index).
func (p *parser) blockScalar(header string, parent, num int) (*node, error) {
	style := header[0]
	chomp := byte(0) // clip
	h := header[1:]
	if h != "" && (h[0] == '-' || h[0] == '+') {
		chomp, h = h[0], h[1:]
	}
	if h != "" && h[0] >= '1' && h[0] <= '9' {
		return nil, errAt(num, "explicit indentation indicators are not supported")
	}
	if err := endOfLine(h, num); err != nil {
		return nil, err
	}
	var lines []string
	content := -1
	for !p.eof() {
		l := p.cur()
		if strings.TrimSpace(l.raw) == "" {
			lines = append(lines, "")
			p.pos++
			continue
		}
		if content < 0 {
			if l.indent <= parent {
				break
			}
			content = l.indent
		}
		if l.indent < content {
			break
		}
		lines = append(lines, strings.TrimRight(l.raw, "\r")[content:])
		p.pos++
	}
	trailing := 0
	for len(lines) > 0 && lines[len(lines)-1] == "" {
		lines = lines[:len(lines)-1]
		trailing++
	}
	var b strings.Builder
	if style == '|' {
		b.WriteString(strings.Join(lines, "\n"))
	} else {
		fold(&b, lines)
	}
	if len(lines) > 0 {
		switch chomp {
		case 0:
			b.WriteByte('\n')
		case '+':
			b.WriteString(strings.Repeat("\n", trailing+1))
		}
	} else if chomp == '+' {
		b.WriteString(strings.Repeat("\n", trailing))
	}
	return &node{kind: kString, text: b.String()}, nil
}

// fold joins the lines of a folded scalar: a single line break between
// two text lines becomes a space, empty lines become line breaks, and
// more-indented lines keep their breaks.
func fold(b *strings.Builder, lines []string) {
	first, prevMore, empties := true, false, 0
	for _, ln := range lines {
		if ln == "" {
			empties++
			continue
		}
		more := ln[0] == ' ' || ln[0] == '\t'
		switch {
		case first:
			b.WriteString(strings.Repeat("\n", empties))
		case !more && !prevMore && empties == 0:
			b.WriteByte(' ')
		case !more && !prevMore:
			b.WriteString(strings.Repeat("\n", empties))
		default:
			b.WriteString(strings.Repeat("\n", empties+1))
		}
		b.WriteString(ln)
		first, prevMore, empties = false, more, 0
	}
}

// flow parses a flow collection on one line.
type flow struct {
	s   string
	i   int
	num int
}

func (f *flow) ws() {
	for f.i < len(f.s) && (f.s[f.i] == ' ' || f.s[f.i] == '\t') {
		f.i++
	}
}

func (f *flow) peek() byte {
	if f.i < len(f.s) {
		return f.s[f.i]
	}
	return 0
}

func (f *flow) value(depth int) (*node, error) {
	if depth > maxDepth {
		return nil, errAt(f.num, "nesting deeper than %d levels", maxDepth)
	}
	f.ws()
	switch c := f.peek(); c {
	case 0:
		return nil, errAt(f.num, "unterminated flow collection (flow collections must fit on one line)")
	case '[':
		f.i++
		s := &node{kind: kSeq}
		for {
			f.ws()
			if f.peek() == ']' {
				f.i++
				return s, nil
			}
			it, err := f.value(depth + 1)
			if err != nil {
				return nil, err
			}
			s.items = append(s.items, it)
			if err := f.separator(']'); err != nil {
				return nil, err
			}
		}
	case '{':
		f.i++
		m := &node{kind: kMap}
		seen := map[string]bool{}
		for {
			f.ws()
			if f.peek() == '}' {
				f.i++
				return m, nil
			}
			k, err := f.key()
			if err != nil {
				return nil, err
			}
			if seen[k] {
				return nil, errAt(f.num, "duplicate key %q", k)
			}
			seen[k] = true
			f.ws()
			var v *node
			if f.peek() == ':' {
				f.i++
				f.ws()
				if c := f.peek(); c == ',' || c == '}' {
					v = &node{kind: kNull}
				} else if v, err = f.value(depth + 1); err != nil {
					return nil, err
				}
			} else {
				v = &node{kind: kNull}
			}
			m.keys = append(m.keys, k)
			m.vals = append(m.vals, v)
			if err := f.separator('}'); err != nil {
				return nil, err
			}
		}
	case '"', '\'':
		v, after, err := quoted(f.s[f.i:], f.num)
		if err != nil {
			return nil, err
		}
		f.i = len(f.s) - len(after)
		return &node{kind: kString, text: v}, nil
	case ']', '}', ',':
		return nil, errAt(f.num, "unexpected %q in a flow collection", c)
	default:
		start := f.i
		for f.i < len(f.s) {
			c := f.s[f.i]
			if c == ',' || c == '[' || c == ']' || c == '{' || c == '}' {
				break
			}
			if c == ':' && (f.i+1 == len(f.s) || strings.IndexByte(" \t,]}", f.s[f.i+1]) >= 0) {
				break
			}
			if c == '#' && f.i > start && (f.s[f.i-1] == ' ' || f.s[f.i-1] == '\t') {
				return nil, errAt(f.num, "unterminated flow collection (flow collections must fit on one line)")
			}
			f.i++
		}
		v := strings.TrimRight(f.s[start:f.i], " \t")
		if v == "" {
			return nil, errAt(f.num, "empty value in a flow collection")
		}
		if err := checkPlainStart(v, f.num); err != nil {
			return nil, err
		}
		return resolve(v, f.num)
	}
}

// key parses a flow mapping key: a quoted or plain scalar, as a string.
func (f *flow) key() (string, error) {
	f.ws()
	switch f.peek() {
	case '"', '\'':
		v, after, err := quoted(f.s[f.i:], f.num)
		if err != nil {
			return "", err
		}
		f.i = len(f.s) - len(after)
		return v, nil
	case '[', '{':
		return "", errAt(f.num, "complex keys are not supported")
	}
	start := f.i
	for f.i < len(f.s) {
		c := f.s[f.i]
		if c == ',' || c == '}' || c == ']' || c == '[' || c == '{' {
			break
		}
		if c == ':' && (f.i+1 == len(f.s) || strings.IndexByte(" \t,]}", f.s[f.i+1]) >= 0) {
			break
		}
		f.i++
	}
	k := strings.TrimRight(f.s[start:f.i], " \t")
	if k == "" {
		return "", errAt(f.num, "empty key in a flow mapping")
	}
	if err := checkPlainStart(k, f.num); err != nil {
		return "", err
	}
	return k, nil
}

// separator consumes the "," between items, or leaves the closing
// bracket for the caller.
func (f *flow) separator(closer byte) error {
	f.ws()
	switch f.peek() {
	case ',':
		f.i++
		return nil
	case closer:
		return nil
	case 0:
		return errAt(f.num, "unterminated flow collection (flow collections must fit on one line)")
	default:
		return errAt(f.num, "expected ',' or %q in a flow collection, got %q", closer, f.peek())
	}
}
