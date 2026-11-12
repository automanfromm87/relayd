package yaml

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"
)

func decode(t *testing.T, src string) any {
	t.Helper()
	out, err := ToJSON([]byte(src))
	if err != nil {
		t.Fatalf("ToJSON: %v\n%s", err, src)
	}
	var v any
	if err := json.Unmarshal(out, &v); err != nil {
		t.Fatalf("invalid JSON %s: %v", out, err)
	}
	return v
}

func jsonValue(t *testing.T, s string) any {
	t.Helper()
	var v any
	if err := json.Unmarshal([]byte(s), &v); err != nil {
		t.Fatal(err)
	}
	return v
}

func TestConfigShapedDocument(t *testing.T) {
	src := `
# relayd example
---
listen_addr: ":9000"     # a quoted string
admin:
  addr: 127.0.0.1:9090
  pprof: false
auth:
  tokens:
  - subject: agent-a
    sha256: "4c5dc9b7"
  -   subject: 'agent-b'
      sha256: '00''11'
targets:
  echo: echo:9001
  llm:
    url: https://llm.internal:8443/v1
    max_conns: 8
    headers: [anthropic-version, "x-ratelimit-*"]
    methods: {chat: POST /chat/completions, "models": GET /models}
allow_targets:
  - echo
  - llm
empty:
nested:
  - - a
    - b
  - []
  - {}
limits: {stream_opens_per_second: 2.5, max_buffered_bytes: 0x10, burst: 0o17, neg: -3}
flags: [true, False, null, ~, yes, "true"]
...
`
	want := `{
  "listen_addr": ":9000",
  "admin": {"addr": "127.0.0.1:9090", "pprof": false},
  "auth": {"tokens": [{"subject": "agent-a", "sha256": "4c5dc9b7"}, {"subject": "agent-b", "sha256": "00'11"}]},
  "targets": {
    "echo": "echo:9001",
    "llm": {"url": "https://llm.internal:8443/v1", "max_conns": 8,
            "headers": ["anthropic-version", "x-ratelimit-*"],
            "methods": {"chat": "POST /chat/completions", "models": "GET /models"}}
  },
  "allow_targets": ["echo", "llm"],
  "empty": null,
  "nested": [["a", "b"], [], {}],
  "limits": {"stream_opens_per_second": 2.5, "max_buffered_bytes": 16, "burst": 15, "neg": -3},
  "flags": [true, false, null, null, "yes", "true"]
}`
	if got := decode(t, src); !reflect.DeepEqual(got, jsonValue(t, want)) {
		g, _ := json.MarshalIndent(got, "", "  ")
		t.Fatalf("got %s", g)
	}
}

func TestScalars(t *testing.T) {
	for in, want := range map[string]string{
		`a: 007`:                        `{"a": 7}`,
		`a: +5`:                         `{"a": 5}`,
		`a: -0`:                         `{"a": 0}`,
		`a: 1e3`:                        `{"a": 1000}`,
		`a: .5`:                         `{"a": 0.5}`,
		`a: 1.2.3`:                      `{"a": "1.2.3"}`,
		`a: on`:                         `{"a": "on"}`,
		`a: a#b`:                        `{"a": "a#b"}`,
		`a: x # comment`:                `{"a": "x"}`,
		`a: http://h:1/p?q=1`:           `{"a": "http://h:1/p?q=1"}`,
		`a: "tab\there \u00e9"`:         `{"a": "tab\there é"}`,
		`a: 'it''s'`:                    `{"a": "it's"}`,
		`"quoted key": 1`:               `{"quoted key": 1}`,
		`a:b: c`:                        `{"a:b": "c"}`,
		`{"json": [1, {"x": null}]}`:    `{"json": [1, {"x": null}]}`,
		`a: [https://x.y/z, {k: v, n}]`: `{"a": ["https://x.y/z", {"k": "v", "n": null}]}`,
		`a: [1, 2,]`:                    `{"a": [1, 2]}`,
		`a:
  b`: `{"a": "b"}`,
	} {
		if got := decode(t, in); !reflect.DeepEqual(got, jsonValue(t, want)) {
			t.Errorf("%q: got %v, want %s", in, got, want)
		}
	}
}

func TestBlockScalars(t *testing.T) {
	src := `literal: |
  line one
    indented
  # not a comment

clip: >
  folded
  text

  new paragraph
    kept
  end
strip: |-
  no newline

keep: |+
  kept

items:
- |
  in a sequence
last: x
`
	got := decode(t, src).(map[string]any)
	for k, want := range map[string]string{
		"literal": "line one\n  indented\n# not a comment\n",
		"clip":    "folded text\nnew paragraph\n  kept\nend\n",
		"strip":   "no newline",
		"keep":    "kept\n\n",
		"last":    "x",
	} {
		if got[k] != want {
			t.Errorf("%s = %q, want %q", k, got[k], want)
		}
	}
	if items := got["items"].([]any); len(items) != 1 || items[0] != "in a sequence\n" {
		t.Errorf("items = %q", items)
	}
}

func TestRejected(t *testing.T) {
	for name, tc := range map[string]struct{ src, msg string }{
		"tab indentation":     {"a:\n\tb: 1", "line 2: tabs"},
		"anchor":              {"a: &x 1", "anchors"},
		"alias":               {"a: *x", "aliases"},
		"tag":                 {"a: !!str 1", "tags"},
		"merge key":           {"<<: {a: 1}", "merge keys"},
		"complex key":         {"? a\n: b", "complex keys"},
		"directive":           {"%YAML 1.2\n---\na: 1", "directives"},
		"two documents":       {"a: 1\n---\nb: 2", "line 2: several documents"},
		"after the end":       {"a: 1\n...\nb: 2", "after the end"},
		"duplicate key":       {"a: 1\nb: 2\na: 3", "line 3: duplicate key \"a\""},
		"duplicate flow key":  {"a: {x: 1, x: 2}", "duplicate key"},
		"multi-line plain":    {"a: one\n  two", "line 2: unexpected indentation"},
		"multi-line quoted":   {"a: \"one\n  two\"", "unterminated"},
		"multi-line flow":     {"a: [1,\n  2]", "unterminated flow"},
		"inline mapping":      {"a: b: c", "nested mapping"},
		"inline sequence":     {"a: - b", "sequence must start"},
		"bad indentation":     {"a:\n    b: 1\n  c: 2", "line 3: unexpected"},
		"item in mapping":     {"a: 1\n- b", "sequence item"},
		"empty":               {"# nothing\n", "empty"},
		"infinity":            {"a: .inf", "JSON"},
		"comment needs space": {`a: "x"#c`, "separated"},
		"bad escape":          {`a: "\q"`, "escape"},
		"indent indicator":    {"a: |2\n   x", "indentation indicators"},
		"deep nesting":        {"a: " + strings.Repeat("[", 100) + strings.Repeat("]", 100), "nesting"},
	} {
		_, err := ToJSON([]byte(tc.src))
		if err == nil || !strings.Contains(err.Error(), tc.msg) {
			t.Errorf("%s: got %v, want an error containing %q", name, err, tc.msg)
		}
	}
}

func TestDocumentMarkersAndLineEndings(t *testing.T) {
	src := "\uFEFF# header\r\n--- # start\r\na: 1\r\nb:\r\n- x\r\n... # end\r\n"
	if got := decode(t, src); !reflect.DeepEqual(got, jsonValue(t, `{"a": 1, "b": ["x"]}`)) {
		t.Fatalf("got %v", got)
	}
}
