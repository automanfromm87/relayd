package protocol

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"runtime"
	"strings"
	"testing"
)

func TestCodecRoundTrip(t *testing.T) {
	codec := NewCodec()
	cases := []Envelope{
		{Kind: KindData},
		{Kind: KindDelta, Header: Header{MessageID: "m-1", StreamID: 7, Seq: 42, IsFinal: true, ContentType: ContentJSON}, Payload: []byte(`{"a":1}`)},
		{Kind: KindHello, Payload: []byte(`{"token":"x"}`)},
		{Kind: KindClose, Header: Header{StreamID: 3, Target: "echo", Method: "echo", AgentID: "agent-ü"}},
		{Kind: KindOpen, Header: Header{StreamID: 9, Flags: 0x80, Ext: []Extension{{Type: 0x0001, Value: []byte("end-to-end")}, {Type: ExtSubject, Value: []byte("spiffe://x")}, {Type: 0x0002}}}},
		{Kind: KindWindowUpdate, Header: Header{StreamID: 5, Seq: 1 << 20}},
		{Kind: KindGoAway, Payload: NewErrorInfo(CodeShuttingDown, "bye").Payload()},
		{Kind: KindData, Payload: bytes.Repeat([]byte("x"), 3*payloadChunk+17)},
	}
	for _, want := range cases {
		var buf bytes.Buffer
		if err := codec.Encode(&buf, &want); err != nil {
			t.Fatalf("encode %v: %v", want.Kind, err)
		}
		if buf.Len() != want.WireSize() {
			t.Fatalf("%v: wire size %d, WireSize() %d", want.Kind, buf.Len(), want.WireSize())
		}
		got, err := codec.Decode(&buf)
		if err != nil {
			t.Fatalf("decode %v: %v", want.Kind, err)
		}
		if got.Kind != want.Kind || !got.Header.Equal(want.Header) || !bytes.Equal(got.Payload, want.Payload) {
			t.Fatalf("round trip mismatch: got %+v, want %+v", got.Header, want.Header)
		}
	}
}

func TestCodecRejectsBadFrames(t *testing.T) {
	codec := NewCodec()
	frame := func() []byte {
		var buf bytes.Buffer
		_ = codec.Encode(&buf, &Envelope{Kind: KindPing})
		return buf.Bytes()
	}
	raw := frame()
	raw[0] = 'X'
	if _, err := codec.Decode(bytes.NewReader(raw)); !errors.Is(err, ErrBadMagic) {
		t.Fatalf("bad magic: got %v", err)
	}
	raw = frame()
	raw[2] = 1 // a v1 peer
	if _, err := codec.Decode(bytes.NewReader(raw)); !errors.Is(err, ErrUnsupportedVersion) {
		t.Fatalf("v1 frame: got %v, want ErrUnsupportedVersion", err)
	}
	raw = frame()
	raw[3] = 99
	if _, err := codec.Decode(bytes.NewReader(raw)); !errors.Is(err, ErrUnknownKind) {
		t.Fatalf("unknown kind: got %v", err)
	}
	small := &Codec{MaxHeaderBytes: 1024, MaxPayloadBytes: 16}
	if err := small.Encode(&bytes.Buffer{}, &Envelope{Kind: KindData, Payload: make([]byte, 17)}); !errors.Is(err, ErrFrameTooLarge) {
		t.Fatalf("oversize encode: got %v", err)
	}
	// A truncated frame is not a clean end of stream.
	raw = frame()
	if _, err := codec.Decode(bytes.NewReader(raw[:len(raw)-1])); !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Fatalf("truncated frame: got %v, want io.ErrUnexpectedEOF", err)
	}
	if _, err := codec.Decode(bytes.NewReader(nil)); !errors.Is(err, io.EOF) {
		t.Fatalf("empty stream: got %v, want io.EOF", err)
	}
}

// A declared payload length is rejected before allocation when it is
// over the limit, and is never allocated up front when it is under.
func TestDecodeDoesNotTrustDeclaredLength(t *testing.T) {
	head, err := EncodeHeader(Header{})
	if err != nil {
		t.Fatal(err)
	}
	prefix := make([]byte, PrefixLen)
	copy(prefix, []byte{magic0, magic1, Version, byte(KindHello)})
	binary.BigEndian.PutUint32(prefix[4:], uint32(len(head)))
	binary.BigEndian.PutUint32(prefix[8:], 16<<20)
	frame := append(append(prefix, head...), "abc"...)

	limited := &Codec{MaxHeaderBytes: 4096, MaxPayloadBytes: 8192}
	if _, err := limited.Decode(bytes.NewReader(frame)); !errors.Is(err, ErrFrameTooLarge) {
		t.Fatalf("declared 16MiB under an 8KiB limit: got %v", err)
	}
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	_, err = NewCodec().Decode(bytes.NewReader(frame))
	runtime.ReadMemStats(&after)
	if !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Fatalf("truncated declared payload: got %v", err)
	}
	if grew := after.TotalAlloc - before.TotalAlloc; grew > 1<<20 {
		t.Fatalf("decoder allocated %d bytes for a 3-byte payload declared as 16MiB", grew)
	}
}

func TestDecodeHeaderStrictness(t *testing.T) {
	b, err := EncodeHeader(Header{MessageID: "m", StreamID: 1, Ext: []Extension{{Type: 7, Value: []byte("v")}}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := DecodeHeader(append(append([]byte(nil), b...), 0x00)); !errors.Is(err, ErrInvalidHeader) {
		t.Fatalf("trailing bytes: got %v", err)
	}
	if _, err := DecodeHeader(b[:len(b)-1]); !errors.Is(err, ErrInvalidHeader) {
		t.Fatalf("truncated extension: got %v", err)
	}
	h, err := DecodeHeader(b)
	if err != nil {
		t.Fatal(err)
	}
	if v, ok := h.Extension(7); !ok || string(v) != "v" {
		t.Fatalf("unknown extension must be preserved, got %v %v", v, ok)
	}
}

func TestStripReservedDoesNotMutateOriginal(t *testing.T) {
	orig := Header{Ext: []Extension{{Type: 1, Value: []byte("a")}, {Type: ExtSubject, Value: []byte("forged")}}}
	cp := orig
	cp.StripReserved()
	if len(cp.Ext) != 1 || cp.Ext[0].Type != 1 {
		t.Fatalf("strip: %+v", cp.Ext)
	}
	if len(orig.Ext) != 2 || orig.Ext[1].Type != ExtSubject {
		t.Fatalf("original mutated: %+v", orig.Ext)
	}
	cp.SetExtension(ExtSubject, []byte("real"))
	if v, _ := cp.Extension(ExtSubject); string(v) != "real" {
		t.Fatalf("set extension: %q", v)
	}
}

func TestErrorInfo(t *testing.T) {
	info := ParseErrorInfo(NewErrorInfo(CodeRateLimited, "slow down").Payload())
	if info.Code != CodeRateLimited || !info.Retryable || info.Message != "slow down" {
		t.Fatalf("parse: %+v", info)
	}
	legacy := ParseErrorInfo([]byte("unknown stream"))
	if legacy.Code != CodeUnknown || legacy.Message != "unknown stream" {
		t.Fatalf("legacy text payload: %+v", legacy)
	}
	long := ParseErrorInfo([]byte(strings.Repeat("x", 10000)))
	if len(long.Message) > maxLegacyMessage {
		t.Fatalf("legacy message not truncated: %d", len(long.Message))
	}
	if ParseErrorInfo(nil).Code != CodeUnknown {
		t.Fatal("empty payload must parse as unknown")
	}
}

func TestHelloRoundTrip(t *testing.T) {
	f, err := HelloFrame(Hello{Token: "t", Agent: "test/1", Settings: Settings{MaxStreams: 7}})
	if err != nil {
		t.Fatal(err)
	}
	h, err := ParseHello(f.Payload)
	if err != nil || h.Token != "t" || h.MaxStreams != 7 {
		t.Fatalf("hello: %+v %v", h, err)
	}
	// Unknown fields are ignored: new peers can add settings.
	if _, err := ParseHello([]byte(`{"token":"t","future_field":{"x":1}}`)); err != nil {
		t.Fatalf("unknown hello field must be ignored: %v", err)
	}
	s := Settings{StreamWindowBytes: 1}.WithDefaults()
	if s.StreamWindowBytes != MinStreamWindowBytes || s.MaxPayloadBytes != DefaultMaxPayloadBytes || s.MaxStreams != DefaultMaxStreams {
		t.Fatalf("defaults: %+v", s)
	}
}

func FuzzDecodeRoundTrip(f *testing.F) {
	codec := NewCodec()
	var buf bytes.Buffer
	_ = codec.Encode(&buf, &Envelope{Kind: KindData, Header: Header{MessageID: "m", Method: "x", StreamID: 1, Seq: 2, IsFinal: true, Ext: []Extension{{Type: 3, Value: []byte("v")}}}, Payload: []byte("hi")})
	f.Add(buf.Bytes())
	f.Fuzz(func(t *testing.T, b []byte) {
		c := &Codec{MaxHeaderBytes: 4096, MaxPayloadBytes: 4096}
		env, err := c.Decode(bytes.NewReader(b))
		if err != nil {
			return
		}
		var out bytes.Buffer
		if err := c.Encode(&out, env); err != nil {
			t.Fatalf("re-encode of decoded frame failed: %v", err)
		}
		env2, err := c.Decode(&out)
		if err != nil {
			t.Fatalf("decode of re-encoded frame failed: %v", err)
		}
		if env2.Kind != env.Kind || !env2.Header.Equal(env.Header) || !bytes.Equal(env2.Payload, env.Payload) {
			t.Fatal("round trip mismatch")
		}
	})
}
