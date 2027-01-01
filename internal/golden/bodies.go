// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.

package golden

import (
	"bufio"
	"bytes"
	"compress/flate"
	"compress/gzip"
	"compress/zlib"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"hash/crc32"
	"io"
	"math/rand/v2"
	"slices"
	"strings"

	"github.com/gsoultan/gwaf/internal/body"
)

// WriteBodies records what each body parser makes of generated bodies.
//
//	gwaf-golden-bodies 1
//	b <what> <limits> <bytes>      limits is s for small ones and l for large
//	<kind> <path> <bytes>          for each thing the parser handed out
//	error <text>                   when it gave up
//
// What follows a "b" line depends on what it asks; see describeBody.
func WriteBodies(w io.Writer, opts Options) error {
	bw := bufio.NewWriterSize(w, 1<<20)
	fmt.Fprintln(bw, "gwaf-golden-bodies 1")
	rng := rand.New(rand.NewPCG(opts.Seed, 0x626f6479))
	g := &bodyGen{rng: rng}
	for range opts.Mutations / 40 {
		for _, what := range bodyKinds {
			src := g.make(what)
			for range rng.IntN(4) {
				src = mutateOnce(rng, src, nil)
			}
			small := rng.IntN(4) == 0
			size := "l"
			if small {
				size = "s"
			}
			fmt.Fprintf(bw, "b %s %s %s\n", what, size, hexOf(src))
			describeBody(bw, what, src, small)
		}
	}
	return bw.Flush()
}

var bodyKinds = []string{
	"form", "json", "xml", "multipart", "text", "protobuf", "grpc", "base64", "sniff", "header",
	"gzip", "zlib", "deflate",
}

func describeBody(w io.Writer, what string, src []byte, small bool) {
	limits := body.Limits{MaxFields: 1000, MaxValueLen: 2 << 20, MaxTotalSize: 1 << 20}
	if small {
		limits = body.Limits{MaxFields: 9, MaxValueLen: 40, MaxTotalSize: 300}
	}
	var p body.Parser
	p.Reset(limits)
	event := func(kind string, name, value []byte) {
		fmt.Fprintf(w, "%s %s %s\n", kind, hexOf(name), hexOf(value))
	}
	emit := func(name, value []byte, kind body.Kind) bool {
		if kind == body.KindKey {
			event("name", name, value)
		} else {
			event("value", name, value)
		}
		return true
	}
	text := func(name, value []byte, _ body.Kind) bool {
		event("text", name, value)
		return true
	}
	failed := func(err error) {
		if err != nil {
			fmt.Fprintf(w, "error %s\n", strings.TrimPrefix(err.Error(), "body: "))
		}
	}

	switch what {
	case "form":
		failed(p.ParseForm(src, emit))
	case "json":
		failed(p.ParseJSON(src, emit))
	case "xml":
		failed(p.ParseXML(src, emit))
	case "multipart":
		// What the transaction does with each part.
		onPart := func(info body.PartInfo) bool {
			if len(info.ContentType) > 0 {
				event("header", []byte("content-type"), info.ContentType)
			}
			if len(info.Charset) > 0 {
				event("header", []byte("charset"), info.Charset)
			}
			return true
		}
		failed(p.ParseMultipart(src, []byte("X"), onPart, func(name, value []byte, kind body.Kind) bool {
			if kind == body.KindKey {
				return emit(name, value, kind)
			}
			if bytes.HasSuffix(name, []byte(".filename")) {
				event("file", name, value)
			}
			if body.IsBinary(value) {
				p.ExtractText(slices.Clone(name), value, text)
				return true
			}
			return emit(name, value, kind)
		}))
	case "text":
		fmt.Fprintf(w, "binary %d\n", bit(body.IsBinary(src)))
		p.ExtractText([]byte("body"), src, text)
		if n := body.SerializedStreamPrefix(src); n > 0 {
			fmt.Fprintf(w, "stream %d\n", n)
		}
	case "protobuf":
		fmt.Fprintf(w, "message %d\n", bit(p.ParseProtobuf(nil, src, emit)))
	case "grpc":
		if !body.IsGRPCFramed(src) {
			fmt.Fprintln(w, "not framed")
			return
		}
		// The compressed frames come back empty, which shows where they were.
		frames, _, _ := body.UnframeGRPC(nil, src, body.EncodingNone, 1<<20)
		for _, f := range frames {
			fmt.Fprintf(w, "frame %d %s\n", bit(f.Compressed), hexOf(f.Payload))
		}
	case "base64":
		fmt.Fprintf(w, "is %d %d\n", bit(body.IsBase64(src)), bit(body.IsBase64Body(src)))
		if b, ok := body.DecodeBase64(nil, src); ok {
			fmt.Fprintf(w, "decoded %s\n", hexOf(b))
		}
		if b, ok := body.IsBase64Text(nil, src); ok {
			fmt.Fprintf(w, "text %s\n", hexOf(b))
		}
	case "sniff":
		fmt.Fprintf(w, "json %d xml %d gzip %d\n",
			bit(body.SniffJSON(src)), bit(body.SniffXML(src)), bit(body.SniffGzip(src)))
		if b, ok := body.SniffMultipart(src); ok {
			fmt.Fprintf(w, "boundary %s\n", hexOf(b))
		}
	case "header":
		h := string(src)
		fmt.Fprintf(w, "content %d encoding %s grpc %s\n",
			body.DetectContent(h), body.DetectEncoding(h), body.DetectGRPCEncoding(h))
		if b, ok := body.Boundary(h); ok {
			fmt.Fprintf(w, "boundary %s\n", hexOf(b))
		}
	case "gzip", "zlib", "deflate":
		limit := 1 << 20
		if small {
			limit = 100
		}
		out, err := body.Decompress(nil, src, body.DetectEncoding(what), limit)
		switch {
		case errors.Is(err, body.ErrDecompressionBomb):
			fmt.Fprintln(w, "too large")
		case err != nil:
			fmt.Fprintln(w, "corrupt")
		default:
			fmt.Fprintf(w, "inflated %d %016x\n", len(out), sum(out))
		}
	}
}

// bodyGen makes bodies that are nearly right, which is what finds the places
// two parsers differ. What is made right is broken by the caller.
type bodyGen struct{ rng *rand.Rand }

func (g *bodyGen) pick(from []string) string { return from[g.rng.IntN(len(from))] }

func (g *bodyGen) join(from []string, n int) []byte {
	var b []byte
	for range g.rng.IntN(n) {
		b = append(b, g.pick(from)...)
	}
	return b
}

func (g *bodyGen) word() string {
	return g.pick([]string{
		"a", "name", "id", "x.filename", "__proto__", "é", "hello world", "1=1", "' or 1=1--",
		"", "0", "<script>", strings.Repeat("k", 50), strings.Repeat("long", 70),
	})
}

func (g *bodyGen) make(what string) []byte {
	switch what {
	case "form":
		return g.join([]string{
			"a", "b", "=", "=", "&", "&", ";", "+", "%20", "%3d", "%", "%4", "%zz", "%00", "name",
			g.word(), "é",
		}, 40)
	case "json":
		if g.rng.IntN(3) == 0 {
			return g.join([]string{
				"{", "}", "[", "]", ",", ":", "\"", "\"a\"", "\"b\":", " ", "\n", "true", "null",
				"fals", "-", "0", "12", ".5", "e+1", "\\", "\\u00e9", "\\ud83d\\ude00", "\\ud83d",
			}, 20)
		}
		return g.json(0)
	case "xml":
		if g.rng.IntN(12) == 0 {
			return bytes.Repeat([]byte("<a>"), 28+g.rng.IntN(8))
		}
		return g.join([]string{
			"<a>", "</a>", "<b x='1'>", "<b x=\"y\" z=2/>", "</b>", "<", ">", "/", "=", "'", "\"",
			" ", "text", "<!-- c -->", "<!--", "<![CDATA[x<y]]>", "<![CDATA[", "]]>", "<?xml?>",
			"<!DOCTYPE a [<!ENTITY b SYSTEM \"c\">]>", "<!", "<?", "&lt;", "ns:n", g.word(),
		}, 24)
	case "multipart":
		return g.multipart()
	case "text":
		return g.binary()
	case "protobuf":
		return g.proto(0)
	case "grpc":
		var b []byte
		for range g.rng.IntN(5) {
			p := g.binary()
			b = append(b, byte(g.rng.IntN(8)/6))
			b = binary.BigEndian.AppendUint32(b, uint32(len(p)))
			b = append(b, p...)
		}
		return b
	case "base64":
		b := g.binary()
		if g.rng.IntN(2) == 0 {
			b = []byte(g.word() + g.word())
		}
		enc := []*base64.Encoding{
			base64.StdEncoding, base64.RawStdEncoding, base64.URLEncoding, base64.RawURLEncoding,
		}[g.rng.IntN(4)]
		return []byte(enc.EncodeToString(b))
	case "sniff":
		return g.join([]string{
			" ", "\n", "{", "[", "<", "<?xml", "<!DOCTYPE", "<a", "<a>", "<ns:a b", ">", "-", "1",
			"\x1f\x8b\x08", "--", "--X\r\n", "--bound ary \n", "content-Disposition:", "\r\n", "--\n",
			"<" + strings.Repeat("n", 60+g.rng.IntN(8)),
		}, 8)
	case "header":
		return g.join([]string{
			"application/", "text/", "json", "xml", "+json", "+xml", "x-www-form-urlencoded", ";",
			" ", "\t", "multipart/form-data", "; boundary=", "boundary=", "\"X Y\"", "\"a\\\"b\"",
			"abc", ",", "gzip", "x-gzip", "GZIP", "br", "deflate", "identity", "zlib", "charset=utf-8",
			"xboundary=z", "boundary = q", "zstd", "brotli",
		}, 8)
	default:
		return g.compress(what)
	}
}

func (g *bodyGen) json(depth int) []byte {
	space := func() string { return g.pick([]string{"", "", "", " ", "\n\t"}) }
	quoted := func() string {
		s := g.word()
		if g.rng.IntN(4) == 0 {
			s += g.pick([]string{"\\n", "\\\"", "\\u0041", "\\ud83d\\ude00", "\\udc00x", "\\/", "\\x", "\x01"})
		}
		return "\"" + s + "\""
	}
	if g.rng.IntN(40) == 0 {
		n := 28 + g.rng.IntN(8)
		return []byte(strings.Repeat("[", n) + "1" + strings.Repeat("]", n))
	}
	if depth < 4 {
		n := g.rng.IntN(5)
		switch g.rng.IntN(3) {
		case 0:
			b := []byte("{" + space())
			for i := range n {
				if i > 0 {
					b = append(b, ","+space()...)
				}
				b = append(append(b, quoted()+space()+":"+space()...), g.json(depth+1)...)
			}
			return append(b, space()+"}"...)
		case 1:
			b := []byte("[" + space())
			for i := range n {
				if i > 0 {
					b = append(b, ","+space()...)
				}
				b = append(b, g.json(depth+1)...)
			}
			return append(b, space()+"]"...)
		}
	}
	if g.rng.IntN(2) == 0 {
		return []byte(quoted())
	}
	return []byte(g.pick([]string{"true", "false", "null", "0", "-1.5e10", "12", "01", "1.", "1e", "-"}))
}

func (g *bodyGen) multipart() []byte {
	nl := g.pick([]string{"\r\n", "\r\n", "\n"})
	b := []byte(g.pick([]string{"", "", "", "preamble", "x--X"}) + nl)
	if g.rng.IntN(2) == 0 {
		b = nil
	}
	for range g.rng.IntN(4) {
		b = append(b, "--X"+g.pick([]string{"", "", "", " ", "\t", "y"})+nl...)
		for range g.rng.IntN(4) {
			b = append(b, g.pick([]string{
				"Content-Disposition: form-data; name=\"a\"",
				"content-disposition: form-data; name=b; filename=\"x.php\"",
				"Content-Disposition: form-data; name=\"q\\\"r\"; filename*=UTF-8''a%2ephp",
				"Content-Disposition: form-data; filename*=%41; filename=A",
				"Content-Disposition: form-data; filename*=UTF-8''%00" + g.word(),
				"Content-Disposition: form-data; name = " + g.word(),
				"Content-Disposition: attachment; xname=1;name",
				"Content-Type: text/html; charset=\"utf-7\"",
				"Content-Type: image/png",
				"Content-Type",
				"",
			})+nl...)
		}
		b = append(b, nl...)
		if g.rng.IntN(3) == 0 {
			b = append(b, g.binary()...)
		} else {
			b = append(b, g.word()...)
		}
		b = append(b, nl...)
	}
	return append(b, g.pick([]string{"--X--", "--X--" + nl, "--X", ""})...)
}

func (g *bodyGen) binary() []byte {
	var b []byte
	for range g.rng.IntN(8) {
		switch g.rng.IntN(7) {
		case 0:
			for range g.rng.IntN(20) {
				b = append(b, byte(g.rng.IntN(256)))
			}
		case 1:
			for _, c := range []byte("<script>alert(1)</script>") {
				b = append(b, c, 0)
			}
		case 2:
			b = append(b, 0xac, 0xed, 0, 5)
		case 3:
			b = append(b, 0xff, 1, 0x32, 1, 2, 0, 1, 0, 0, 0, 0xff, 0xff, 0xff, 0xff, 1, 0, 0, 0, 0, 0, 0, 0)
		case 4:
			b = append(b, 0, 0xff, 0xfe)
		default:
			b = append(b, g.word()...)
		}
	}
	if g.rng.IntN(300) == 0 {
		b = bytes.Repeat([]byte("printable\x00"), 300)
	}
	return b
}

func (g *bodyGen) proto(depth int) []byte {
	var b []byte
	for range g.rng.IntN(5) {
		number := uint64(1 + g.rng.IntN(20))
		switch g.rng.IntN(7) {
		case 0:
			b = binary.AppendUvarint(append(b, binary.AppendUvarint(nil, number<<3)...), g.rng.Uint64()>>g.rng.IntN(64))
		case 1:
			b = append(append(b, byte(number<<3|1)), "12345678"...)
		case 2:
			b = append(append(b, byte(number<<3|5)), "1234"...)
		default:
			v := []byte(g.word())
			switch {
			case g.rng.IntN(5) == 0:
				v = g.binary()
			case depth < 20 && g.rng.IntN(2) == 0:
				v = g.proto(depth + 1)
			}
			b = binary.AppendUvarint(b, number<<3|2)
			b = append(binary.AppendUvarint(b, uint64(len(v))), v...)
		}
	}
	if depth == 0 && g.rng.IntN(20) == 0 {
		for range 20 {
			b = append(binary.AppendUvarint([]byte{0x0a}, uint64(len(b))), b...)
		}
	}
	return b
}

func (g *bodyGen) compress(how string) []byte {
	var plain []byte
	// Past 32 KiB, the farthest DEFLATE refers back, only now and then.
	most := 2 << 10
	if g.rng.IntN(20) == 0 {
		most = 100 << 10
	}
	for range g.rng.IntN(30) {
		switch g.rng.IntN(4) {
		case 0:
			plain = append(plain, g.binary()...)
		case 1:
			plain = append(plain, bytes.Repeat([]byte(g.word()), g.rng.IntN(200))...)
		case 2:
			if n := len(plain); n > 0 {
				plain = append(plain, plain[g.rng.IntN(n):]...)
			}
		default:
			plain = append(plain, g.word()...)
		}
		if len(plain) > most {
			break
		}
	}
	level := []int{flate.NoCompression, flate.BestSpeed, flate.DefaultCompression, flate.HuffmanOnly}[g.rng.IntN(4)]
	var b bytes.Buffer
	var w io.WriteCloser
	switch {
	case how == "gzip":
		z, _ := gzip.NewWriterLevel(&b, level)
		if g.rng.IntN(2) == 0 {
			z.Name, z.Comment, z.Extra = "n", "c", []byte("extra")
		}
		w = z
	case how == "zlib" || g.rng.IntN(2) == 0:
		w, _ = zlib.NewWriterLevel(&b, level)
	default:
		w, _ = flate.NewWriter(&b, level)
	}
	_, _ = w.Write(plain)
	_ = w.Close()
	if how == "gzip" && g.rng.IntN(4) == 0 {
		b.Write(b.Bytes())
	}
	if how == "gzip" && g.rng.IntN(10) == 0 {
		// A checksum of the header, which Go's writer never adds.
		h := b.Bytes()
		if h[3] == 0 {
			h[3] = 1 << 1
			sum := uint16(crc32.ChecksumIEEE(h[:10])) + uint16(g.rng.IntN(2))
			return slices.Insert(h, 10, byte(sum), byte(sum>>8))
		}
	}
	if how != "gzip" && g.rng.IntN(50) == 0 {
		// A zlib header that asks for a dictionary.
		copy(b.Bytes(), "\x78\xbb")
	}
	return b.Bytes()
}
