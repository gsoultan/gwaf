// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

package xss

import "testing"

// TestInertSVGIsNotAnAttack pins the false positive that refused every logo
// upload: an <svg> element was priced as executing on its own, so a drawing
// made of nothing but shapes convicted at full weight. SVG executes through
// what it carries — a script element, a handler, a javascript: link, an
// animation that rewrites an href — and each of those is a signal of its own.
//
// The attack half is the SVG-borne XSS vectors from the PortSwigger XSS cheat
// sheet and the DOMPurify/mXSS bypass write-ups, so the change to the <svg>
// weight cannot pass by detecting less.
func TestInertSVGIsNotAnAttack(t *testing.T) {
	d := New()
	inert := map[string]string{
		"logo":          `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24"><path d="M12 2 L22 22 H2 Z"/></svg>`,
		"figma export":  `<svg width="32" height="32" viewBox="0 0 32 32" fill="none" xmlns="http://www.w3.org/2000/svg"><rect width="32" height="32" rx="6" fill="#1E293B"/><circle cx="16" cy="16" r="6" fill="#38BDF8"/></svg>`,
		"icon titled":   `<svg role="img" aria-labelledby="t" viewBox="0 0 16 16"><title id="t">Download</title><path d="M8 1v10M3 7l5 5 5-5"/></svg>`,
		"internal use":  `<svg viewBox="0 0 10 10"><defs><circle id="dot" r="2"/></defs><use href="#dot" x="5" y="5"/></svg>`,
		"external link": `<svg viewBox="0 0 10 10"><a href="https://example.com/"><rect width="10" height="10"/></a></svg>`,
		"gradient": `<?xml version="1.0" encoding="UTF-8"?>
<svg xmlns="http://www.w3.org/2000/svg" xmlns:xlink="http://www.w3.org/1999/xlink" width="64" height="64">
  <defs><linearGradient id="g"><stop offset="0" stop-color="#f00"/><stop offset="1" stop-color="#00f"/></linearGradient></defs>
  <rect width="64" height="64" fill="url(#g)"/>
</svg>`,
		"inkscape": `<svg xmlns:inkscape="http://www.inkscape.org/namespaces/inkscape" xmlns:sodipodi="http://sodipodi.sourceforge.net/DTD/sodipodi-0.dtd" xmlns="http://www.w3.org/2000/svg" width="210mm" height="297mm"><sodipodi:namedview id="base" pagecolor="#ffffff"/><g inkscape:label="Layer 1" inkscape:groupmode="layer"><ellipse cx="50" cy="50" rx="20" ry="10"/></g></svg>`,
	}
	for name, v := range inert {
		if got := d.Analyze([]byte(v)); got.Detected() {
			t.Errorf("inert SVG %q convicted: signals=%s score=%d", name, got.Signals, got.Score)
		}
	}

	attacks := []string{
		`<svg><script>alert(1)</script></svg>`,
		`<svg onload=alert(1)>`,
		`<svg/onload=alert(1)>`,
		`<svg><animate onbegin=alert(1) attributeName=x dur=1s>`,
		`<svg><set attributeName=onmouseover to=alert(1)>`,
		`<svg><a xlink:href="javascript:alert(1)"><text x="20" y="20">x</text></a></svg>`,
		`<svg><a href="javascript:alert(1)"><rect width="9" height="9"/></a></svg>`,
		`<svg><a><animate attributeName=href values=javascript:alert(1) /><text x=20 y=20>x</text></a></svg>`,
		`<svg><foreignObject><iframe src="//evil.example"></iframe></foreignObject></svg>`,
		`<svg><image href=1 onerror=alert(1)>`,
		`<svg><style><img src=x onerror=alert(1)></style></svg>`,
		`"><svg><desc><![CDATA[</desc><script>alert(1)</script>]]></svg>`,
		`<svg><use href="data:image/svg+xml,<svg id='x' xmlns='http://www.w3.org/2000/svg'><image href='1' onerror='alert(1)'/></svg>#x"/></svg>`,
		`<svg></p><style><a id="</style><img src=1 onerror=alert(1)>">`,
		`<svg><discard onbegin=alert(1)>`,
		`<svg><handler xmlns:ev="http://www.w3.org/2001/xml-events" ev:event="load">alert(1)</handler></svg>`,
	}
	for _, v := range attacks {
		if got := d.Analyze([]byte(v)); !got.Detected() {
			t.Errorf("SVG-borne XSS %q not detected: signals=%s score=%d", v, got.Signals, got.Score)
		}
	}
}
