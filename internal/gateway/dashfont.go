package gateway

import (
	_ "embed"
	"net/http"
)

// The project page's fonts: the body, heading and code families of the
// dashboard the projects open in, as that dashboard ships them (latin,
// upright; fonts/OFL-*.txt are their licences). The page's policy admits a
// font of this origin only, so the sign-in host serves them itself. They are
// public files: no session is asked for.

var (
	//go:embed fonts/inter.woff2
	fontInter []byte
	//go:embed fonts/manrope.woff2
	fontManrope []byte
	//go:embed fonts/source-code-pro.woff2
	fontSourceCodePro []byte
)

// fontPath is where the sign-in host serves a font, by its name in fonts.
const fontPath = "/-/font/"

var fonts = map[string][]byte{
	"inter.woff2":           fontInter,
	"manrope.woff2":         fontManrope,
	"source-code-pro.woff2": fontSourceCodePro,
}

// font answers a file of fonts; any other name is not found.
func (s *signIn) font(name string) {
	b, ok := fonts[name]
	if !ok {
		s.refuse(http.StatusNotFound, "not_found")
		return
	}
	h := s.w.Header()
	dashHeaders(h)
	h.Set("Content-Type", "font/woff2")
	h.Set("Cache-Control", "public, max-age=86400")
	s.w.Write(b)
}
