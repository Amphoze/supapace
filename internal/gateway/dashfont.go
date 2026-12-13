package gateway

import (
	_ "embed"
	"net/http"
)

// The project page's font: the body family of the dashboard the projects
// open in, as that dashboard ships it (fonts/OFL-inter.txt is its licence).
// The page's policy admits a font of this origin only, so the sign-in host
// serves it itself. It is a public file: no session is asked for.

//go:embed fonts/inter.woff2
var fontInter []byte

// fontPath is where the sign-in host serves a font, by its name in fonts.
const fontPath = "/-/font/"

var fonts = map[string][]byte{"inter.woff2": fontInter}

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
