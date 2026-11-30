// Package edge embeds the main service of a project's function runtime: the
// daemon writes it to the node and mounts its directory read-only into every
// runtime.
package edge

import _ "embed"

// Main is main/index.ts.
//
//go:embed main/index.ts
var Main []byte
