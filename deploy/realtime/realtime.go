// Package realtime holds the files the platform gives the shared Realtime
// container.
package realtime

import _ "embed"

// RuntimeExs is the release's runtime configuration of the pinned image with
// four lines added: the HTTP listener binds the address in BIND_IP (every
// address when it is unset). It is mounted read-only over the release's own
// file (RuntimeExsPath).
// The file is the Realtime project's own (Apache-2.0), changed by those four
// lines alone.
//
//go:embed runtime.exs
var RuntimeExs []byte

// RuntimeExsPath is where the pinned release reads its runtime configuration.
const RuntimeExsPath = "/app/releases/2.168.0/runtime.exs"

// ImageRuntimeExsSHA256 is the SHA-256 of the pinned image's own file at
// RuntimeExsPath: RuntimeExs without its four added lines hashes to it.
const ImageRuntimeExsSHA256 = "9420f62e8689df95fe7440d85e81b1284270680477f2ca4ab3c2a0a1644e7b97"

// TenantDumpPath and TenantDumpSHA256 are the pinned image's schema of a
// tenant database at major 17 and its SHA-256: the platform loads it when a
// project's Realtime is first enabled, read from the image and refused when
// its hash differs.
const (
	TenantDumpPath   = "/app/lib/realtime-2.168.0/priv/repo/tenant_db_dump_17.sql"
	TenantDumpSHA256 = "d8c577467ec56fbae5b7e9c0801e205e5b14692c136b2a7370199d7bf10f2fbb"
)

// ImageDigest is the index digest of images.lock's realtime row these files
// were recorded at: a test fails when the lock moves without them.
const ImageDigest = "sha256:c00dac42411c7e57be2f1050e8449bb8250ac92d7606b51aa766b2400c6992fb"
