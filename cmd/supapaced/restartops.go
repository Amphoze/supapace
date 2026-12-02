package main

import (
	"context"
	"errors"

	"github.com/Amphoze/supapace/internal/adminapi"
)

// imageAdmitter is the agent's image admission and files, asserted at use so
// that nodeAgent and its fakes do not grow.
type imageAdmitter interface {
	ImageVersion(context.Context, string) (string, error)
	EnsureImageFilesFor(context.Context, string) error
}

var _ adminapi.RestartAgent = ops{}

var errNoImageAdmission = errors.New("this node's agent admits no image of a project's own")

// ImageVersion is the agent's: the version image is admitted with.
func (o ops) ImageVersion(ctx context.Context, image string) (string, error) {
	a, ok := o.d.ag.(imageAdmitter)
	if !ok {
		return "", errNoImageAdmission
	}
	return a.ImageVersion(ctx, image)
}

// EnsureImageFilesFor is the agent's: image's files, extracted once.
func (o ops) EnsureImageFilesFor(ctx context.Context, image string) error {
	a, ok := o.d.ag.(imageAdmitter)
	if !ok {
		return errNoImageAdmission
	}
	return a.EnsureImageFilesFor(ctx, image)
}

// EgressSubnet is the node file's outbound network.
func (o ops) EgressSubnet() string { return o.d.cfg.Egress() }
