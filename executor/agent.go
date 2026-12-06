package executor

import (
	"context"
	"errors"
	"fmt"

	"github.com/thinkseek/spawn-node/artifacts"
	"github.com/thinkseek/spawn-node/cas"
	"github.com/thinkseek/spawn-node/mirror"
	"github.com/thinkseek/spawn-node/proto"
)

// HoldBase makes repo's mirror hold base for holder (an agent job): from
// what the mirror has, else from the grant's baseline_bundle, fetched and
// unbundled. Base is kept from collection until release (the agent's
// `clone --shared` reads the mirror's objects through alternates). It
// returns the bare mirror's directory (agentexec.Mirrors).
func (e *Executor) HoldBase(ctx context.Context, holder, repo, base string, urls []proto.ArtifactURL) (string, func(), error) {
	if repo == "" {
		repo = DefaultRepo
	}
	if !mirror.ValidCommit(base) {
		return "", nil, fmt.Errorf("base %q is not a commit", base)
	}
	m, err := e.Mirror(ctx, repo)
	if err != nil {
		return "", nil, err
	}
	unpin := func() {}
	if !m.Has(ctx, base) {
		for _, a := range urls {
			if a.Role != "baseline_bundle" {
				continue
			}
			d, err := cas.ParseDigest(a.Digest)
			if err != nil {
				return "", nil, err
			}
			if err := e.cfg.Store.Pin(PinOwnerLease, holder, []cas.Digest{d}); err != nil {
				return "", nil, err
			}
			unpin = func() { _ = e.cfg.Store.Unpin(PinOwnerLease, holder) }
			fs, err := e.cfg.Fetcher.FetchWithStats(ctx, cas.NSArtifacts, a)
			if err != nil {
				unpin()
				var ae *artifacts.Error
				if errors.As(err, &ae) {
					return "", nil, fmt.Errorf("baseline_bundle: %s: %w", ae.Code, err)
				}
				return "", nil, fmt.Errorf("baseline_bundle: %w", err)
			}
			if err := m.Unbundle(ctx, fs.Path); err != nil {
				unpin()
				return "", nil, fmt.Errorf("baseline_bundle: %v", err)
			}
			break
		}
	}
	if !m.Has(ctx, base) {
		unpin()
		return "", nil, fmt.Errorf("base %s is not in the %s mirror and no baseline_bundle came", base, repo)
	}
	ref := "job/" + holder + "/base"
	if err := m.Keep(ctx, ref, base); err != nil {
		unpin()
		return "", nil, err
	}
	_, _ = m.MarkWarm(ctx, base)
	return m.Dir, func() {
		_ = m.Release(context.Background(), ref)
		unpin()
	}, nil
}

// FetchArtifact makes a present and digest-verified in the store (an
// agent job's context pack), pinned for holder until release, and returns
// its path (agentexec.Artifacts). Its declared size must be
// 1..proto.MaxContextPackBytes: the download reads no byte past it. A
// failed fetch is an *artifacts.Error.
func (e *Executor) FetchArtifact(ctx context.Context, holder string, a proto.ArtifactURL) (string, func(), error) {
	if a.Size <= 0 || a.Size > proto.MaxContextPackBytes {
		return "", nil, &artifacts.Error{Code: artifacts.CodeFetchFailed, Digest: a.Digest,
			Err: fmt.Errorf("declared size %d, want 1..%d", a.Size, proto.MaxContextPackBytes)}
	}
	d, err := cas.ParseDigest(a.Digest)
	if err != nil {
		return "", nil, &artifacts.Error{Code: artifacts.CodeFetchFailed, Digest: a.Digest, Err: err}
	}
	if err := e.cfg.Store.Pin(PinOwnerLease, holder, []cas.Digest{d}); err != nil {
		return "", nil, err
	}
	unpin := func() { _ = e.cfg.Store.Unpin(PinOwnerLease, holder) }
	fs, err := e.cfg.Fetcher.FetchWithStats(ctx, cas.NSArtifacts, a)
	if err != nil {
		unpin()
		return "", nil, fmt.Errorf("%s: %w", a.Role, err)
	}
	return fs.Path, unpin, nil
}
