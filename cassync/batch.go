package cassync

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"sync"

	"github.com/thinkseek/spawn-node/internal/cas"
	"github.com/thinkseek/spawn-node/proto"
)

// This file implements the spawn-cas-batch-v1 (SCB1) client paths:
// parallel batch-get / batch-put with bounded fan-out, the
// truncated_retry continuation loop, and the bounded Concurrency-worker
// pool of single-object /cas/objects/<digest> GET/PUT used as the clean
// fallback when an older gateway answers a batch verb with 400/404.

// batchWaveParallel is the number of batch HTTP requests in flight per
// stage wave; it is the proto contract constant re-exported for callers.
const batchWaveParallel = proto.CASBatchParallelRequests

// getObjects downloads raw object bytes for ids. The returned map contains
// one entry per requested digest that the gateway reported found. Wire
// framing and digest-echo invariants are checked by the proto decoder;
// content hash / structural validation stays with each pull caller because
// chunk-index records are addressed by their named FileID rather than by
// the hash of their encoded index.
func (c *Client) getObjects(ctx context.Context, lease proto.JobEpoch, ids []cas.Digest, sizes map[cas.Digest]uint64) (map[cas.Digest][]byte, error) {
	if len(ids) == 0 {
		return map[cas.Digest][]byte{}, nil
	}
	if !c.batchUnsupported.Load() {
		raws, err := c.batchGetAll(ctx, lease, ids, sizes)
		if err == nil {
			return raws, nil
		}
		if !c.batchUnsupported.Load() {
			return nil, err
		}
		// A 400/404 latched the fallback: re-fetch every id through the
		// single-object pool. Batch GETs are idempotent.
	}
	return c.getObjectPool(ctx, lease, ids)
}

// batchGetAll runs the truncated_retry continuation loop. Each round groups
// the unresolved digests into SCB1 requests and runs up to four in
// parallel. A round in which no digest resolves (every entry is
// truncated_retry) is an infinite-loop condition and fails immediately.
func (c *Client) batchGetAll(ctx context.Context, lease proto.JobEpoch, ids []cas.Digest, sizes map[cas.Digest]uint64) (map[cas.Digest][]byte, error) {
	out := make(map[cas.Digest][]byte, len(ids))
	pending := append([]cas.Digest(nil), ids...)
	for {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		groups := groupGetDigests(pending, sizes)
		groupEntries, err := c.runBatchGetGroups(ctx, lease, groups)
		if err != nil {
			return nil, err
		}
		var retry []cas.Digest
		progress := false
		for gi, group := range groups {
			for i, entry := range groupEntries[gi] {
				id := group[i] // the decoder proved entry.Digest == raw(id)
				switch entry.Status {
				case proto.CASBatchStatusFound:
					out[id] = entry.Data
					progress = true
				case proto.CASBatchStatusNotFound:
					// The preceding /cas/have probe established presence; a
					// not_found here is a fencing/consistency failure.
					return nil, fmt.Errorf("cassync: hub is missing %s", id)
				case proto.CASBatchStatusTruncatedRetry:
					retry = append(retry, id)
				default:
					return nil, fmt.Errorf("cassync: batch-get %s: unknown status %d", id, entry.Status)
				}
			}
		}
		if len(retry) == 0 {
			return out, nil
		}
		if !progress {
			return nil, errors.New("cassync: cas batch-get truncated_retry repeated with zero progress")
		}
		pending = retry
	}
}

// runBatchGetGroups sends one batch-get per group with at most
// batchWaveParallel requests in flight.
func (c *Client) runBatchGetGroups(ctx context.Context, lease proto.JobEpoch, groups [][]cas.Digest) ([][]proto.CASBatchGetEntry, error) {
	results := make([][]proto.CASBatchGetEntry, len(groups))
	var (
		wg       sync.WaitGroup
		mu       sync.Mutex
		firstErr error
		errOnce  sync.Once
		sem      = make(chan struct{}, batchWaveParallel)
	)
	setErr := func(err error) {
		errOnce.Do(func() {
			mu.Lock()
			firstErr = err
			mu.Unlock()
		})
	}
	for gi, group := range groups {
		wg.Add(1)
		go func(gi int, group []cas.Digest) {
			defer wg.Done()
			select {
			case sem <- struct{}{}:
			case <-ctx.Done():
				setErr(ctx.Err())
				return
			}
			defer func() { <-sem }()
			entries, err := c.batchGetOne(ctx, lease, group)
			if err != nil {
				c.noteBatchHTTPError(err)
				setErr(err)
				return
			}
			mu.Lock()
			results[gi] = entries
			mu.Unlock()
		}(gi, group)
	}
	wg.Wait()
	mu.Lock()
	defer mu.Unlock()
	if firstErr != nil {
		return nil, firstErr
	}
	return results, nil
}

// batchGetOne performs a single SCB1 batch-get request and strictly decodes
// its response against the requested digests. The response is unsigned:
// objects are SHA-256 self-verifying like GET /cas/objects/<digest>.
func (c *Client) batchGetOne(ctx context.Context, lease proto.JobEpoch, ids []cas.Digest) ([]proto.CASBatchGetEntry, error) {
	req := proto.CASBatchGetRequest{
		V:          proto.CASProtocolVersion,
		JobID:      lease.JobID,
		LeaseEpoch: lease.LeaseEpoch,
		Digests:    make([]string, len(ids)),
	}
	wanted := make([][32]byte, len(ids))
	for i, id := range ids {
		text := id.String()
		req.Digests[i] = text
		raw, err := proto.CASBatchRawDigest(text)
		if err != nil {
			return nil, err
		}
		wanted[i] = raw
	}
	body, err := req.MarshalBody()
	if err != nil {
		return nil, err
	}
	raw, err := c.do(ctx, http.MethodPost, proto.CASBatchGetPath, body, proto.MaxCASBatchBody, false)
	if err != nil {
		return nil, err
	}
	entries, err := proto.DecodeCASBatchGetResponse(raw, wanted)
	if err != nil {
		return nil, fmt.Errorf("cassync: batch-get response: %w", err)
	}
	return entries, nil
}

// groupGetDigests partitions digests into SCB1 request groups respecting
// the 256-entry count cap and the 16 MiB found-payload cap. Known sizes
// (chunk lengths from a chunk index) are exact; unknown sizes are
// conservatively budgeted at MaxCASObjectBytes so a group can never make
// the gateway's response exceed MaxCASBatchBody.
func groupGetDigests(ids []cas.Digest, sizes map[cas.Digest]uint64) [][]cas.Digest {
	var groups [][]cas.Digest
	cur := make([]cas.Digest, 0, proto.MaxCASBatchObjects)
	payload := 0
	flush := func() {
		if len(cur) > 0 {
			groups = append(groups, cur)
			cur = make([]cas.Digest, 0, proto.MaxCASBatchObjects)
			payload = 0
		}
	}
	for _, id := range ids {
		size := int(sizes[id])
		if size <= 0 {
			// Unknown (or a genuinely empty object): budget the maximum
			// single-object size so the aggregate response cap holds.
			size = proto.MaxCASObjectBytes
		}
		if len(cur) >= proto.MaxCASBatchObjects || (len(cur) > 0 && payload+size > proto.MaxCASBatchPayload) {
			flush()
		}
		cur = append(cur, id)
		payload += size
	}
	flush()
	return groups
}

// getObjectPool fetches ids with a bounded worker pool of single-object
// GETs. The pool size is Config.Concurrency (default 16, clamped 1..64).
func (c *Client) getObjectPool(ctx context.Context, lease proto.JobEpoch, ids []cas.Digest) (map[cas.Digest][]byte, error) {
	out := make(map[cas.Digest][]byte, len(ids))
	var (
		wg       sync.WaitGroup
		mu       sync.Mutex
		errMu    sync.Mutex
		firstErr error
		cancel   context.CancelFunc
	)
	poolCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	setErr := func(err error) {
		errMu.Lock()
		if firstErr == nil {
			firstErr = err
			cancel()
		}
		errMu.Unlock()
	}
	jobs := make(chan cas.Digest)
	for w := 0; w < c.concurrency; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for id := range jobs {
				if err := poolCtx.Err(); err != nil {
					return
				}
				raw, err := c.get(poolCtx, lease, id, cas.ChunkMax)
				if err != nil {
					setErr(fmt.Errorf("pull %s: %w", id, err))
					return
				}
				mu.Lock()
				out[id] = raw
				mu.Unlock()
			}
		}()
	}
	for _, id := range ids {
		select {
		case jobs <- id:
		case <-poolCtx.Done():
		}
	}
	close(jobs)
	wg.Wait()
	errMu.Lock()
	defer errMu.Unlock()
	if firstErr != nil {
		return nil, firstErr
	}
	return out, nil
}

// putObjects uploads one dependency stage's objects. The caller must invoke
// stages in strict dependency order (chunks, indexes, trees, snapshots) and
// wait for each stage to return. Within a stage objects are independent.
func (c *Client) putObjects(ctx context.Context, lease proto.JobEpoch, objs []uploadObject) error {
	if len(objs) == 0 {
		return nil
	}
	if !c.batchUnsupported.Load() {
		if err := c.batchPutAll(ctx, lease, objs); err == nil {
			return nil
		} else if !c.batchUnsupported.Load() {
			return err
		}
		// 400/404 latched unsupported: fall through to the single PUT pool.
	}
	return c.putObjectPool(ctx, lease, objs)
}

// preparedPut is one object readied for a SCB1 batch-put entry.
type preparedPut struct {
	obj   uploadObject
	entry proto.CASBatchPutEntry
}

// batchPutAll groups the stage's objects into SCB1 PUT bodies (at most 256
// entries and CASBatchClientPutPayload payload bytes per request) and runs
// up to four batch requests per wave. Each batch ack is signed JSON and is
// verified by c.do when a primary key is configured.
func (c *Client) batchPutAll(ctx context.Context, lease proto.JobEpoch, objs []uploadObject) error {
	prepared := make([]preparedPut, 0, len(objs))
	for _, obj := range objs {
		raw, err := c.objectRaw(obj)
		if err != nil {
			return err
		}
		rawDigest, err := proto.CASBatchRawDigest(obj.id.String())
		if err != nil {
			return err
		}
		kind, err := proto.CASBatchKindFor(obj.kind)
		if err != nil {
			return err
		}
		prepared = append(prepared, preparedPut{
			obj:   obj,
			entry: proto.CASBatchPutEntry{Digest: rawDigest, Kind: kind, Data: raw},
		})
	}
	groups := groupPutEntries(prepared)
	var (
		wg       sync.WaitGroup
		errMu    sync.Mutex
		firstErr error
		errOnce  sync.Once
		sem      = make(chan struct{}, batchWaveParallel)
	)
	setErr := func(err error) {
		errOnce.Do(func() {
			errMu.Lock()
			firstErr = err
			errMu.Unlock()
		})
	}
	for _, group := range groups {
		wg.Add(1)
		go func(group []preparedPut) {
			defer wg.Done()
			select {
			case sem <- struct{}{}:
			case <-ctx.Done():
				setErr(ctx.Err())
				return
			}
			defer func() { <-sem }()
			if err := c.batchPutOne(ctx, lease, group); err != nil {
				c.noteBatchHTTPError(err)
				setErr(err)
			}
		}(group)
	}
	wg.Wait()
	errMu.Lock()
	defer errMu.Unlock()
	return firstErr
}

// groupPutEntries partitions prepared objects into PUT batches respecting
// the 256-entry count and the node's 8 MiB per-PUT payload budget.
func groupPutEntries(prepared []preparedPut) [][]preparedPut {
	var groups [][]preparedPut
	cur := make([]preparedPut, 0, proto.MaxCASBatchObjects)
	payload := 0
	flush := func() {
		if len(cur) > 0 {
			groups = append(groups, cur)
			cur = make([]preparedPut, 0, proto.MaxCASBatchObjects)
			payload = 0
		}
	}
	for _, p := range prepared {
		n := len(p.entry.Data)
		if len(cur) >= proto.MaxCASBatchObjects || (len(cur) > 0 && payload+n > proto.CASBatchClientPutPayload) {
			flush()
		}
		cur = append(cur, p)
		payload += n
	}
	flush()
	return groups
}

// batchPutOne encodes and sends one SCB1 batch-put and validates the signed
// aggregate ack.
func (c *Client) batchPutOne(ctx context.Context, lease proto.JobEpoch, group []preparedPut) error {
	entries := make([]proto.CASBatchPutEntry, len(group))
	for i, p := range group {
		entries[i] = p.entry
	}
	body, err := proto.EncodeCASBatchPut(entries)
	if err != nil {
		return err
	}
	target, err := proto.CASBatchPutTarget(lease)
	if err != nil {
		return err
	}
	ackRaw, err := c.do(ctx, http.MethodPut, target, body, proto.MaxResponseBody, true)
	if err != nil {
		return err
	}
	if err := proto.ValidateJSON(ackRaw); err != nil {
		return fmt.Errorf("cas batch-put ack: %w", err)
	}
	var ack proto.CASBatchPutResponse
	if err := json.Unmarshal(ackRaw, &ack); err != nil {
		return fmt.Errorf("cas batch-put ack: %w", err)
	}
	// The ack is Ed25519-verified inside c.do (signedResponse=true) and
	// its strict JSON was checked above. The aggregate counters are
	// observational: object integrity is guaranteed by the SHA-256 content
	// addresses and the checkpoint's tree-closure verification, so the
	// client does not hard-fail on counter semantics the gateway may shape
	// differently (stored vs deduped accounting).
	if err := ack.Validate(); err != nil {
		return err
	}
	return nil
}

// putObjectPool uploads a stage's objects through the bounded single-PUT
// worker pool, reusing c.put's per-object signed-ack validation.
func (c *Client) putObjectPool(ctx context.Context, lease proto.JobEpoch, objs []uploadObject) error {
	var (
		wg       sync.WaitGroup
		errMu    sync.Mutex
		firstErr error
		cancel   context.CancelFunc
	)
	poolCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	setErr := func(err error) {
		errMu.Lock()
		if firstErr == nil {
			firstErr = err
			cancel()
		}
		errMu.Unlock()
	}
	jobs := make(chan uploadObject)
	for w := 0; w < c.concurrency; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for obj := range jobs {
				if err := poolCtx.Err(); err != nil {
					return
				}
				if err := c.put(poolCtx, lease, obj); err != nil {
					setErr(fmt.Errorf("cassync: push %s: %w", obj.id, err))
					return
				}
			}
		}()
	}
	for _, obj := range objs {
		select {
		case jobs <- obj:
		case <-poolCtx.Done():
		}
	}
	close(jobs)
	wg.Wait()
	errMu.Lock()
	defer errMu.Unlock()
	return firstErr
}

// objectRaw resolves the exact wire bytes for an upload object: chunk
// indexes are re-encoded from the decoded index store record; every other
// object is read verbatim from the CAS object store.
func (c *Client) objectRaw(obj uploadObject) ([]byte, error) {
	if obj.kind == proto.CASChunkIndex {
		idx, err := c.store.ReadChunkIndex(obj.id)
		if err != nil {
			return nil, err
		}
		return idx.Encode()
	}
	return c.store.Read(obj.id)
}
