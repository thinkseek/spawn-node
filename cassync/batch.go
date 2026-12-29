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

// getObjects downloads raw object bytes for ids and streams each found
// payload to handle as soon as its request/group completes (serialized
// across concurrent workers so callers need not synchronize handle). Wire
// framing and digest-echo invariants are checked by the proto decoder;
// content hash / structural validation stays with each pull caller because
// chunk-index records are addressed by their named FileID rather than by
// the hash of their encoded index.
func (c *Client) getObjects(ctx context.Context, lease proto.JobEpoch, ids []cas.Digest, sizes map[cas.Digest]uint64, handle func(id cas.Digest, raw []byte) error) error {
	if len(ids) == 0 {
		return nil
	}
	if !c.batchUnsupported.Load() {
		err := c.batchGetAll(ctx, lease, ids, sizes, handle)
		if err == nil {
			return nil
		}
		if !c.batchUnsupported.Load() {
			return err
		}
		// A 400/404 latched the fallback: re-fetch every id through the
		// single-object pool. Batch GETs are idempotent.
	}
	return c.getObjectPool(ctx, lease, ids, handle)
}

// batchGetAll runs the truncated_retry continuation loop. Each round groups
// the unresolved digests into SCB1 requests, runs up to batchWaveParallel in
// parallel, and streams each found object to handle as its group finishes. A
// round in which no digest resolves (every entry is truncated_retry) is an
// infinite-loop condition and fails immediately.
func (c *Client) batchGetAll(ctx context.Context, lease proto.JobEpoch, ids []cas.Digest, sizes map[cas.Digest]uint64, handle func(id cas.Digest, raw []byte) error) error {
	pending := append([]cas.Digest(nil), ids...)
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		groups := groupGetDigests(pending, sizes)
		retry, progress, err := c.runBatchGetGroups(ctx, lease, groups, handle)
		if err != nil {
			return err
		}
		if len(retry) == 0 {
			return nil
		}
		if !progress {
			return errors.New("cassync: cas batch-get truncated_retry repeated with zero progress")
		}
		pending = retry
	}
}

// runBatchGetGroups sends one batch-get per group with at most
// batchWaveParallel requests in flight, streaming each completed group's
// found entries directly to handle and canceling sibling groups immediately
// on the first error.
func (c *Client) runBatchGetGroups(ctx context.Context, lease proto.JobEpoch, groups [][]cas.Digest, handle func(id cas.Digest, raw []byte) error) ([]cas.Digest, bool, error) {
	waveCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	var (
		wg       sync.WaitGroup
		mu       sync.Mutex
		retry    []cas.Digest
		progress bool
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
			cancel()
		})
	}
waveLoop:
	for _, group := range groups {
		select {
		case sem <- struct{}{}:
		case <-waveCtx.Done():
			setErr(waveCtx.Err())
			break waveLoop
		}
		if err := waveCtx.Err(); err != nil {
			<-sem
			setErr(err)
			break waveLoop
		}
		wg.Add(1)
		go func(group []cas.Digest) {
			defer wg.Done()
			defer func() { <-sem }()
			entries, err := c.batchGetOne(waveCtx, lease, group)
			if err != nil {
				c.noteBatchHTTPError(err)
				setErr(err)
				return
			}
			mu.Lock()
			defer mu.Unlock()
			for i, entry := range entries {
				if err := waveCtx.Err(); err != nil {
					setErr(err)
					return
				}
				id := group[i] // the decoder proved entry.Digest == raw(id)
				switch entry.Status {
				case proto.CASBatchStatusFound:
					if err := handle(id, entry.Data); err != nil {
						setErr(err)
						return
					}
					progress = true
				case proto.CASBatchStatusNotFound:
					// The preceding /cas/have probe established presence; a
					// not_found here is a fencing/consistency failure.
					setErr(fmt.Errorf("cassync: hub is missing %s", id))
					return
				case proto.CASBatchStatusTruncatedRetry:
					retry = append(retry, id)
				default:
					setErr(fmt.Errorf("cassync: batch-get %s: unknown status %d", id, entry.Status))
					return
				}
			}
		}(group)
	}
	wg.Wait()
	errMu.Lock()
	defer errMu.Unlock()
	if firstErr != nil {
		return nil, false, firstErr
	}
	return retry, progress, nil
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
// GETs, streaming each payload to handle as it arrives. The pool size is
// Config.Concurrency (default 16, clamped 1..64).
func (c *Client) getObjectPool(ctx context.Context, lease proto.JobEpoch, ids []cas.Digest, handle func(id cas.Digest, raw []byte) error) error {
	var (
		wg       sync.WaitGroup
		mu       sync.Mutex
		errMu    sync.Mutex
		firstErr error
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
					setErr(err)
					return
				}
				raw, err := c.get(poolCtx, lease, id, cas.ChunkMax)
				if err != nil {
					setErr(fmt.Errorf("pull %s: %w", id, err))
					return
				}
				mu.Lock()
				if err := poolCtx.Err(); err != nil {
					setErr(err)
				} else if err := handle(id, raw); err != nil {
					setErr(err)
				}
				mu.Unlock()
			}
		}()
	}
sendLoop:
	for _, id := range ids {
		select {
		case jobs <- id:
		case <-poolCtx.Done():
			setErr(poolCtx.Err())
			break sendLoop
		}
	}
	close(jobs)
	wg.Wait()
	errMu.Lock()
	defer errMu.Unlock()
	return firstErr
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

// preparePutEntry reads one upload object from the local CAS and packages it
// as an SCB1 batch-put entry.
func (c *Client) preparePutEntry(obj uploadObject) (proto.CASBatchPutEntry, error) {
	raw, err := c.objectRaw(obj)
	if err != nil {
		return proto.CASBatchPutEntry{}, err
	}
	rawDigest, err := proto.CASBatchRawDigest(obj.id.String())
	if err != nil {
		return proto.CASBatchPutEntry{}, err
	}
	kind, err := proto.CASBatchKindFor(obj.kind)
	if err != nil {
		return proto.CASBatchPutEntry{}, err
	}
	return proto.CASBatchPutEntry{Digest: rawDigest, Kind: kind, Data: raw}, nil
}

// batchPutAll lazily stream-builds SCB1 PUT bodies (at most 256 entries and
// CASBatchClientPutPayload payload bytes per request) bounded by
// batchWaveParallel slots so at most ~batchWaveParallel*8 MiB of object
// bytes stay in RAM at once, and cancels sibling in-flight PUTs immediately
// on the first error. Each batch ack is signed JSON and is verified by c.do
// when a primary key is configured.
func (c *Client) batchPutAll(ctx context.Context, lease proto.JobEpoch, objs []uploadObject) error {
	waveCtx, cancel := context.WithCancel(ctx)
	defer cancel()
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
			cancel()
		})
	}
	acquire := func() bool {
		select {
		case sem <- struct{}{}:
			if err := waveCtx.Err(); err != nil {
				<-sem
				setErr(err)
				return false
			}
			return true
		case <-waveCtx.Done():
			setErr(waveCtx.Err())
			return false
		}
	}
	launch := func(entries []proto.CASBatchPutEntry) {
		wg.Add(1)
		go func() {
			defer wg.Done()
			defer func() { <-sem }()
			if err := c.batchPutOne(waveCtx, lease, entries); err != nil {
				c.noteBatchHTTPError(err)
				setErr(err)
			}
		}()
	}

	batchCap := min(proto.MaxCASBatchObjects, len(objs))
	var cur []proto.CASBatchPutEntry
	payload := 0
	slotHeld := false
	for _, obj := range objs {
		if !slotHeld {
			if !acquire() {
				break
			}
			slotHeld = true
		}
		if err := waveCtx.Err(); err != nil {
			setErr(err)
			break
		}
		entry, err := c.preparePutEntry(obj)
		if err != nil {
			setErr(err)
			break
		}
		n := len(entry.Data)
		if len(cur) >= proto.MaxCASBatchObjects || (len(cur) > 0 && payload+n > proto.CASBatchClientPutPayload) {
			launch(cur)
			slotHeld = false
			cur = make([]proto.CASBatchPutEntry, 0, batchCap)
			cur = append(cur, entry)
			payload = n
			continue
		}
		if cur == nil {
			cur = make([]proto.CASBatchPutEntry, 0, batchCap)
		}
		cur = append(cur, entry)
		payload += n
	}
	if len(cur) > 0 && waveCtx.Err() == nil {
		if !slotHeld {
			slotHeld = acquire()
		}
		if slotHeld && waveCtx.Err() == nil {
			launch(cur)
			slotHeld = false
		}
	}
	if slotHeld {
		<-sem
	}
	wg.Wait()
	errMu.Lock()
	defer errMu.Unlock()
	return firstErr
}

// batchPutOne encodes and sends one SCB1 batch-put and validates the signed
// aggregate ack.
func (c *Client) batchPutOne(ctx context.Context, lease proto.JobEpoch, entries []proto.CASBatchPutEntry) error {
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
