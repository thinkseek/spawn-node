package cassync

import (
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"time"

	"github.com/thinkseek/spawn-node/internal/cas"
	"github.com/thinkseek/spawn-node/proto"
)

// handleBatchGet implements the SCB1 batch-get route on the in-repo test
// hub. It serves objects from the hub CAS (with the same replace injection
// as the single GET route), honors truncated_retry injection, and counts
// objects into the route-agnostic stats so existing assertions keep meaning.
func (h *testHub) handleBatchGet(w http.ResponseWriter, _ *http.Request, _ proto.Envelope, raw []byte) error {
	if !h.batchEnabled {
		return errBatchRoutesDisabled
	}
	if h.batchRTT > 0 {
		time.Sleep(h.batchRTT)
	}
	if h.batchGetStatus != 0 {
		http.Error(w, "batch-get refused", h.batchGetStatus)
		return nil
	}
	var req proto.CASBatchGetRequest
	if err := json.Unmarshal(raw, &req); err != nil {
		return err
	}
	if err := req.Validate(); err != nil {
		return err
	}
	if req.JobID != testLease.JobID || req.LeaseEpoch != testLease.LeaseEpoch {
		return fmt.Errorf("fenced batch-get")
	}
	h.stats.batchGetRequests++
	h.stats.batchGetSizes = append(h.stats.batchGetSizes, len(req.Digests))

	entries := make([]proto.CASBatchGetEntry, 0, len(req.Digests))
	for _, text := range req.Digests {
		rawDigest, err := proto.CASBatchRawDigest(text)
		if err != nil {
			return err
		}
		entry := proto.CASBatchGetEntry{Digest: rawDigest}
		switch {
		case h.truncateAlways:
			entry.Status = proto.CASBatchStatusTruncatedRetry
		case h.truncateOnce[text] > 0:
			h.truncateOnce[text]--
			entry.Status = proto.CASBatchStatusTruncatedRetry
		default:
			objRaw, err := h.hubObjectBytes(text)
			if err != nil {
				entry.Status = proto.CASBatchStatusNotFound
			} else {
				entry.Status = proto.CASBatchStatusFound
				entry.Data = objRaw
				h.stats.gets++
				h.stats.getBytes += len(objRaw)
				h.stats.batchGetObjects++
				h.stats.batchGetBytes += len(objRaw)
			}
		}
		entries = append(entries, entry)
	}
	body, err := proto.EncodeCASBatchGetResponse(entries)
	if err != nil {
		return err
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	w.WriteHeader(http.StatusOK)
	_, err = w.Write(body)
	return err
}

// handleBatchPut implements the SCB1 batch-put route: decodes the framed
// entries, stores each through the same kind-aware hub put as the single
// route (including dependency closure checks), and answers with a signed
// aggregate JSON ack.
func (h *testHub) handleBatchPut(w http.ResponseWriter, _ *http.Request, env proto.Envelope, raw []byte) error {
	if !h.batchEnabled {
		return errBatchRoutesDisabled
	}
	if h.batchRTT > 0 {
		time.Sleep(h.batchRTT)
	}
	if h.batchPutStatus != 0 {
		http.Error(w, "batch-put refused", h.batchPutStatus)
		return nil
	}
	if h.failPut {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.WriteHeader(http.StatusConflict)
		_, _ = io.WriteString(w, "lease epoch fencing conflict\n")
		return nil
	}
	entries, err := proto.DecodeCASBatchPut(raw)
	if err != nil {
		return err
	}
	h.stats.batchPutRequests++
	h.stats.batchPutSizes = append(h.stats.batchPutSizes, len(entries))

	var stored, bytesTotal uint64
	for _, e := range entries {
		text := "sha256:" + hex.EncodeToString(e.Digest[:])
		id, err := cas.ParseDigest(text)
		if err != nil {
			return err
		}
		kind, err := batchTagToKind(e.Kind)
		if err != nil {
			return err
		}
		if err := h.put(id, kind, e.Data); err != nil {
			return err
		}
		h.stats.puts++
		h.stats.putBytes += len(e.Data)
		h.stats.batchPutObjects++
		h.stats.batchPutBytes += len(e.Data)
		stored++
		bytesTotal += uint64(len(e.Data))
	}
	ack := proto.CASBatchPutResponse{
		V:            proto.CASProtocolVersion,
		Stored:       stored,
		Deduped:      0,
		Bytes:        bytesTotal,
		ServerTimeMs: 4567,
	}
	return h.reply(w, env, ack, false)
}

// hubObjectBytes resolves one digest to its wire bytes using the same
// lookup order as the single GET handler: test replacement injection,
// content object store, then chunk-index encoding.
func (h *testHub) hubObjectBytes(text string) ([]byte, error) {
	id, err := cas.ParseDigest(text)
	if err != nil {
		return nil, err
	}
	if replaced, ok := h.replace[id]; ok {
		return replaced, nil
	}
	if h.store.Has(id) {
		return h.store.Read(id)
	}
	idx, err := h.store.ReadChunkIndex(id)
	if err == nil {
		return idx.Encode()
	}
	return nil, fmt.Errorf("hub has no object %s", text)
}

// batchTagToKind maps a numeric SCB1 put tag back to the node's string
// CASObjectKind vocabulary for the hub's kind-aware storage.
func batchTagToKind(tag byte) (proto.CASObjectKind, error) {
	switch tag {
	case proto.CASBatchKindBlob, proto.CASBatchKindChunk:
		// The node sends all NSBlob objects (whole blobs and FastCDC
		// chunks) with the chunk tag, matching CASChunk's doc contract.
		return proto.CASChunk, nil
	case proto.CASBatchKindChunkIndex:
		return proto.CASChunkIndex, nil
	case proto.CASBatchKindTree:
		return proto.CASTree, nil
	case proto.CASBatchKindSnapshot:
		return proto.CASSnapshot, nil
	default:
		return "", fmt.Errorf("test hub: unsupported batch kind tag %d", tag)
	}
}

var errBatchRoutesDisabled = fmt.Errorf("SCB1 batch routes disabled on test hub")
