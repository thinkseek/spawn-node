package agentbackend

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
)

type FaultKind string

const (
	FaultCrashMidTurn                        FaultKind = "crash_mid_turn"
	FaultTransportDropReconnect              FaultKind = "transport_drop_reconnect"
	FaultStaleSocketOrRuntime                FaultKind = "stale_socket_or_runtime"
	FaultRateLimit429AndProseRefusal         FaultKind = "rate_limit_429_and_prose_refusal"
	FaultApprovalAndQuestionStall            FaultKind = "approval_and_question_stall"
	FaultOversizedOutputAndBackpressure      FaultKind = "oversized_output_and_backpressure"
	FaultCredentialRedactionAndSymlinkEscape FaultKind = "credential_redaction_and_symlink_escape"
)

func RequiredFaultKinds() []FaultKind {
	return []FaultKind{
		FaultCrashMidTurn, FaultTransportDropReconnect, FaultStaleSocketOrRuntime,
		FaultRateLimit429AndProseRefusal, FaultApprovalAndQuestionStall,
		FaultOversizedOutputAndBackpressure, FaultCredentialRedactionAndSymlinkEscape,
	}
}

type PillarChecks struct {
	Executor   bool `json:"executor"`
	Monitor    bool `json:"monitor"`
	Controller bool `json:"controller"`
	Archivist  bool `json:"archivist"`
}

func (p PillarChecks) AllPassed() bool { return p.Executor && p.Monitor && p.Controller && p.Archivist }

type BackendCertification struct {
	Backend       BackendID          `json:"backend"`
	Certification CertificationLevel `json:"certification"`
	Pillars       PillarChecks       `json:"pillars"`
	FaultsPassed  map[FaultKind]bool `json:"faults_passed"`
	SmokePassed   bool               `json:"smoke_passed"`
	VerifiedAt    time.Time          `json:"verified_at"`
	CommitSHA     string             `json:"commit_sha,omitempty"`
}

func (b BackendCertification) ValidateFullEvidence() error {
	if b.Certification != CertFull || !b.Pillars.AllPassed() || !b.SmokePassed || b.VerifiedAt.IsZero() {
		return fmt.Errorf("agentbackend(%s): full certification requires cert=full, 4 pillars, smoke_passed, verified_at", b.Backend)
	}
	for _, f := range RequiredFaultKinds() {
		if !b.FaultsPassed[f] {
			return fmt.Errorf("agentbackend(%s): full certification missing fault pass %q", b.Backend, f)
		}
	}
	return nil
}

type CertificationManifest struct {
	Version     int                    `json:"version"`
	GeneratedAt time.Time              `json:"generated_at"`
	Backends    []BackendCertification `json:"backends"`
}

func ParseCertificationManifest(raw []byte) (CertificationManifest, error) {
	var m CertificationManifest
	if err := json.Unmarshal(raw, &m); err != nil {
		return CertificationManifest{}, fmt.Errorf("agentbackend: parse manifest: %w", err)
	}
	return m, m.Validate()
}

func (m CertificationManifest) Validate() error {
	if m.Version != 1 || m.GeneratedAt.IsZero() {
		return errors.New("agentbackend: manifest requires version=1 and generated_at")
	}
	seen := make(map[BackendID]bool, len(m.Backends))
	for _, b := range m.Backends {
		if !b.Backend.Valid() || seen[b.Backend] || !b.Certification.Valid() {
			return fmt.Errorf("agentbackend: invalid or duplicate manifest backend %q", b.Backend)
		}
		seen[b.Backend] = true
		if b.Certification == CertFull {
			if err := b.ValidateFullEvidence(); err != nil {
				return err
			}
		}
	}
	return nil
}

func (m CertificationManifest) VerifyAgainstRegistry(reg *Registry) error {
	if reg == nil {
		return errors.New("agentbackend: nil registry")
	}
	if err := m.Validate(); err != nil {
		return err
	}
	byID := make(map[BackendID]BackendCertification, len(m.Backends))
	for _, b := range m.Backends {
		byID[b.Backend] = b
	}
	var errs []string
	for _, entry := range reg.List() {
		if entry.Descriptor.Certification != CertFull {
			continue
		}
		if rec, ok := byID[entry.Descriptor.ID]; !ok {
			errs = append(errs, fmt.Sprintf("%s: declared full certification missing from manifest", entry.Descriptor.ID))
		} else if err := rec.ValidateFullEvidence(); err != nil {
			errs = append(errs, err.Error())
		}
	}
	if len(errs) > 0 {
		return errors.New("agentbackend: manifest verification failed: " + strings.Join(errs, "; "))
	}
	return nil
}
