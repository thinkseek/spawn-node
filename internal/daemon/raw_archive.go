package daemon

import (
	"crypto/ed25519"
	"path/filepath"

	"github.com/thinkseek/spawn-node/proto"
	"github.com/thinkseek/spawn-node/rawarchive"
)

func (n *Node) initRawArchiver(o Options, c *Config, stateDir, cellID string, canon map[string]string, primary ed25519.PublicKey, logf func(string, ...any)) error {
	var guardianWorkDir, guardianEngine string
	if c.Guardian != nil {
		guardianWorkDir = c.Guardian.Workdir
		guardianEngine = c.Guardian.Engine
	}
	arch, err := rawarchive.NewArchiver(rawarchive.UploaderOptions{
		StateDir:        filepath.Join(stateDir, "raw-archive"),
		CellID:          cellID,
		NodeRoot:        o.Root,
		Config:          c.RawArchive,
		EngineHomes:     canon,
		GuardianWorkDir: guardianWorkDir,
		GuardianEngine:  guardianEngine,
		Gateway:         o.Gateway,
		Signer:          n.Loop,
		Primary:         primary,
		OnBeatFirst: func() {
			if n.Loop != nil {
				n.Loop.Notify(proto.EdgeSync)
			}
		},
		Logf: logf,
	})
	if err != nil {
		return err
	}
	arch.SetScanConfig(canon, guardianWorkDir, guardianEngine)
	n.RawArchiver = arch
	return nil
}
