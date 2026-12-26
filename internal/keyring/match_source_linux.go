package keyring

import "github.com/Lamproom/credential-broker/internal/paths"

// hostMatchSource returns the host kernel user keyring for p so digest
// matching on a Linux host covers live kernel grants and ignores sandbox
// writes to grantd's in-memory store. Inside a sandbox it returns nil, nil.
func hostMatchSource(p paths.Paths) (matchSource, error) {
	if sandboxed() {
		return nil, nil
	}
	k, err := openKernel(namespace(p))
	if err != nil {
		return nil, err
	}
	return k, nil
}

func (k *kernel) hasGrants() (bool, error) {
	gs, err := k.List()
	if err != nil {
		return false, err
	}
	return len(gs) > 0, nil
}

func (k *kernel) forEachGrant(fn func(name string, value []byte)) error {
	gs, err := k.List()
	if err != nil {
		return err
	}
	for _, g := range gs {
		val, err := k.Read(g.Name)
		if noGrant(err) {
			continue
		}
		if err != nil {
			return err
		}
		fn(g.Name, val)
		clear(val)
	}
	return nil
}
