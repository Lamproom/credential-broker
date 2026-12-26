//go:build !linux

package keyring

import "github.com/Lamproom/credential-broker/internal/paths"

func hostMatchSource(paths.Paths) (matchSource, error) { return nil, nil }
