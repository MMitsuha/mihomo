package ca

import (
	"fmt"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestMitmAuthorityEvictsLeastRecentlyUsedCertificate(t *testing.T) {
	dir := t.TempDir()
	caPath, keyPath := filepath.Join(dir, "cert.pem"), filepath.Join(dir, "key.pem")
	require.NoError(t, GenerateAndSaveMitmCA(caPath, keyPath))
	authority, err := LoadMitmAuthority(caPath, keyPath)
	require.NoError(t, err)

	recent, err := authority.GetOrCreateCert("recent.example")
	require.NoError(t, err)
	old, err := authority.GetOrCreateCert("old.example")
	require.NoError(t, err)
	for i := range mitmCertCacheCapacity - 2 {
		_, err := authority.GetOrCreateCert(fmt.Sprintf("host-%d.example", i))
		require.NoError(t, err)
	}
	refreshed, err := authority.GetOrCreateCert("RECENT.example:443")
	require.NoError(t, err)
	require.Same(t, recent, refreshed)

	_, err = authority.GetOrCreateCert("new.example")
	require.NoError(t, err)
	refreshed, err = authority.GetOrCreateCert("recent.example")
	require.NoError(t, err)
	require.Same(t, recent, refreshed)

	reissued, err := authority.GetOrCreateCert("old.example")
	require.NoError(t, err)
	require.NotEqual(t, old.Leaf.SerialNumber, reissued.Leaf.SerialNumber)
	require.NoError(t, reissued.Leaf.VerifyHostname("old.example"))
}
