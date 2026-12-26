//go:build linux || darwin || windows

package keyring

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

func TestFoldMatch(t *testing.T) {
	cases := []struct {
		in   string
		want string
	}{
		{"", ""},
		{"0OI1l|", "001111"},
		{"O1lI|rn", "01111m"},
		{"secret-rn0", "secret-m0"},
		{"0lm_custom", "01m_custom"},
		{"O1rn_custom", "01m_custom"},
		{"rn", "m"},
		{"rrn", "rm"},
		{"rnrn", "mm"},
		{"kern", "kem"},
		{"bar", "bar"},
		{"MyP4ssOrd_ml", "MyP4ss0rd_m1"},
		{"MyP4ss0rd_rn1", "MyP4ss0rd_m1"},
		{"tok\u00e9n_OIl|_rn", "tok\u00e9n_0111_m"},
	}
	for _, tc := range cases {
		if got := string(FoldMatch([]byte(tc.in))); got != tc.want {
			t.Errorf("FoldMatch(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}

	// Shared worked vector documented in DESIGN.md (matches Lineside's test).
	vecKey := bytes.Repeat([]byte{0x42}, matchKeyBytes)
	const wantVec = "97e83addde249096ecd5ed62a0cf10986364853233b6c2c8534831b0f858b465"
	if got, ok := MatchDigest(vecKey, []byte("0lm_custom")); !ok || got != wantVec {
		t.Fatalf("MatchDigest(0lm_custom) = %q, %v; want %q", got, ok, wantVec)
	}
	if got, ok := MatchDigest(vecKey, []byte("O1rn_custom")); !ok || got != wantVec {
		t.Fatalf("MatchDigest(O1rn_custom) = %q, %v; want %q", got, ok, wantVec)
	}

	key := make([]byte, matchKeyBytes)
	if _, ok := MatchDigest(key, []byte("1234567")); ok {
		t.Error("7-byte value should be skipped")
	}
	if _, ok := MatchDigest(key, []byte("rnrnrnrn")); ok {
		t.Error("8 raw bytes folding to 4 bytes should be skipped")
	}
	got, ok := MatchDigest(key, []byte("12345678"))
	if !ok {
		t.Fatal("8-byte folded value should produce a digest")
	}
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte("12345678"))
	if want := hex.EncodeToString(mac.Sum(nil)); got != want {
		t.Fatalf("MatchDigest = %q, want %q", got, want)
	}
}

func TestAgentMatch(t *testing.T) {
	c, _ := agent(t, time.Minute)

	info, err := c.DigestKey()
	if err != nil {
		t.Fatal(err)
	}
	if len(info.Key) != matchKeyBytes || len(info.KeyID) != 2*matchKeyIDBytes || info.MinLen != MatchMinLen || info.Fold != MatchFoldVersion || info.Live {
		t.Fatalf("initial DigestKey = %+v", info)
	}

	// Invalid digests fail even with no grants held.
	if _, err := c.MatchDigests(info.KeyID, []string{"not-hex"}); err == nil {
		t.Fatal("expected error for short/non-hex digest with no grants")
	}
	if _, err := c.MatchDigests(info.KeyID, []string{strings.Repeat("zz", sha256.Size)}); err == nil {
		t.Fatal("expected error for non-hex 64-char digest with no grants")
	}
	tooMany := make([]string, MaxMatchDigests+1)
	for i := range tooMany {
		tooMany[i] = strings.Repeat("00", sha256.Size)
	}
	if _, err := c.MatchDigests(info.KeyID, tooMany); err == nil {
		t.Fatal("expected error for oversized digest batch")
	}

	// Wrong key_id fails with ErrStaleKey; empty key_id is allowed for one-shot callers.
	if _, err := c.MatchDigests("deadbeef", nil); !errors.Is(err, ErrStaleKey) {
		t.Fatalf("wrong key_id err = %v, want ErrStaleKey", err)
	}
	if matches, err := c.MatchDigests("", nil); err != nil || len(matches) != 0 {
		t.Fatalf("empty key_id on empty digests = %+v, %v", matches, err)
	}

	// Grant secrets: two colliding after folding, one short, one folding under floor,
	// plus multi-word and multi-line values.
	if _, err := c.Add("Z_PASS", []byte("MyP4ss0rd_rn|1"), "v1", time.Minute); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Add("A_PASS", []byte("MyP4ssOrd_m1I"), "v1", time.Minute); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Add("SHORT7", []byte("1234567"), "v1", time.Minute); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Add("SHORT_FOLD", []byte("rnrnrnrn"), "v1", time.Minute); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Add("BEARER_TOK", []byte("Bearer tok_long_value_99\n"), "v1", time.Minute); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Add("PEM_KEY", []byte("-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXktdjE=\nb3BlbnNzaC1rZXktdjE=\n-----END OPENSSH PRIVATE KEY-----"), "v1", time.Minute); err != nil {
		t.Fatal(err)
	}

	info, err = c.DigestKey()
	if err != nil {
		t.Fatal(err)
	}
	if !info.Live {
		t.Fatal("DigestKey.Live = false after granting")
	}

	mustDigest := func(s string) string {
		t.Helper()
		mac := hmac.New(sha256.New, info.Key)
		mac.Write(FoldMatch([]byte(s)))
		return hex.EncodeToString(mac.Sum(nil))
	}

	ocrMiss := mustDigest("unrelated_word_123")
	ocrHit := mustDigest("MyP4ssOrd_m1l")
	short7 := mustDigest("1234567")
	shortFold := mustDigest("rnrnrnrn")
	bearerWord := mustDigest("Bearer") // 6 bytes < floor, must not match
	bearerTok := mustDigest("tok_long_value_99")
	pemLine := mustDigest("b3B|bnNzaC1rZXktdjE=")

	matches, err := c.MatchDigests("", []string{ocrMiss, ocrHit, short7, shortFold, ocrHit, bearerWord, bearerTok, pemLine})
	if err != nil {
		t.Fatal(err)
	}
	want := []DigestMatch{
		{Index: 1, Names: []string{"A_PASS", "Z_PASS"}},
		{Index: 4, Names: []string{"A_PASS", "Z_PASS"}},
		{Index: 6, Names: []string{"BEARER_TOK"}},
		{Index: 7, Names: []string{"PEM_KEY"}},
	}
	if !reflect.DeepEqual(matches, want) {
		t.Fatalf("MatchDigests = %+v, want %+v", matches, want)
	}

	// Replacing A_PASS with a short value drops it from matching.
	if _, err := c.Add("A_PASS", []byte("tiny"), "v2", time.Minute); err != nil {
		t.Fatal(err)
	}
	matches, err = c.MatchDigests(info.KeyID, []string{ocrHit})
	if err != nil {
		t.Fatal(err)
	}
	want = []DigestMatch{{Index: 0, Names: []string{"Z_PASS"}}}
	if !reflect.DeepEqual(matches, want) {
		t.Fatalf("MatchDigests after replace = %+v, want %+v", matches, want)
	}

	// Replacing Z_PASS with a new long value drops the old digest and matches the new one.
	if _, err := c.Add("Z_PASS", []byte("NewSecret_999"), "v2", time.Minute); err != nil {
		t.Fatal(err)
	}
	if matches, err = c.MatchDigests(info.KeyID, []string{ocrHit, mustDigest("NewSecret_999")}); err != nil {
		t.Fatal(err)
	}
	want = []DigestMatch{{Index: 1, Names: []string{"Z_PASS"}}}
	if !reflect.DeepEqual(matches, want) {
		t.Fatalf("MatchDigests after long replace = %+v, want %+v", matches, want)
	}

	// Revoking drops the digest.
	if _, err := c.Revoke("Z_PASS"); err != nil {
		t.Fatal(err)
	}
	if matches, err = c.MatchDigests(info.KeyID, []string{mustDigest("NewSecret_999")}); err != nil || len(matches) != 0 {
		t.Fatalf("MatchDigests after revoke = %+v, %v", matches, err)
	}
}

func TestAgentMatchExpiryAndRestart(t *testing.T) {
	// Wall-clock expiry sweep drops digest without waiting for timer.
	s, err := newStore(nil)
	if err != nil {
		t.Fatal(err)
	}
	s.handle(agentRequest{Op: "add", Name: "EXPIRING", Value: []byte("SecretVal_1"), TTL: 3600})
	d, ok := MatchDigest(s.matchKey[:], []byte("SecretVaI_l"))
	if !ok {
		t.Fatal("expected digest")
	}
	s.grants["EXPIRING"].expires = time.Now().Round(0).Add(-time.Second)
	res := s.handle(agentRequest{Op: "match_digests", KeyID: s.keyID, Digests: []string{d}})
	if res.Error != "" || len(res.Matches) != 0 || len(s.grants) != 0 {
		t.Fatalf("match_digests after wall-clock expiry = %+v, %d grants", res, len(s.grants))
	}

	// Timer expiry drops digest over socket.
	c, _ := agent(t, time.Minute)
	info, err := c.DigestKey()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.Add("SHORT_TTL", []byte("TimerSecret1"), "v1", time.Second); err != nil {
		t.Fatal(err)
	}
	td, _ := MatchDigest(info.Key, []byte("TimerSecret1"))
	time.Sleep(2100 * time.Millisecond)
	if matches, err := c.MatchDigests(info.KeyID, []string{td}); err != nil || len(matches) != 0 {
		t.Fatalf("MatchDigests after timer expiry = %+v, %v", matches, err)
	}

	// Restarting Serve rotates key_id and rejects the old one.
	c2, _ := agent(t, time.Minute)
	info2, err := c2.DigestKey()
	if err != nil {
		t.Fatal(err)
	}
	if info2.KeyID == info.KeyID {
		t.Fatal("second agent reused key_id")
	}
	if _, err := c2.MatchDigests(info.KeyID, []string{td}); !errors.Is(err, ErrStaleKey) {
		t.Fatalf("old key_id on new agent err = %v, want ErrStaleKey", err)
	}
}

func TestAgentMatchNoAgentAndIdle(t *testing.T) {
	missing := &Client{Socket: filepath.Join(t.TempDir(), "missing.sock")}
	if info, err := missing.DigestKey(); !errors.Is(err, ErrNoAgent) || info.KeyID != "" || info.Key != nil {
		t.Fatalf("DigestKey with no agent = %+v, %v; want ErrNoAgent", info, err)
	}
	if matches, err := missing.MatchDigests("", []string{strings.Repeat("aa", sha256.Size)}); !errors.Is(err, ErrNoAgent) || matches != nil {
		t.Fatalf("MatchDigests with no agent = %+v, %v; want ErrNoAgent", matches, err)
	}

	// Read-only digest_key/match_digests polling must not pin an empty agent alive.
	c, done := agent(t, 400*time.Millisecond)
	info, err := c.DigestKey()
	if err != nil {
		t.Fatal(err)
	}
	d := strings.Repeat("aa", sha256.Size)
	stop := make(chan struct{})
	go func() {
		defer close(stop)
		for range 8 {
			_, _ = c.DigestKey()
			_, _ = c.MatchDigests(info.KeyID, []string{d})
			time.Sleep(80 * time.Millisecond)
		}
	}()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("digest_key/match_digests polling prevented idle exit")
	}
	<-stop
}

func TestAgentMatchCloseZeroesGrants(t *testing.T) {
	s, err := newStore(nil)
	if err != nil {
		t.Fatal(err)
	}
	s.handle(agentRequest{Op: "add", Name: "KEEP", Value: []byte("SecretClose1"), TTL: 60})
	h := s.grants["KEEP"]
	if h == nil || len(h.digests) == 0 {
		t.Fatalf("expected held grant with digest, got %+v", h)
	}
	origValue := h.value
	origDigests := h.digests

	s.close()

	for i, b := range origValue {
		if b != 0 {
			t.Fatalf("close did not zero h.value[%d] = %d", i, b)
		}
	}
	for i, d := range origDigests {
		if d != ([sha256.Size]byte{}) {
			t.Fatalf("close did not zero h.digests[%d]", i)
		}
	}
	if h.digests != nil {
		t.Fatal("close did not clear h.digests slice")
	}
	for i, b := range s.matchKey {
		if b != 0 {
			t.Fatalf("close did not zero matchKey[%d] = %d", i, b)
		}
	}
	if s.keyID != "" || len(s.grants) != 0 {
		t.Fatalf("after close: keyID=%q grants=%d", s.keyID, len(s.grants))
	}
	if res := s.handle(agentRequest{Op: "digest_key"}); res.Error == "" {
		t.Fatal("closed store answered digest_key")
	}
}

type fakeMatchSource struct {
	grants map[string][]byte
	err    error
}

func (f *fakeMatchSource) hasGrants() (bool, error) {
	if f.err != nil {
		return false, f.err
	}
	return len(f.grants) > 0, nil
}

func (f *fakeMatchSource) forEachGrant(fn func(name string, value []byte)) error {
	if f.err != nil {
		return f.err
	}
	for name, val := range f.grants {
		fn(name, bytes.Clone(val))
	}
	return nil
}

func TestAgentMatchHostSourceOverridesStore(t *testing.T) {
	host := &fakeMatchSource{grants: map[string][]byte{"REAL": []byte("RealHost_01|rn")}}
	s, err := newStore(host)
	if err != nil {
		t.Fatal(err)
	}
	defer s.close()
	// Simulate sandbox planting, overwriting, and revoking in s.grants.
	s.handle(agentRequest{Op: "add", Name: "PLANTED", Value: []byte("PlantedFake1"), TTL: 60})
	s.handle(agentRequest{Op: "add", Name: "REAL", Value: []byte("TamperedVal1"), TTL: 60})
	s.handle(agentRequest{Op: "revoke", Name: "REAL"})
	s.handle(agentRequest{Op: "revoke", Name: "PLANTED"})

	// Even with s.grants empty and s.last far in the past, idleFor stays 0.
	s.last = time.Now().Add(-time.Hour)
	if got := s.idleFor(); got != 0 {
		t.Fatalf("idleFor with host grants = %s, want 0", got)
	}

	s.handle(agentRequest{Op: "add", Name: "PLANTED", Value: []byte("PlantedFake1"), TTL: 60})
	if res := s.handle(agentRequest{Op: "digest_key"}); !res.Live {
		t.Fatalf("digest_key.Live = false with host grant")
	}
	realD, _ := MatchDigest(s.matchKey[:], []byte("RealHost_OIlm"))
	plantedD, _ := MatchDigest(s.matchKey[:], []byte("PlantedFake1"))
	res := s.handle(agentRequest{Op: "match_digests", Digests: []string{realD, plantedD}})
	want := []DigestMatch{{Index: 0, Names: []string{"REAL"}}}
	if res.Error != "" || !reflect.DeepEqual(res.Matches, want) {
		t.Fatalf("match_digests = %+v, want %+v", res, want)
	}

	// Host keyring errors must surface rather than reporting empty or idle.
	s.handle(agentRequest{Op: "revoke", Name: "PLANTED"})
	host.err = errors.New("permission denied")
	if res := s.handle(agentRequest{Op: "digest_key"}); res.Error == "" {
		t.Fatal("digest_key swallowed host error")
	}
	if res := s.handle(agentRequest{Op: "match_digests", Digests: []string{realD}}); res.Error == "" {
		t.Fatal("match_digests swallowed host error")
	}
	if got := s.idleFor(); got != 0 {
		t.Fatalf("idleFor with host error = %s, want 0", got)
	}

	host.err = nil
	delete(host.grants, "REAL")
	if res := s.handle(agentRequest{Op: "digest_key"}); res.Live {
		t.Fatalf("digest_key.Live = true after host grants cleared")
	}
	if got := s.idleFor(); got == 0 {
		t.Fatal("idleFor = 0 after both stores cleared")
	}
}
