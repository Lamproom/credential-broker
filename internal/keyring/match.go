package keyring

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
)

// MatchMinLen is the shortest folded value matched by digest. Raising this
// above redact.MinLen (6) skips 6-7 digit PINs and short words that are both
// easier to guess and more prone to false positives after confusable folding.
const MatchMinLen = 8

// MatchFoldVersion identifies the confusable folding rules returned by
// digest_key so callers stay in sync with the agent.
const MatchFoldVersion = "v1"

// MaxMatchDigests bounds how many digests a single match_digests request may
// carry.
const MaxMatchDigests = 4096

const (
	matchKeyBytes   = 32
	matchKeyIDBytes = 16
	staleKey        = "stale_key"
)

// ErrStaleKey means the grant agent restarted with a new ephemeral match key
// and the caller should fetch digest_key again.
var ErrStaleKey = errors.New("stale match key")

// DigestMatch reports one input digest index that matched one or more live
// grants, with matching secret names sorted alphabetically.
type DigestMatch struct {
	Index int      `json:"index"`
	Names []string `json:"names"`
}

// MatchKeyInfo holds the running grant agent's ephemeral HMAC key and the
// matching parameters it expects.
type MatchKeyInfo struct {
	Key    []byte
	KeyID  string
	MinLen int
	Fold   string
	Live   bool
}

// FoldMatch applies v1 single-pass left-to-right ASCII confusable folding:
// 'O' -> '0', 'I'/'l'/'|' -> '1', and "rn" -> 'm'. All other bytes pass through
// unchanged (UTF-8 safe because multibyte sequences never use ASCII bytes).
// Whitespace is not trimmed. The returned slice is always newly allocated and
// at most len(b) bytes long.
func FoldMatch(b []byte) []byte {
	out := make([]byte, 0, len(b))
	for i := 0; i < len(b); i++ {
		switch c := b[i]; c {
		case 'O':
			out = append(out, '0')
		case 'I', 'l', '|':
			out = append(out, '1')
		case 'r':
			if i+1 < len(b) && b[i+1] == 'n' {
				out = append(out, 'm')
				i++
			} else {
				out = append(out, c)
			}
		default:
			out = append(out, c)
		}
	}
	return out
}

func matchDigestBytes(key, value []byte) ([sha256.Size]byte, bool) {
	var out [sha256.Size]byte
	folded := FoldMatch(value)
	defer clear(folded)
	if len(folded) < MatchMinLen {
		return out, false
	}
	mac := hmac.New(sha256.New, key)
	mac.Write(folded)
	mac.Sum(out[:0])
	return out, true
}

// matchDigestsForValue returns deduplicated HMAC-SHA256 digests for the whole
// value and each whitespace-separated piece meeting MatchMinLen after folding,
// covering trailing newlines, Bearer tokens, passphrases, and PEM key lines.
func matchDigestsForValue(key, value []byte) [][sha256.Size]byte {
	seen := map[[sha256.Size]byte]struct{}{}
	defer clear(seen)
	var out [][sha256.Size]byte
	add := func(part []byte) {
		d, ok := matchDigestBytes(key, part)
		if !ok {
			return
		}
		if _, dup := seen[d]; dup {
			return
		}
		seen[d] = struct{}{}
		out = append(out, d)
	}
	add(value)
	for _, part := range bytes.Fields(value) {
		add(part)
	}
	return out
}

// MatchDigest folds value with FoldMatch and returns its hex-encoded
// HMAC-SHA256 digest under key, or false when the folded value is shorter
// than MatchMinLen.
func MatchDigest(key, value []byte) (string, bool) {
	d, ok := matchDigestBytes(key, value)
	if !ok {
		return "", false
	}
	return hex.EncodeToString(d[:]), true
}
