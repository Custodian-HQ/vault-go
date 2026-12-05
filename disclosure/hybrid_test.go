package disclosure

import (
	"bytes"
	"crypto/ed25519"
	"crypto/mldsa"
)

// signer makes hybrid signatures in tests, as the vault does. The same n gives the same key.
type signer struct {
	ed ed25519.PrivateKey
	pq *mldsa.PrivateKey
}

func newSigner(n byte) *signer {
	pq, err := mldsa.NewPrivateKey(mldsa.MLDSA65(), bytes.Repeat([]byte{n}, mldsa.PrivateKeySize))
	if err != nil {
		panic(err)
	}
	return &signer{ed: ed25519.NewKeyFromSeed(bytes.Repeat([]byte{n}, ed25519.SeedSize)), pq: pq}
}

func (s *signer) key() SignKey {
	return SignKey(append(append([]byte{AlgEd25519MLDSA65}, s.ed.Public().(ed25519.PublicKey)...), s.pq.PublicKey().Bytes()...))
}

func signedMessage(label string, statement []byte) []byte {
	return append(append([]byte(label), 0, AlgEd25519MLDSA65, 0), statement...)
}

func (s *signer) sign(label string, statement []byte) []byte {
	m := signedMessage(label, statement)
	pq, err := s.pq.Sign(nil, m, &mldsa.Options{Context: mldsaContext})
	if err != nil {
		panic(err)
	}
	return append(append([]byte{AlgEd25519MLDSA65}, ed25519.Sign(s.ed, m)...), pq...)
}

// hybridKey is the public key of newSigner(n) as plain bytes.
func hybridKey(n byte) []byte { return newSigner(n).key() }
