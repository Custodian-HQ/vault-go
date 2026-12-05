package disclosure

import (
	"bytes"
	"crypto/ed25519"
	"crypto/mldsa"
	"errors"
)

const (
	// AlgEd25519MLDSA65 is the only signature algorithm id. It is the first byte of every key and signature, and it is inside the signed bytes.
	AlgEd25519MLDSA65 byte = 0x01
	// SignKeySize is the size of a SignKey: the id, an Ed25519 key (32) and an ML-DSA-65 key (1,952).
	SignKeySize = 1 + ed25519.PublicKeySize + mldsaKeySize
	// SignatureSize is the size of the envelope signature: the id, an Ed25519 signature (64) and an ML-DSA-65 signature (3,309).
	SignatureSize = 1 + ed25519.SignatureSize + mldsaSigSize

	mldsaKeySize = 1952
	mldsaSigSize = 3309
	mldsaContext = "cdv/v1/hybrid-sig"
)

// ErrSignKey means the bytes are not a valid hybrid signing key. ErrAlgorithm means the key or signature names an algorithm other than id 1.
var (
	ErrSignKey   = errors.New("disclosure: the signing key is not valid: expected a 1,985-byte Ed25519 + ML-DSA-65 key")
	ErrAlgorithm = errors.New("disclosure: the signing key uses an unsupported algorithm: only Ed25519 + ML-DSA-65 is supported")
)

// SignKey is a customer's public vault-sign key, as the customer.enrolled webhook gives it (base64url): the id byte 0x01, then the Ed25519
// key, then the ML-DSA-65 key (1,985 bytes). A signature is good only if both halves verify.
type SignKey []byte

// Equal compares the full encoding, so a change in either half makes two keys differ.
func (k SignKey) Equal(other SignKey) bool { return bytes.Equal(k, other) }

// Validate checks the id, the exact length and that the ML-DSA half is a valid key.
func (k SignKey) Validate() error {
	_, err := k.parse()
	return err
}

func (k SignKey) parse() (*mldsa.PublicKey, error) {
	if len(k) == 0 {
		return nil, ErrSignKey
	}
	if k[0] != AlgEd25519MLDSA65 {
		return nil, ErrAlgorithm
	}
	if len(k) != SignKeySize {
		return nil, ErrSignKey
	}
	pq, err := mldsa.NewPublicKey(mldsa.MLDSA65(), k[1+ed25519.PublicKeySize:])
	if err != nil {
		return nil, ErrSignKey
	}
	return pq, nil
}

// verify checks both halves of sig over label 0x00 0x01 0x00 statement.
func (k SignKey) verify(label string, statement, sig []byte) error {
	pq, err := k.parse()
	if err != nil {
		return err
	}
	if len(sig) != SignatureSize || sig[0] != AlgEd25519MLDSA65 {
		return ErrSignature
	}
	message := make([]byte, 0, len(label)+3+len(statement))
	message = append(append(message, label...), 0, AlgEd25519MLDSA65, 0)
	message = append(message, statement...)
	edOK := ed25519.Verify(ed25519.PublicKey(k[1:1+ed25519.PublicKeySize]), message, sig[1:1+ed25519.SignatureSize])
	pqErr := mldsa.Verify(pq, message, sig[1+ed25519.SignatureSize:], &mldsa.Options{Context: mldsaContext})
	if !edOK || pqErr != nil {
		return ErrSignature
	}
	return nil
}
