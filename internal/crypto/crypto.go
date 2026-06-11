package crypto

import (
	"crypto/sha256"
	"fmt"
	"io"

	"golang.org/x/crypto/hkdf"
	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"
)

const (
	nonceSize    = 12 // GCM standard nonce size
	keySize      = 32 // AES-256
	hkdfInfo     = "keyhole-key-v1"
	challengeVer = "keyhole-v1"
)

// Encryptor encrypts and decrypts secrets using an SSH agent for key derivation.
type Encryptor struct{}

// NewEncryptor creates a new Encryptor.
func NewEncryptor() *Encryptor {
	return &Encryptor{}
}

// Encrypt encrypts plaintext for the given user and path using the SSH agent.
// The derived key uses the server secret as the HKDF salt.
func (e *Encryptor) Encrypt(ag agent.ExtendedAgent, pubKey ssh.PublicKey, serverSecret []byte, username, path string, plaintext []byte) ([]byte, error) {
	return e.encryptWithSalt(ag, pubKey, serverSecret, username, path, plaintext, serverSecret)
}

// encryptWithSalt encrypts plaintext using an explicit HKDF salt.
func (e *Encryptor) encryptWithSalt(ag agent.ExtendedAgent, pubKey ssh.PublicKey, serverSecret []byte, username, path string, plaintext []byte, salt []byte) ([]byte, error) {
	key, err := e.deriveKeyWithSalt(ag, pubKey, serverSecret, username, path, salt)
	if err != nil {
		return nil, fmt.Errorf("derive key: %w", err)
	}
	defer Zeroize(key)
	return EncryptWithKey(key, plaintext)
}

// Decrypt decrypts ciphertext for the given user and path using the SSH agent.
// Uses the server secret as HKDF salt. For legacy data encrypted without salt,
// use DecryptAndUpgrade instead.
func (e *Encryptor) Decrypt(ag agent.ExtendedAgent, pubKey ssh.PublicKey, serverSecret []byte, username, path string, ciphertext []byte) ([]byte, error) {
	key, err := e.deriveKeyWithSalt(ag, pubKey, serverSecret, username, path, serverSecret)
	if err != nil {
		return nil, fmt.Errorf("derive key: %w", err)
	}
	defer Zeroize(key)
	return DecryptWithKey(key, ciphertext)
}

// DecryptAndUpgrade decrypts ciphertext, falling back to nil-salt (legacy)
// derivation if the salted key fails. On legacy fallback, re-encrypts with the
// salted key and calls writeback to persist the upgrade. The writeback is
// best-effort — failure is not propagated.
func (e *Encryptor) DecryptAndUpgrade(ag agent.ExtendedAgent, pubKey ssh.PublicKey, serverSecret []byte, username, path string, ciphertext []byte, writeback func([]byte) error) ([]byte, error) {
	// The signed challenge does not depend on the HKDF salt, so a single
	// agent signature serves the salted derivation, the legacy fallback,
	// and the upgrade re-encryption. This keeps agent round-trips (and any
	// per-request confirmation prompts) to one per operation.
	sigBlob, err := e.signChallenge(ag, pubKey, serverSecret, username, path)
	if err != nil {
		return nil, fmt.Errorf("derive key: %w", err)
	}
	defer Zeroize(sigBlob)

	saltedKey, err := deriveKeyFromSignature(sigBlob, serverSecret)
	if err != nil {
		return nil, fmt.Errorf("derive key: %w", err)
	}
	defer Zeroize(saltedKey)
	legacyKey, err := deriveKeyFromSignature(sigBlob, nil)
	if err != nil {
		return nil, fmt.Errorf("derive key: %w", err)
	}
	defer Zeroize(legacyKey)

	// Try salted derivation first
	plaintext, err := DecryptWithKey(saltedKey, ciphertext)
	if err == nil {
		// Perform equivalent work to the legacy fallback path below so that
		// both paths take similar time, preventing timing side-channels that
		// reveal which key derivation scheme was used.
		DecryptWithKey(legacyKey, ciphertext)
		return plaintext, nil
	}

	// Fall back to nil-salt (legacy) derivation. Return a generic error to
	// avoid leaking whether the ciphertext was encrypted with salted or
	// legacy key derivation.
	plaintext, legacyErr := DecryptWithKey(legacyKey, ciphertext)
	if legacyErr != nil {
		return nil, fmt.Errorf("decrypt: %w", err)
	}

	// Re-encrypt with the salted key and write back
	if writeback != nil {
		newCiphertext, encErr := EncryptWithKey(saltedKey, plaintext)
		if encErr == nil {
			writeback(newCiphertext)
		}
	}

	return plaintext, nil
}

// deriveKey derives an AES-256 key using the server secret as HKDF salt.
func (e *Encryptor) deriveKey(ag agent.ExtendedAgent, pubKey ssh.PublicKey, serverSecret []byte, username, path string) ([]byte, error) {
	return e.deriveKeyWithSalt(ag, pubKey, serverSecret, username, path, serverSecret)
}

// deriveKeyWithSalt derives an AES-256 key by having the agent sign a
// deterministic challenge, then running the signature through HKDF-SHA256
// with the given salt.
func (e *Encryptor) deriveKeyWithSalt(ag agent.ExtendedAgent, pubKey ssh.PublicKey, serverSecret []byte, username, path string, salt []byte) ([]byte, error) {
	sigBlob, err := e.signChallenge(ag, pubKey, serverSecret, username, path)
	if err != nil {
		return nil, err
	}
	defer Zeroize(sigBlob)
	return deriveKeyFromSignature(sigBlob, salt)
}

// signChallenge has the agent sign the deterministic challenge for
// (username, path) and returns the signature blob. The challenge does not
// depend on the HKDF salt, so one signature serves both the salted and the
// legacy key derivations.
func (e *Encryptor) signChallenge(ag agent.ExtendedAgent, pubKey ssh.PublicKey, serverSecret []byte, username, path string) ([]byte, error) {
	challenge := BuildChallenge(serverSecret, username, path)
	sig, err := ag.Sign(pubKey, challenge)
	if err != nil {
		return nil, fmt.Errorf("agent sign: %w", err)
	}
	return sig.Blob, nil
}

// deriveKeyFromSignature runs a signature blob through HKDF-SHA256 with the
// given salt to produce an AES-256 key.
func deriveKeyFromSignature(sigBlob, salt []byte) ([]byte, error) {
	reader := hkdf.New(sha256.New, sigBlob, salt, []byte(hkdfInfo))
	key := make([]byte, keySize)
	if _, err := io.ReadFull(reader, key); err != nil {
		return nil, fmt.Errorf("hkdf: %w", err)
	}
	return key, nil
}

// BuildChallenge constructs the deterministic challenge that the agent signs.
// challenge = SHA-256(serverSecret + ":" + "keyhole-v1:" + username + ":" + path)
func BuildChallenge(serverSecret []byte, username, path string) []byte {
	h := sha256.New()
	h.Write(serverSecret)
	h.Write([]byte(":"))
	h.Write([]byte(challengeVer + ":"))
	h.Write([]byte(username))
	h.Write([]byte(":"))
	h.Write([]byte(path))
	return h.Sum(nil)
}
