package vault

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"sort"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"golang.org/x/crypto/hkdf"
	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"

	"go.olrik.dev/keyhole/internal/crypto"
	"go.olrik.dev/keyhole/internal/storage"
)

const (
	vaultKeySize     = 512 // 4096 bits
	wrappingHKDFInfo = "keyhole-vault-wrapping-v1"

	// InviteTTL is how long a vault invite token remains redeemable.
	InviteTTL = 72 * time.Hour
)

// Role represents a vault membership role.
type Role string

const (
	RoleOwner  Role = "owner"
	RoleAdmin  Role = "admin"
	RoleMember Role = "member"
)

type vaultMeta struct {
	Owner   string `json:"owner"`
	Created string `json:"created"`
}

type pendingInvite struct {
	WrappedKey []byte `json:"wrapped_key"`
	Created    string `json:"created"`
}

// Manager handles vault operations: create, key management, and access control.
type Manager struct {
	store        *storage.FileStore
	serverSecret []byte

	// vaultMu provides per-vault mutual exclusion for read-modify-write
	// operations on members.json, preventing TOCTOU race conditions.
	vaultMu    sync.Mutex
	vaultLocks map[string]*sync.Mutex
}

// NewManager creates a vault Manager.
func NewManager(store *storage.FileStore, serverSecret []byte) *Manager {
	return &Manager{
		store:        store,
		serverSecret: serverSecret,
		vaultLocks:   make(map[string]*sync.Mutex),
	}
}

// lockVault acquires a per-vault mutex, creating one if needed.
func (m *Manager) lockVault(name string) {
	m.vaultMu.Lock()
	mu, ok := m.vaultLocks[name]
	if !ok {
		mu = &sync.Mutex{}
		m.vaultLocks[name] = mu
	}
	m.vaultMu.Unlock()
	mu.Lock()
}

// unlockVault releases the per-vault mutex.
func (m *Manager) unlockVault(name string) {
	m.vaultMu.Lock()
	mu := m.vaultLocks[name]
	m.vaultMu.Unlock()
	mu.Unlock()
}

// Create creates a new shared vault. The creator becomes the owner.
// A random vault key is generated and wrapped for the owner using their SSH agent.
func (m *Manager) Create(name, username string, ag agent.ExtendedAgent, pubKey ssh.PublicKey) error {
	if err := ValidateVaultName(name); err != nil {
		return err
	}

	m.lockVault(name)
	defer m.unlockVault(name)

	// Check vault doesn't already exist by verifying both meta.json and the
	// vault directory itself — a partial creation or manual tampering could
	// leave a directory without meta.json.
	if _, err := m.store.ReadVaultMeta(name); err == nil {
		return fmt.Errorf("vault %q already exists", name)
	}
	if m.store.VaultDirExists(name) {
		return fmt.Errorf("vault %q already exists", name)
	}

	// Generate random vault key
	vaultKey := make([]byte, vaultKeySize)
	if _, err := io.ReadFull(rand.Reader, vaultKey); err != nil {
		return fmt.Errorf("generate vault key: %w", err)
	}
	defer crypto.Zeroize(vaultKey)

	// Wrap vault key for the owner
	wrappedKey, err := m.wrapVaultKey(vaultKey, username, name, ag, pubKey)
	if err != nil {
		return fmt.Errorf("wrap vault key: %w", err)
	}

	// Write metadata, members, and vault key. Roll back the entire vault
	// directory on failure to avoid leaving partial state on disk.
	meta := vaultMeta{
		Owner:   username,
		Created: time.Now().UTC().Format(time.RFC3339),
	}
	metaJSON, err := json.Marshal(meta)
	if err != nil {
		return fmt.Errorf("marshal meta: %w", err)
	}
	if err := m.store.WriteVaultMeta(name, metaJSON); err != nil {
		return fmt.Errorf("write meta: %w", err)
	}

	members := map[string]Role{username: RoleOwner}
	membersJSON, err := json.Marshal(members)
	if err != nil {
		m.store.DeleteVault(name)
		return fmt.Errorf("marshal members: %w", err)
	}
	if err := m.store.WriteVaultMembers(name, membersJSON); err != nil {
		m.store.DeleteVault(name)
		return fmt.Errorf("write members: %w", err)
	}

	if err := m.store.WriteVaultKey(name, username, wrappedKey); err != nil {
		m.store.DeleteVault(name)
		return fmt.Errorf("write vault key: %w", err)
	}

	return nil
}

// VaultKey decrypts and returns the vault key for the given user.
// Falls back to legacy (nil-salt) wrapping key derivation if the salted key
// fails, and re-wraps with the salted key on successful fallback.
func (m *Manager) VaultKey(name, username string, ag agent.ExtendedAgent, pubKey ssh.PublicKey) ([]byte, error) {
	wrappedKey, err := m.store.ReadVaultKey(name, username)
	if err != nil {
		return nil, fmt.Errorf("read vault key: %w", err)
	}

	// The signed challenge does not depend on the HKDF salt, so a single
	// agent signature serves the salted derivation, the legacy fallback,
	// and the re-wrap. This keeps agent round-trips (and any per-request
	// confirmation prompts) to one per operation.
	sigBlob, err := m.signWrappingChallenge(username, name, ag, pubKey)
	if err != nil {
		return nil, fmt.Errorf("derive wrapping key: %w", err)
	}
	defer crypto.Zeroize(sigBlob)

	wrappingKey, err := deriveWrappingKeyFromSignature(sigBlob, m.serverSecret)
	if err != nil {
		return nil, fmt.Errorf("derive wrapping key: %w", err)
	}
	defer crypto.Zeroize(wrappingKey)
	legacyKey, err := deriveWrappingKeyFromSignature(sigBlob, nil)
	if err != nil {
		return nil, fmt.Errorf("derive wrapping key: %w", err)
	}
	defer crypto.Zeroize(legacyKey)

	vaultKey, err := crypto.DecryptWithKey(wrappingKey, wrappedKey)
	if err == nil {
		// Perform equivalent work to the legacy fallback path below so that
		// both paths take similar time, preventing timing side-channels that
		// reveal which wrapping key derivation scheme was used.
		crypto.DecryptWithKey(legacyKey, wrappedKey)
		return vaultKey, nil
	}

	// Fall back to legacy (nil-salt) wrapping key
	vaultKey, legacyErr := crypto.DecryptWithKey(legacyKey, wrappedKey)
	if legacyErr != nil {
		return nil, fmt.Errorf("unwrap vault key: %w", err)
	}

	// Re-wrap with salted wrapping key
	newWrapped, encErr := crypto.EncryptWithKey(wrappingKey, vaultKey)
	if encErr == nil {
		if writeErr := m.store.WriteVaultKey(name, username, newWrapped); writeErr != nil {
			log.Printf("warning: failed to re-wrap vault key for %s in vault %s: %v", username, name, writeErr)
		}
	}

	return vaultKey, nil
}

// HasAccess returns true if the user is a member of the vault.
func (m *Manager) HasAccess(name, username string) bool {
	members, err := m.Members(name)
	if err != nil {
		return false
	}
	_, ok := members[username]
	return ok
}

// Members returns the vault's member→role map.
func (m *Manager) Members(name string) (map[string]Role, error) {
	data, err := m.store.ReadVaultMembers(name)
	if err != nil {
		return nil, fmt.Errorf("read members: %w", err)
	}
	var members map[string]Role
	if err := json.Unmarshal(data, &members); err != nil {
		return nil, fmt.Errorf("unmarshal members: %w", err)
	}
	return members, nil
}

// ListVaults returns the names of vaults the user has access to.
func (m *Manager) ListVaults(username string) ([]string, error) {
	allVaults, err := m.store.ListVaults()
	if err != nil {
		return nil, err
	}
	var result []string
	for _, v := range allVaults {
		if m.HasAccess(v, username) {
			result = append(result, v)
		}
	}
	return result, nil
}

// Invite generates a pending invite for targetUser on the vault.
// The inviter must be an owner or admin. Returns an invite token.
func (m *Manager) Invite(name, inviter, targetUser string, ag agent.ExtendedAgent, pubKey ssh.PublicKey) (string, error) {
	m.lockVault(name)
	defer m.unlockVault(name)
	members, err := m.Members(name)
	if err != nil {
		return "", fmt.Errorf("read members: %w", err)
	}

	role, ok := members[inviter]
	if !ok || (role != RoleOwner && role != RoleAdmin) {
		return "", fmt.Errorf("permission denied: %q is not an owner or admin of vault %q", inviter, name)
	}

	// An existing member may be re-invited only if they have lost their
	// wrapped key (e.g. their re-key token from a vault rotation expired).
	rejoining := false
	if _, exists := members[targetUser]; exists {
		if _, err := m.store.ReadVaultKey(name, targetUser); err == nil {
			return "", fmt.Errorf("user %q is already a member of vault %q", targetUser, name)
		}
		rejoining = true
	}

	// Reject if there's already a pending invite to avoid silently
	// invalidating a previously issued token. A key-less member's pending
	// invite is presumed stale (a lost or expired re-key token), so it is
	// replaced instead.
	if !rejoining {
		if _, err := m.store.ReadPendingInvite(name, targetUser); err == nil {
			return "", fmt.Errorf("user %q already has a pending invite for vault %q", targetUser, name)
		}
	}

	// Decrypt the inviter's vault key
	vaultKey, err := m.VaultKey(name, inviter, ag, pubKey)
	if err != nil {
		return "", fmt.Errorf("decrypt vault key: %w", err)
	}
	defer crypto.Zeroize(vaultKey)

	return m.createPendingInvite(name, targetUser, vaultKey)
}

// createPendingInvite generates a random invite token, wraps vaultKey under
// the token-derived key, and writes the pending invite for targetUser,
// replacing any existing one. The caller must hold the vault lock.
func (m *Manager) createPendingInvite(name, targetUser string, vaultKey []byte) (string, error) {
	// Generate a random invite token
	tokenBytes := make([]byte, 32)
	if _, err := io.ReadFull(rand.Reader, tokenBytes); err != nil {
		return "", fmt.Errorf("generate invite token: %w", err)
	}
	defer crypto.Zeroize(tokenBytes)
	token := fmt.Sprintf("%x", tokenBytes)

	// Derive a wrapping key from the token and encrypt the vault key with it
	tokenKey, err := deriveTokenKey(tokenBytes, m.serverSecret, name, targetUser)
	if err != nil {
		return "", fmt.Errorf("derive token key: %w", err)
	}
	wrappedWithToken, err := crypto.EncryptWithKey(tokenKey, vaultKey)
	crypto.Zeroize(tokenKey)
	if err != nil {
		return "", fmt.Errorf("wrap vault key with token: %w", err)
	}

	invite := pendingInvite{
		WrappedKey: wrappedWithToken,
		Created:    time.Now().UTC().Format(time.RFC3339),
	}
	inviteData, err := json.Marshal(invite)
	if err != nil {
		return "", fmt.Errorf("marshal pending invite: %w", err)
	}
	if err := m.store.WritePendingInvite(name, targetUser, inviteData); err != nil {
		return "", fmt.Errorf("write pending invite: %w", err)
	}

	return token, nil
}

// Accept completes a vault invite. The user provides the invite token,
// decrypts the vault key, and re-encrypts it with their own agent-derived key.
func (m *Manager) Accept(name, username, token string, ag agent.ExtendedAgent, pubKey ssh.PublicKey) error {
	m.lockVault(name)
	defer m.unlockVault(name)
	// Read the pending invite. On failure, perform equivalent work to the
	// expiration/token check below so that "no invite" and "wrong token"
	// take similar time, preventing timing side-channels that reveal
	// whether a pending invite exists.
	inviteData, readErr := m.store.ReadPendingInvite(name, username)
	if readErr != nil {
		// Use a dummy invite and run the full verification path so that
		// "no invite" and "wrong token" take similar time, preventing
		// timing side-channels that reveal whether a pending invite exists.
		inviteData = []byte(`{"wrapped_key":"AA==","created":"` +
			time.Now().UTC().Format(time.RFC3339) + `"}`)
	}

	var invite pendingInvite
	if err := json.Unmarshal(inviteData, &invite); err != nil {
		return fmt.Errorf("invalid or expired vault invite")
	}

	// Check if the invite has expired
	created, err := time.Parse(time.RFC3339, invite.Created)
	if err != nil {
		return fmt.Errorf("invalid or expired vault invite")
	}
	if time.Since(created) > InviteTTL {
		m.store.DeletePendingInvite(name, username)
		return fmt.Errorf("invalid or expired vault invite")
	}

	wrappedWithToken := invite.WrappedKey

	// Derive the token key and decrypt the vault key
	tokenRaw, err := hex.DecodeString(token)
	if err != nil {
		return fmt.Errorf("invalid or expired vault invite")
	}
	defer crypto.Zeroize(tokenRaw)

	tokenKey, err := deriveTokenKey(tokenRaw, m.serverSecret, name, username)
	if err != nil {
		return fmt.Errorf("derive token key: %w", err)
	}
	vaultKey, err := crypto.DecryptWithKey(tokenKey, wrappedWithToken)
	crypto.Zeroize(tokenKey)
	if err != nil {
		// Fall back to legacy (nil-salt) token key derivation
		legacyKey, keyErr := deriveTokenKeyWithSalt(tokenRaw, nil, name, username)
		if keyErr != nil {
			return fmt.Errorf("decrypt vault key with token: %w", err)
		}
		vaultKey, err = crypto.DecryptWithKey(legacyKey, wrappedWithToken)
		crypto.Zeroize(legacyKey)
		if err != nil {
			return fmt.Errorf("decrypt vault key with token: %w", err)
		}
	} else {
		// Perform equivalent work to the legacy fallback path above so that
		// both paths take similar time, preventing timing side-channels that
		// reveal which token key derivation scheme was used.
		dummyKey, dummyErr := deriveTokenKeyWithSalt(tokenRaw, nil, name, username)
		if dummyErr == nil {
			crypto.DecryptWithKey(dummyKey, wrappedWithToken)
			crypto.Zeroize(dummyKey)
		}
	}
	defer crypto.Zeroize(vaultKey)

	// Check readErr after performing equivalent cryptographic work above,
	// so that a missing invite is indistinguishable from a wrong token.
	if readErr != nil {
		return fmt.Errorf("invalid or expired vault invite")
	}

	// Wrap the vault key with the user's own agent-derived key
	wrappedKey, err := m.wrapVaultKey(vaultKey, username, name, ag, pubKey)
	if err != nil {
		return fmt.Errorf("wrap vault key: %w", err)
	}

	// Read members before writing the key so a re-joining member (re-keying
	// after a vault rotation) can be distinguished from a first-time join.
	members, err := m.Members(name)
	if err != nil {
		return fmt.Errorf("read members: %w", err)
	}
	_, rejoining := members[username]

	// Write the user's vault key first, then update members.json.
	// If members write fails, clean up the vault key to avoid orphaned state.
	if err := m.store.WriteVaultKey(name, username, wrappedKey); err != nil {
		return fmt.Errorf("write vault key: %w", err)
	}

	// A re-joining member keeps their existing role; members.json is
	// untouched. New members are added with the member role.
	if !rejoining {
		members[username] = RoleMember
		membersJSON, err := json.Marshal(members)
		if err != nil {
			m.store.DeleteVaultKey(name, username)
			return fmt.Errorf("marshal members: %w", err)
		}
		if err := m.store.WriteVaultMembers(name, membersJSON); err != nil {
			m.store.DeleteVaultKey(name, username)
			return fmt.Errorf("write members: %w", err)
		}
	}

	// Remove pending invite — log failures since stale invite files waste
	// storage but don't affect correctness.
	if err := m.store.DeletePendingInvite(name, username); err != nil {
		log.Printf("warning: failed to delete pending invite for %s in vault %s: %v", username, name, err)
	}

	return nil
}

// Promote promotes a vault member to admin. Only owners and admins can promote.
func (m *Manager) Promote(name, promoter, targetUser string) error {
	m.lockVault(name)
	defer m.unlockVault(name)
	members, err := m.Members(name)
	if err != nil {
		return fmt.Errorf("read members: %w", err)
	}

	promoterRole, ok := members[promoter]
	if !ok || (promoterRole != RoleOwner && promoterRole != RoleAdmin) {
		return fmt.Errorf("permission denied: %q is not an owner or admin of vault %q", promoter, name)
	}

	targetRole, ok := members[targetUser]
	if !ok {
		return fmt.Errorf("user %q is not a member of vault %q", targetUser, name)
	}
	if targetRole == RoleOwner {
		return fmt.Errorf("cannot promote the owner")
	}
	if targetRole == RoleAdmin {
		return fmt.Errorf("user %q is already an admin", targetUser)
	}

	members[targetUser] = RoleAdmin
	membersJSON, err := json.Marshal(members)
	if err != nil {
		return fmt.Errorf("marshal members: %w", err)
	}
	return m.store.WriteVaultMembers(name, membersJSON)
}

// Demote demotes a vault admin to member. Only owners and admins can demote.
func (m *Manager) Demote(name, demoter, targetUser string) error {
	m.lockVault(name)
	defer m.unlockVault(name)
	members, err := m.Members(name)
	if err != nil {
		return fmt.Errorf("read members: %w", err)
	}

	demoterRole, ok := members[demoter]
	if !ok || (demoterRole != RoleOwner && demoterRole != RoleAdmin) {
		return fmt.Errorf("permission denied: %q is not an owner or admin of vault %q", demoter, name)
	}

	targetRole, ok := members[targetUser]
	if !ok {
		return fmt.Errorf("user %q is not a member of vault %q", targetUser, name)
	}
	if targetRole == RoleOwner {
		return fmt.Errorf("cannot demote the owner")
	}
	if targetRole == RoleMember {
		return fmt.Errorf("user %q is already a member", targetUser)
	}

	members[targetUser] = RoleMember
	membersJSON, err := json.Marshal(members)
	if err != nil {
		return fmt.Errorf("marshal members: %w", err)
	}
	return m.store.WriteVaultMembers(name, membersJSON)
}

// Revoke removes a user from a vault. Only owners and admins can revoke.
// The owner cannot be revoked. The user's wrapped vault key is also deleted.
func (m *Manager) Revoke(name, revoker, targetUser string) error {
	m.lockVault(name)
	defer m.unlockVault(name)
	members, err := m.Members(name)
	if err != nil {
		return fmt.Errorf("read members: %w", err)
	}

	revokerRole, ok := members[revoker]
	if !ok || (revokerRole != RoleOwner && revokerRole != RoleAdmin) {
		return fmt.Errorf("permission denied: %q is not an owner or admin of vault %q", revoker, name)
	}

	targetRole, ok := members[targetUser]
	if !ok {
		return fmt.Errorf("user %q is not a member of vault %q", targetUser, name)
	}
	if targetRole == RoleOwner {
		return fmt.Errorf("cannot revoke the owner")
	}

	// Remove from members
	delete(members, targetUser)
	membersJSON, err := json.Marshal(members)
	if err != nil {
		return fmt.Errorf("marshal members: %w", err)
	}
	if err := m.store.WriteVaultMembers(name, membersJSON); err != nil {
		return fmt.Errorf("write members: %w", err)
	}

	// Delete the user's wrapped vault key (may not exist if invite was never accepted)
	if err := m.store.DeleteVaultKey(name, targetUser); err != nil && err != storage.ErrNotFound {
		log.Printf("warning: failed to delete vault key for %s in vault %s: %v", targetUser, name, err)
	}

	// Clean up any pending invite to prevent a revoked user from rejoining
	// via a stale invite token.
	if err := m.store.DeletePendingInvite(name, targetUser); err != nil && err != storage.ErrNotFound {
		return fmt.Errorf("revoked membership but failed to delete pending invite: %w", err)
	}

	return nil
}

// Reinvite describes a user who must redeem a fresh invite token to regain
// access after a vault key rotation.
type Reinvite struct {
	User  string
	Role  Role // current vault role; empty for not-yet-accepted invitees
	Token string
}

// Rotate replaces the vault key, re-encrypts all vault secrets under it, and
// preserves the rotator's access. Every other member and pending invitee is
// issued a fresh invite token that must be redeemed with Accept to regain
// access; their old wrapped keys and invites are invalidated. Only owners
// and admins may rotate.
//
// All writes are staged before a single atomic commit (the rename of the
// rotator's staged wrapped key), so a crash either leaves the vault untouched
// or in a committed state that the next Rotate rolls forward.
func (m *Manager) Rotate(name, rotator string, ag agent.ExtendedAgent, pubKey ssh.PublicKey) ([]Reinvite, error) {
	m.lockVault(name)
	defer m.unlockVault(name)

	members, err := m.Members(name)
	if err != nil {
		return nil, fmt.Errorf("read members: %w", err)
	}
	role, ok := members[rotator]
	if !ok || (role != RoleOwner && role != RoleAdmin) {
		return nil, fmt.Errorf("permission denied: %q is not an owner or admin of vault %q", rotator, name)
	}

	// Repair any state left behind by an interrupted rotation before
	// reading the current vault key.
	if err := m.recoverRotation(name); err != nil {
		return nil, fmt.Errorf("recover interrupted rotation: %w", err)
	}

	oldKey, err := m.VaultKey(name, rotator, ag, pubKey)
	if err != nil {
		return nil, fmt.Errorf("decrypt vault key: %w", err)
	}
	defer crypto.Zeroize(oldKey)

	newKey := make([]byte, vaultKeySize)
	if _, err := io.ReadFull(rand.Reader, newKey); err != nil {
		return nil, fmt.Errorf("generate vault key: %w", err)
	}
	defer crypto.Zeroize(newKey)

	wrappedKey, err := m.wrapVaultKey(newKey, rotator, name, ag, pubKey)
	if err != nil {
		return nil, fmt.Errorf("wrap vault key: %w", err)
	}

	// Stage the new wrapped key and the re-encrypted secrets. Any failure
	// before the commit discards the staging and leaves the vault untouched.
	discard := func() {
		m.store.RemoveStagedVaultKey(name, rotator)
		m.store.RemoveStagedVaultSecrets(name)
	}
	if err := m.store.StageVaultKey(name, rotator, wrappedKey); err != nil {
		return nil, fmt.Errorf("stage vault key: %w", err)
	}
	if err := m.store.BeginVaultSecretsStaging(name); err != nil {
		discard()
		return nil, fmt.Errorf("begin secrets staging: %w", err)
	}
	paths, err := m.store.ListVaultSecrets(name, "")
	if err != nil {
		discard()
		return nil, fmt.Errorf("list secrets: %w", err)
	}
	for _, path := range paths {
		ciphertext, err := m.store.ReadVaultSecret(name, path)
		if err != nil {
			discard()
			return nil, fmt.Errorf("read secret %q: %w", path, err)
		}
		plaintext, err := crypto.DecryptVaultSecret(oldKey, path, m.serverSecret, ciphertext, nil)
		if err != nil {
			discard()
			return nil, fmt.Errorf("decrypt secret %q: %w", path, err)
		}
		secretKey, err := crypto.DeriveVaultSecretKey(newKey, path, m.serverSecret)
		if err != nil {
			crypto.Zeroize(plaintext)
			discard()
			return nil, fmt.Errorf("derive secret key for %q: %w", path, err)
		}
		newCiphertext, err := crypto.EncryptWithKey(secretKey, plaintext)
		crypto.Zeroize(secretKey)
		crypto.Zeroize(plaintext)
		if err != nil {
			discard()
			return nil, fmt.Errorf("encrypt secret %q: %w", path, err)
		}
		if err := m.store.StageVaultSecret(name, path, newCiphertext); err != nil {
			discard()
			return nil, fmt.Errorf("stage secret %q: %w", path, err)
		}
	}

	// Commit point: after this rename the rotation is in effect and any
	// failure is repaired by rolling forward, never back.
	if err := m.store.CommitStagedVaultKey(name, rotator); err != nil {
		discard()
		return nil, fmt.Errorf("commit vault key: %w", err)
	}
	if err := m.store.SwapVaultSecrets(name); err != nil {
		return nil, fmt.Errorf("rotation committed but secrets swap incomplete; rerun vault rotate: %w", err)
	}

	// Invalidate everyone else's access to the old key and issue fresh
	// invite tokens: members lose their wrapped keys, and pending invitees
	// get replacements for invites that wrapped the old key.
	pending, err := m.store.ListPendingInvites(name)
	if err != nil {
		return nil, fmt.Errorf("rotation complete but listing pending invites failed: %w", err)
	}
	users := make([]string, 0, len(members)+len(pending))
	for user := range members {
		if user != rotator {
			users = append(users, user)
		}
	}
	for _, user := range pending {
		if _, isMember := members[user]; !isMember {
			users = append(users, user)
		}
	}
	sort.Strings(users)

	reinvites := make([]Reinvite, 0, len(users))
	for _, user := range users {
		if _, isMember := members[user]; isMember {
			if err := m.store.DeleteVaultKey(name, user); err != nil && err != storage.ErrNotFound {
				return nil, fmt.Errorf("rotation complete but deleting old key for %q failed: %w", user, err)
			}
		}
		token, err := m.createPendingInvite(name, user, newKey)
		if err != nil {
			return nil, fmt.Errorf("rotation complete but re-invite for %q failed; use vault invite: %w", user, err)
		}
		reinvites = append(reinvites, Reinvite{User: user, Role: members[user], Token: token})
	}

	return reinvites, nil
}

// recoverRotation repairs on-disk state left by an interrupted rotation:
// uncommitted staging is discarded; a committed but unfinished secrets swap
// is rolled forward. The caller must hold the vault lock.
func (m *Manager) recoverRotation(name string) error {
	staged, err := m.store.ListStagedVaultKeys(name)
	if err != nil {
		return fmt.Errorf("list staged vault keys: %w", err)
	}
	if len(staged) > 0 {
		// A staged wrapped key exists only before the commit point, so the
		// interrupted rotation never took effect: discard all its staging.
		for _, user := range staged {
			if err := m.store.RemoveStagedVaultKey(name, user); err != nil {
				return fmt.Errorf("remove staged vault key for %q: %w", user, err)
			}
		}
		return m.store.RemoveStagedVaultSecrets(name)
	}
	if m.store.HasStagedVaultSecrets(name) || m.store.HasOldVaultSecrets(name) {
		// No staged wrapped key but staged or displaced secrets remain: the
		// interrupted rotation committed, so roll its swap forward.
		return m.store.SwapVaultSecrets(name)
	}
	return nil
}

// Destroy permanently deletes a vault. Only the vault owner can do this.
func (m *Manager) Destroy(name, username string) error {
	m.lockVault(name)
	defer m.unlockVault(name)
	data, err := m.store.ReadVaultMeta(name)
	if err != nil {
		return fmt.Errorf("read vault meta: %w", err)
	}
	var meta vaultMeta
	if err := json.Unmarshal(data, &meta); err != nil {
		return fmt.Errorf("unmarshal meta: %w", err)
	}
	if meta.Owner != username {
		return fmt.Errorf("only the vault owner can destroy a vault")
	}
	return m.store.DeleteVault(name)
}

// deriveTokenKey derives an AES-256 key from an invite token using HKDF-SHA256,
// with serverSecret as the HKDF salt.
func deriveTokenKey(tokenBytes, serverSecret []byte, vaultName, username string) ([]byte, error) {
	return deriveTokenKeyWithSalt(tokenBytes, serverSecret, vaultName, username)
}

func deriveTokenKeyWithSalt(tokenBytes, salt []byte, vaultName, username string) ([]byte, error) {
	// Colon-separated info is unambiguous because vault names and usernames
	// are validated to reject ':' characters at input.
	info := "keyhole-vault-invite-v1:" + vaultName + ":" + username
	reader := hkdf.New(sha256.New, tokenBytes, salt, []byte(info))
	key := make([]byte, 32)
	if _, err := io.ReadFull(reader, key); err != nil {
		return nil, fmt.Errorf("hkdf derive token key: %w", err)
	}
	return key, nil
}

// wrapVaultKey encrypts the vault key for a user using their agent-derived wrapping key.
func (m *Manager) wrapVaultKey(vaultKey []byte, username, vaultName string, ag agent.ExtendedAgent, pubKey ssh.PublicKey) ([]byte, error) {
	wrappingKey, err := m.deriveWrappingKey(username, vaultName, ag, pubKey)
	if err != nil {
		return nil, err
	}
	defer crypto.Zeroize(wrappingKey)
	return crypto.EncryptWithKey(wrappingKey, vaultKey)
}

// deriveWrappingKey derives the AES-256 wrapping key for a user's vault key copy,
// using serverSecret as the HKDF salt.
func (m *Manager) deriveWrappingKey(username, vaultName string, ag agent.ExtendedAgent, pubKey ssh.PublicKey) ([]byte, error) {
	return m.deriveWrappingKeyWithSalt(username, vaultName, ag, pubKey, m.serverSecret)
}

func (m *Manager) deriveWrappingKeyWithSalt(username, vaultName string, ag agent.ExtendedAgent, pubKey ssh.PublicKey, salt []byte) ([]byte, error) {
	sigBlob, err := m.signWrappingChallenge(username, vaultName, ag, pubKey)
	if err != nil {
		return nil, err
	}
	defer crypto.Zeroize(sigBlob)
	return deriveWrappingKeyFromSignature(sigBlob, salt)
}

// signWrappingChallenge has the agent sign the deterministic vault-key
// wrapping challenge and returns the signature blob. The challenge does not
// depend on the HKDF salt, so one signature serves both the salted and the
// legacy wrapping-key derivations.
func (m *Manager) signWrappingChallenge(username, vaultName string, ag agent.ExtendedAgent, pubKey ssh.PublicKey) ([]byte, error) {
	path := "__vault_key__/" + vaultName
	challenge := crypto.BuildChallenge(m.serverSecret, username, path)

	sig, err := ag.Sign(pubKey, challenge)
	if err != nil {
		return nil, fmt.Errorf("agent sign: %w", err)
	}
	return sig.Blob, nil
}

// deriveWrappingKeyFromSignature runs a signature blob through HKDF-SHA256
// with the given salt to produce an AES-256 wrapping key.
func deriveWrappingKeyFromSignature(sigBlob, salt []byte) ([]byte, error) {
	reader := hkdf.New(sha256.New, sigBlob, salt, []byte(wrappingHKDFInfo))
	key := make([]byte, 32)
	if _, err := io.ReadFull(reader, key); err != nil {
		return nil, fmt.Errorf("hkdf: %w", err)
	}
	return key, nil
}

const maxVaultNameLength = 64

// ValidateVaultName checks that a vault name is safe and not reserved.
func ValidateVaultName(name string) error {
	if name == "" {
		return fmt.Errorf("vault name cannot be empty")
	}
	if len(name) > maxVaultNameLength {
		return fmt.Errorf("vault name exceeds maximum length of %d characters", maxVaultNameLength)
	}
	if name == "personal" {
		return fmt.Errorf("vault name %q is reserved", name)
	}
	if strings.HasPrefix(name, "_") {
		return fmt.Errorf("vault names starting with '_' are reserved")
	}
	// Vault names appear in other members' terminals (vault list, move
	// confirmations), so control characters (C0, DEL, C1) and invalid UTF-8
	// are rejected to prevent terminal escape injection.
	if !utf8.ValidString(name) {
		return fmt.Errorf("vault name contains invalid UTF-8")
	}
	for _, c := range name {
		if c == '/' || c == '.' || c == '\\' || c == ':' || c == '\x00' ||
			c == '*' || c == '?' || c == '[' || c == ']' ||
			c < 0x20 || c == 0x7f || (c >= 0x80 && c <= 0x9f) {
			return fmt.Errorf("vault name contains invalid character %q", c)
		}
	}
	return nil
}
