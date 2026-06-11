package vault_test

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"

	"go.olrik.dev/keyhole/internal/crypto"
	"go.olrik.dev/keyhole/internal/storage"
	"go.olrik.dev/keyhole/internal/vault"
)

func newTestAgent(t *testing.T) (agent.ExtendedAgent, ssh.PublicKey) {
	t.Helper()
	edPub, edPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	sshPub, err := ssh.NewPublicKey(edPub)
	if err != nil {
		t.Fatalf("NewPublicKey: %v", err)
	}
	kr := agent.NewKeyring()
	if err := kr.Add(agent.AddedKey{PrivateKey: edPriv}); err != nil {
		t.Fatalf("agent.Add: %v", err)
	}
	return kr.(agent.ExtendedAgent), sshPub
}

func TestCreate(t *testing.T) {
	dir := t.TempDir()
	store := storage.NewFileStore(dir)
	ag, pubKey := newTestAgent(t)

	mgr := vault.NewManager(store, []byte("server-secret"))

	if err := mgr.Create("teamvault", "alice", ag, pubKey); err != nil {
		t.Fatalf("Create: %v", err)
	}

	// Vault should exist and alice should be the owner
	members, err := mgr.Members("teamvault")
	if err != nil {
		t.Fatalf("Members: %v", err)
	}
	role, ok := members["alice"]
	if !ok {
		t.Fatal("alice not in members")
	}
	if role != "owner" {
		t.Errorf("alice role = %q, want owner", role)
	}
}

func TestCreateDuplicate(t *testing.T) {
	dir := t.TempDir()
	store := storage.NewFileStore(dir)
	ag, pubKey := newTestAgent(t)

	mgr := vault.NewManager(store, []byte("server-secret"))
	if err := mgr.Create("tv", "alice", ag, pubKey); err != nil {
		t.Fatalf("Create: %v", err)
	}

	err := mgr.Create("tv", "alice", ag, pubKey)
	if err == nil {
		t.Error("expected error creating duplicate vault")
	}
}

func TestVaultKey(t *testing.T) {
	dir := t.TempDir()
	store := storage.NewFileStore(dir)
	ag, pubKey := newTestAgent(t)

	mgr := vault.NewManager(store, []byte("server-secret"))
	if err := mgr.Create("tv", "alice", ag, pubKey); err != nil {
		t.Fatalf("Create: %v", err)
	}

	key, err := mgr.VaultKey("tv", "alice", ag, pubKey)
	if err != nil {
		t.Fatalf("VaultKey: %v", err)
	}
	if len(key) != 512 {
		t.Errorf("vault key length = %d, want 512", len(key))
	}
}

func TestHasAccess(t *testing.T) {
	dir := t.TempDir()
	store := storage.NewFileStore(dir)
	ag, pubKey := newTestAgent(t)

	mgr := vault.NewManager(store, []byte("server-secret"))
	if err := mgr.Create("tv", "alice", ag, pubKey); err != nil {
		t.Fatalf("Create: %v", err)
	}

	if !mgr.HasAccess("tv", "alice") {
		t.Error("alice should have access to tv")
	}
	if mgr.HasAccess("tv", "bob") {
		t.Error("bob should not have access to tv")
	}
}

func TestListVaults(t *testing.T) {
	dir := t.TempDir()
	store := storage.NewFileStore(dir)
	ag, pubKey := newTestAgent(t)

	mgr := vault.NewManager(store, []byte("server-secret"))
	if err := mgr.Create("alpha", "alice", ag, pubKey); err != nil {
		t.Fatalf("Create alpha: %v", err)
	}
	if err := mgr.Create("beta", "alice", ag, pubKey); err != nil {
		t.Fatalf("Create beta: %v", err)
	}

	vaults, err := mgr.ListVaults("alice")
	if err != nil {
		t.Fatalf("ListVaults: %v", err)
	}
	if len(vaults) != 2 {
		t.Errorf("ListVaults = %v (len %d), want 2", vaults, len(vaults))
	}
}

func TestInviteAndAccept(t *testing.T) {
	dir := t.TempDir()
	store := storage.NewFileStore(dir)
	aliceAg, alicePub := newTestAgent(t)
	bobAg, bobPub := newTestAgent(t)

	mgr := vault.NewManager(store, []byte("server-secret"))
	if err := mgr.Create("tv", "alice", aliceAg, alicePub); err != nil {
		t.Fatalf("Create: %v", err)
	}

	// Alice invites bob
	token, err := mgr.Invite("tv", "alice", "bob", aliceAg, alicePub)
	if err != nil {
		t.Fatalf("Invite: %v", err)
	}
	if token == "" {
		t.Fatal("invite token is empty")
	}

	// Bob should not have access yet
	if mgr.HasAccess("tv", "bob") {
		t.Error("bob should not have access before accepting")
	}

	// Bob accepts the invite
	if err := mgr.Accept("tv", "bob", token, bobAg, bobPub); err != nil {
		t.Fatalf("Accept: %v", err)
	}

	// Bob should now have access
	if !mgr.HasAccess("tv", "bob") {
		t.Error("bob should have access after accepting")
	}

	// Bob should be able to decrypt the vault key
	key, err := mgr.VaultKey("tv", "bob", bobAg, bobPub)
	if err != nil {
		t.Fatalf("VaultKey (bob): %v", err)
	}
	aliceKey, err := mgr.VaultKey("tv", "alice", aliceAg, alicePub)
	if err != nil {
		t.Fatalf("VaultKey (alice): %v", err)
	}
	if string(key) != string(aliceKey) {
		t.Error("bob and alice should have the same vault key")
	}
}

func TestInviteWrongToken(t *testing.T) {
	dir := t.TempDir()
	store := storage.NewFileStore(dir)
	aliceAg, alicePub := newTestAgent(t)
	bobAg, bobPub := newTestAgent(t)

	mgr := vault.NewManager(store, []byte("server-secret"))
	if err := mgr.Create("tv", "alice", aliceAg, alicePub); err != nil {
		t.Fatalf("Create: %v", err)
	}

	if _, err := mgr.Invite("tv", "alice", "bob", aliceAg, alicePub); err != nil {
		t.Fatalf("Invite: %v", err)
	}

	// Wrong token should fail
	err := mgr.Accept("tv", "bob", "wrong-token", bobAg, bobPub)
	if err == nil {
		t.Error("expected error accepting with wrong token")
	}
}

func TestInviteNonOwnerFails(t *testing.T) {
	dir := t.TempDir()
	store := storage.NewFileStore(dir)
	aliceAg, alicePub := newTestAgent(t)
	bobAg, bobPub := newTestAgent(t)

	mgr := vault.NewManager(store, []byte("server-secret"))
	if err := mgr.Create("tv", "alice", aliceAg, alicePub); err != nil {
		t.Fatalf("Create: %v", err)
	}

	// Bob (not a member) can't invite
	_, err := mgr.Invite("tv", "bob", "charlie", bobAg, bobPub)
	if err == nil {
		t.Error("expected error when non-member invites")
	}
}

func TestPromote(t *testing.T) {
	dir := t.TempDir()
	store := storage.NewFileStore(dir)
	aliceAg, alicePub := newTestAgent(t)
	bobAg, bobPub := newTestAgent(t)

	mgr := vault.NewManager(store, []byte("server-secret"))
	if err := mgr.Create("tv", "alice", aliceAg, alicePub); err != nil {
		t.Fatalf("Create: %v", err)
	}

	token, _ := mgr.Invite("tv", "alice", "bob", aliceAg, alicePub)
	mgr.Accept("tv", "bob", token, bobAg, bobPub)

	// Bob is a member, promote to admin
	if err := mgr.Promote("tv", "alice", "bob"); err != nil {
		t.Fatalf("Promote: %v", err)
	}

	members, _ := mgr.Members("tv")
	if members["bob"] != vault.RoleAdmin {
		t.Errorf("bob role = %q, want admin", members["bob"])
	}
}

func TestDemote(t *testing.T) {
	dir := t.TempDir()
	store := storage.NewFileStore(dir)
	aliceAg, alicePub := newTestAgent(t)
	bobAg, bobPub := newTestAgent(t)

	mgr := vault.NewManager(store, []byte("server-secret"))
	if err := mgr.Create("tv", "alice", aliceAg, alicePub); err != nil {
		t.Fatalf("Create: %v", err)
	}

	token, _ := mgr.Invite("tv", "alice", "bob", aliceAg, alicePub)
	mgr.Accept("tv", "bob", token, bobAg, bobPub)
	mgr.Promote("tv", "alice", "bob")

	// Verify bob is admin
	members, _ := mgr.Members("tv")
	if members["bob"] != vault.RoleAdmin {
		t.Fatalf("bob role = %q, want admin", members["bob"])
	}

	// Demote bob back to member
	if err := mgr.Demote("tv", "alice", "bob"); err != nil {
		t.Fatalf("Demote: %v", err)
	}

	members, _ = mgr.Members("tv")
	if members["bob"] != vault.RoleMember {
		t.Errorf("bob role = %q, want member", members["bob"])
	}
}

func TestDemoteOwnerFails(t *testing.T) {
	dir := t.TempDir()
	store := storage.NewFileStore(dir)
	aliceAg, alicePub := newTestAgent(t)
	bobAg, bobPub := newTestAgent(t)

	mgr := vault.NewManager(store, []byte("server-secret"))
	if err := mgr.Create("tv", "alice", aliceAg, alicePub); err != nil {
		t.Fatalf("Create: %v", err)
	}

	// Invite bob, accept, promote to admin
	token, _ := mgr.Invite("tv", "alice", "bob", aliceAg, alicePub)
	mgr.Accept("tv", "bob", token, bobAg, bobPub)
	mgr.Promote("tv", "alice", "bob")

	// Cannot demote the owner
	err := mgr.Demote("tv", "bob", "alice")
	if err == nil {
		t.Error("expected error demoting the owner")
	}
}

func TestDemoteMemberFails(t *testing.T) {
	dir := t.TempDir()
	store := storage.NewFileStore(dir)
	aliceAg, alicePub := newTestAgent(t)
	bobAg, bobPub := newTestAgent(t)

	mgr := vault.NewManager(store, []byte("server-secret"))
	if err := mgr.Create("tv", "alice", aliceAg, alicePub); err != nil {
		t.Fatalf("Create: %v", err)
	}

	token, _ := mgr.Invite("tv", "alice", "bob", aliceAg, alicePub)
	mgr.Accept("tv", "bob", token, bobAg, bobPub)

	// Cannot demote someone who is already a member
	err := mgr.Demote("tv", "alice", "bob")
	if err == nil {
		t.Error("expected error demoting a member")
	}
}

func TestMemberCannotDemote(t *testing.T) {
	dir := t.TempDir()
	store := storage.NewFileStore(dir)
	aliceAg, alicePub := newTestAgent(t)
	bobAg, bobPub := newTestAgent(t)
	charlieAg, charliePub := newTestAgent(t)

	mgr := vault.NewManager(store, []byte("server-secret"))
	if err := mgr.Create("tv", "alice", aliceAg, alicePub); err != nil {
		t.Fatalf("Create: %v", err)
	}

	// Invite bob and charlie, promote both to admin
	tokenB, _ := mgr.Invite("tv", "alice", "bob", aliceAg, alicePub)
	mgr.Accept("tv", "bob", tokenB, bobAg, bobPub)

	tokenC, _ := mgr.Invite("tv", "alice", "charlie", aliceAg, alicePub)
	mgr.Accept("tv", "charlie", tokenC, charlieAg, charliePub)
	mgr.Promote("tv", "alice", "charlie")

	// Bob (member) cannot demote charlie (admin)
	err := mgr.Demote("tv", "bob", "charlie")
	if err == nil {
		t.Error("expected error when member tries to demote")
	}
}

func TestAdminCanInvite(t *testing.T) {
	dir := t.TempDir()
	store := storage.NewFileStore(dir)
	aliceAg, alicePub := newTestAgent(t)
	bobAg, bobPub := newTestAgent(t)

	mgr := vault.NewManager(store, []byte("server-secret"))
	if err := mgr.Create("tv", "alice", aliceAg, alicePub); err != nil {
		t.Fatalf("Create: %v", err)
	}

	// Invite bob, accept, promote to admin
	token, _ := mgr.Invite("tv", "alice", "bob", aliceAg, alicePub)
	mgr.Accept("tv", "bob", token, bobAg, bobPub)
	mgr.Promote("tv", "alice", "bob")

	// Bob (admin) should be able to invite charlie
	_, err := mgr.Invite("tv", "bob", "charlie", bobAg, bobPub)
	if err != nil {
		t.Errorf("admin invite: %v", err)
	}
}

func TestMemberCannotInvite(t *testing.T) {
	dir := t.TempDir()
	store := storage.NewFileStore(dir)
	aliceAg, alicePub := newTestAgent(t)
	bobAg, bobPub := newTestAgent(t)

	mgr := vault.NewManager(store, []byte("server-secret"))
	if err := mgr.Create("tv", "alice", aliceAg, alicePub); err != nil {
		t.Fatalf("Create: %v", err)
	}

	token, _ := mgr.Invite("tv", "alice", "bob", aliceAg, alicePub)
	mgr.Accept("tv", "bob", token, bobAg, bobPub)

	// Bob (member, not admin) should NOT be able to invite
	_, err := mgr.Invite("tv", "bob", "charlie", bobAg, bobPub)
	if err == nil {
		t.Error("expected error when member tries to invite")
	}
}

func TestValidateVaultName(t *testing.T) {
	dir := t.TempDir()
	store := storage.NewFileStore(dir)
	ag, pubKey := newTestAgent(t)

	mgr := vault.NewManager(store, []byte("server-secret"))

	tests := []struct {
		name    string
		wantErr bool
	}{
		{"valid", false},
		{"my-vault", false},
		{"personal", true},  // reserved
		{"_internal", true}, // reserved prefix
		{"has/slash", true},
		{"has.dot", true},
		{"has:colon", true},
		{"has\\back", true},
		{"", true},
		{"esc\x1b[2Jname", true},   // ANSI escape (terminal injection)
		{"new\nline", true},        // C0 control character
		{"tab\there", true},        // C0 control character
		{"del\x7fchar", true},      // DEL
		{"csi\u009bname", true},   // C1 control character
		{"bad\xffutf8", true},      // invalid UTF-8
		{"æbleflæsk", false},       // non-ASCII letters are fine
	}
	for _, tt := range tests {
		err := mgr.Create(tt.name, "alice", ag, pubKey)
		if (err != nil) != tt.wantErr {
			t.Errorf("Create(%q) err=%v, wantErr=%v", tt.name, err, tt.wantErr)
		}
	}
}

func TestInviteTokenDomainSeparation(t *testing.T) {
	dir := t.TempDir()
	store := storage.NewFileStore(dir)
	aliceAg, alicePub := newTestAgent(t)
	bobAg, bobPub := newTestAgent(t)
	charlieAg, charliePub := newTestAgent(t)

	mgr := vault.NewManager(store, []byte("server-secret"))

	// Create two vaults
	if err := mgr.Create("vault-a", "alice", aliceAg, alicePub); err != nil {
		t.Fatalf("Create vault-a: %v", err)
	}
	if err := mgr.Create("vault-b", "alice", aliceAg, alicePub); err != nil {
		t.Fatalf("Create vault-b: %v", err)
	}

	// Invite bob to vault-a
	tokenA, err := mgr.Invite("vault-a", "alice", "bob", aliceAg, alicePub)
	if err != nil {
		t.Fatalf("Invite bob to vault-a: %v", err)
	}

	// Invite charlie to vault-b
	_, err = mgr.Invite("vault-b", "alice", "charlie", aliceAg, alicePub)
	if err != nil {
		t.Fatalf("Invite charlie to vault-b: %v", err)
	}

	// Bob's token for vault-a should NOT work for charlie on vault-b
	// (different vault name and username in HKDF info)
	err = mgr.Accept("vault-b", "charlie", tokenA, charlieAg, charliePub)
	if err == nil {
		t.Error("expected error using vault-a token to accept vault-b invite")
	}

	// Bob's token should work for vault-a
	if err := mgr.Accept("vault-a", "bob", tokenA, bobAg, bobPub); err != nil {
		t.Fatalf("Accept vault-a with correct token: %v", err)
	}
}

func TestExpiredVaultInvite(t *testing.T) {
	dir := t.TempDir()
	store := storage.NewFileStore(dir)
	aliceAg, alicePub := newTestAgent(t)
	bobAg, bobPub := newTestAgent(t)

	mgr := vault.NewManager(store, []byte("server-secret"))
	if err := mgr.Create("tv", "alice", aliceAg, alicePub); err != nil {
		t.Fatalf("Create: %v", err)
	}

	token, err := mgr.Invite("tv", "alice", "bob", aliceAg, alicePub)
	if err != nil {
		t.Fatalf("Invite: %v", err)
	}

	// Tamper with the pending invite's timestamp to make it expired
	invitePath := filepath.Join(dir, "vaults", "tv", "pending", "bob.invite")
	data, err := os.ReadFile(invitePath)
	if err != nil {
		t.Fatalf("ReadFile: %v", err)
	}
	var invite struct {
		WrappedKey json.RawMessage `json:"wrapped_key"`
		Created    string          `json:"created"`
	}
	if err := json.Unmarshal(data, &invite); err != nil {
		t.Fatalf("Unmarshal: %v", err)
	}
	// Set creation time to 4 days ago (beyond 72h TTL)
	invite.Created = time.Now().Add(-96 * time.Hour).UTC().Format(time.RFC3339)
	tampered, _ := json.Marshal(invite)
	if err := os.WriteFile(invitePath, tampered, 0600); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}

	err = mgr.Accept("tv", "bob", token, bobAg, bobPub)
	if err == nil {
		t.Error("expected error accepting expired vault invite")
	}
	if !strings.Contains(err.Error(), "expired") {
		t.Errorf("error = %q, expected to mention 'expired'", err)
	}
}

func TestRevoke(t *testing.T) {
	dir := t.TempDir()
	store := storage.NewFileStore(dir)
	aliceAg, alicePub := newTestAgent(t)
	bobAg, bobPub := newTestAgent(t)

	mgr := vault.NewManager(store, []byte("server-secret"))
	if err := mgr.Create("tv", "alice", aliceAg, alicePub); err != nil {
		t.Fatalf("Create: %v", err)
	}

	token, _ := mgr.Invite("tv", "alice", "bob", aliceAg, alicePub)
	mgr.Accept("tv", "bob", token, bobAg, bobPub)

	// Bob should have access
	if !mgr.HasAccess("tv", "bob") {
		t.Fatal("bob should have access before revoke")
	}

	// Revoke bob
	if err := mgr.Revoke("tv", "alice", "bob"); err != nil {
		t.Fatalf("Revoke: %v", err)
	}

	// Bob should no longer have access
	if mgr.HasAccess("tv", "bob") {
		t.Error("bob should not have access after revoke")
	}

	// Bob's wrapped key file should be deleted
	_, err := store.ReadVaultKey("tv", "bob")
	if err == nil {
		t.Error("bob's vault key should be deleted after revoke")
	}
}

func TestRevokeOwnerFails(t *testing.T) {
	dir := t.TempDir()
	store := storage.NewFileStore(dir)
	aliceAg, alicePub := newTestAgent(t)
	bobAg, bobPub := newTestAgent(t)

	mgr := vault.NewManager(store, []byte("server-secret"))
	if err := mgr.Create("tv", "alice", aliceAg, alicePub); err != nil {
		t.Fatalf("Create: %v", err)
	}

	token, _ := mgr.Invite("tv", "alice", "bob", aliceAg, alicePub)
	mgr.Accept("tv", "bob", token, bobAg, bobPub)
	mgr.Promote("tv", "alice", "bob")

	// Cannot revoke the owner
	err := mgr.Revoke("tv", "bob", "alice")
	if err == nil {
		t.Error("expected error revoking the owner")
	}
}

func TestMemberCannotRevoke(t *testing.T) {
	dir := t.TempDir()
	store := storage.NewFileStore(dir)
	aliceAg, alicePub := newTestAgent(t)
	bobAg, bobPub := newTestAgent(t)
	charlieAg, charliePub := newTestAgent(t)

	mgr := vault.NewManager(store, []byte("server-secret"))
	if err := mgr.Create("tv", "alice", aliceAg, alicePub); err != nil {
		t.Fatalf("Create: %v", err)
	}

	tokenB, _ := mgr.Invite("tv", "alice", "bob", aliceAg, alicePub)
	mgr.Accept("tv", "bob", tokenB, bobAg, bobPub)

	tokenC, _ := mgr.Invite("tv", "alice", "charlie", aliceAg, alicePub)
	mgr.Accept("tv", "charlie", tokenC, charlieAg, charliePub)

	// Bob (member) cannot revoke charlie
	err := mgr.Revoke("tv", "bob", "charlie")
	if err == nil {
		t.Error("expected error when member tries to revoke")
	}
}

func TestConcurrentPromoteDemote(t *testing.T) {
	dir := t.TempDir()
	store := storage.NewFileStore(dir)
	aliceAg, alicePub := newTestAgent(t)

	mgr := vault.NewManager(store, []byte("server-secret"))
	if err := mgr.Create("tv", "alice", aliceAg, alicePub); err != nil {
		t.Fatalf("Create: %v", err)
	}

	// Create 10 members
	agents := make([]agent.ExtendedAgent, 10)
	pubs := make([]ssh.PublicKey, 10)
	for i := 0; i < 10; i++ {
		agents[i], pubs[i] = newTestAgent(t)
		name := fmt.Sprintf("user%d", i)
		token, err := mgr.Invite("tv", "alice", name, aliceAg, alicePub)
		if err != nil {
			t.Fatalf("Invite %s: %v", name, err)
		}
		if err := mgr.Accept("tv", name, token, agents[i], pubs[i]); err != nil {
			t.Fatalf("Accept %s: %v", name, err)
		}
	}

	// Concurrently promote all 10 members
	var wg sync.WaitGroup
	for i := 0; i < 10; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			name := fmt.Sprintf("user%d", i)
			mgr.Promote("tv", "alice", name)
		}(i)
	}
	wg.Wait()

	// Verify all 10 are admin
	members, err := mgr.Members("tv")
	if err != nil {
		t.Fatalf("Members: %v", err)
	}
	for i := 0; i < 10; i++ {
		name := fmt.Sprintf("user%d", i)
		if members[name] != vault.RoleAdmin {
			t.Errorf("%s role = %q, want admin", name, members[name])
		}
	}
}

func TestAcceptCleansUpKeyOnMembersWriteFailure(t *testing.T) {
	dir := t.TempDir()
	store := storage.NewFileStore(dir)
	aliceAg, alicePub := newTestAgent(t)
	bobAg, bobPub := newTestAgent(t)

	mgr := vault.NewManager(store, []byte("server-secret"))
	if err := mgr.Create("tv", "alice", aliceAg, alicePub); err != nil {
		t.Fatalf("Create: %v", err)
	}

	token, err := mgr.Invite("tv", "alice", "bob", aliceAg, alicePub)
	if err != nil {
		t.Fatalf("Invite: %v", err)
	}

	// Make the vault directory read-only so the members.json write fails
	// after the vault key is written. members.json is replaced via an
	// atomic temp-file rename, so writability is determined by the
	// directory, not the file.
	vaultDir := filepath.Join(dir, "vaults", "tv")
	if err := os.Chmod(vaultDir, 0500); err != nil {
		t.Fatalf("Chmod: %v", err)
	}
	defer os.Chmod(vaultDir, 0700) // restore for cleanup

	// Accept should fail because members.json can't be written
	err = mgr.Accept("tv", "bob", token, bobAg, bobPub)
	if err == nil {
		t.Fatal("expected error when members.json is read-only")
	}

	// The vault key for bob should have been cleaned up
	keyPath := filepath.Join(dir, "vaults", "tv", "keys", "bob.enc")
	if _, err := os.Stat(keyPath); err == nil {
		t.Error("orphaned vault key should have been cleaned up after members write failure")
	}
}

func TestAcceptLogsPendingInviteDeletionFailure(t *testing.T) {
	dir := t.TempDir()
	store := storage.NewFileStore(dir)
	aliceAg, alicePub := newTestAgent(t)
	bobAg, bobPub := newTestAgent(t)

	mgr := vault.NewManager(store, []byte("server-secret"))
	if err := mgr.Create("tv", "alice", aliceAg, alicePub); err != nil {
		t.Fatalf("Create: %v", err)
	}

	token, err := mgr.Invite("tv", "alice", "bob", aliceAg, alicePub)
	if err != nil {
		t.Fatalf("Invite: %v", err)
	}

	// Make the pending directory read-only so invite deletion fails
	pendingDir := filepath.Join(dir, "vaults", "tv", "pending")
	if err := os.Chmod(pendingDir, 0500); err != nil {
		t.Fatalf("Chmod: %v", err)
	}
	defer os.Chmod(pendingDir, 0700)

	// Capture log output
	var logBuf bytes.Buffer
	log.SetOutput(&logBuf)
	defer log.SetOutput(os.Stderr)

	// Accept should succeed (invite deletion is non-fatal)
	if err := mgr.Accept("tv", "bob", token, bobAg, bobPub); err != nil {
		t.Fatalf("Accept: %v", err)
	}

	// But a warning should have been logged
	if !strings.Contains(logBuf.String(), "failed to delete pending invite") {
		t.Errorf("expected warning about pending invite deletion failure, got: %q", logBuf.String())
	}
}

func TestRevokeCleansUpPendingInvite(t *testing.T) {
	dir := t.TempDir()
	store := storage.NewFileStore(dir)
	aliceAg, alicePub := newTestAgent(t)
	bobAg, bobPub := newTestAgent(t)

	mgr := vault.NewManager(store, []byte("server-secret"))
	if err := mgr.Create("tv", "alice", aliceAg, alicePub); err != nil {
		t.Fatalf("Create: %v", err)
	}

	// Invite bob, accept, then create a pending invite file manually
	// to simulate an edge case where a pending invite exists for a member.
	token, err := mgr.Invite("tv", "alice", "bob", aliceAg, alicePub)
	if err != nil {
		t.Fatalf("Invite: %v", err)
	}
	if err := mgr.Accept("tv", "bob", token, bobAg, bobPub); err != nil {
		t.Fatalf("Accept: %v", err)
	}

	// Manually recreate a pending invite file (simulating a race or stale state)
	invitePath := filepath.Join(dir, "vaults", "tv", "pending", "bob.invite")
	os.MkdirAll(filepath.Dir(invitePath), 0700)
	os.WriteFile(invitePath, []byte(`{"wrapped_key":"AA==","created":"2026-01-01T00:00:00Z"}`), 0600)

	// Verify it exists
	if _, err := os.Stat(invitePath); err != nil {
		t.Fatalf("pending invite should exist: %v", err)
	}

	// Revoke bob — should clean up the pending invite file
	if err := mgr.Revoke("tv", "alice", "bob"); err != nil {
		t.Fatalf("Revoke: %v", err)
	}

	// The pending invite file should have been cleaned up
	if _, err := os.Stat(invitePath); err == nil {
		t.Error("pending invite file should be deleted after revoke")
	}
}

func TestRevokeDeletesPendingInviteBeforeAccept(t *testing.T) {
	dir := t.TempDir()
	store := storage.NewFileStore(dir)
	aliceAg, alicePub := newTestAgent(t)
	bobAg, bobPub := newTestAgent(t)

	mgr := vault.NewManager(store, []byte("server-secret"))
	if err := mgr.Create("tv", "alice", aliceAg, alicePub); err != nil {
		t.Fatalf("Create: %v", err)
	}

	// Invite bob and have him accept
	token, err := mgr.Invite("tv", "alice", "bob", aliceAg, alicePub)
	if err != nil {
		t.Fatalf("Invite: %v", err)
	}
	if err := mgr.Accept("tv", "bob", token, bobAg, bobPub); err != nil {
		t.Fatalf("Accept: %v", err)
	}

	// Re-invite bob after revoking (simulates the attack scenario)
	if err := mgr.Revoke("tv", "alice", "bob"); err != nil {
		t.Fatalf("Revoke: %v", err)
	}

	// Stale invite token should not allow bob to rejoin
	err = mgr.Accept("tv", "bob", token, bobAg, bobPub)
	if err == nil {
		t.Error("revoked user should not be able to rejoin with stale invite token")
	}
	if mgr.HasAccess("tv", "bob") {
		t.Error("bob should not have access after revoke")
	}
}

func TestDestroy(t *testing.T) {
	dir := t.TempDir()
	store := storage.NewFileStore(dir)
	ag, pubKey := newTestAgent(t)

	mgr := vault.NewManager(store, []byte("server-secret"))
	if err := mgr.Create("tv", "alice", ag, pubKey); err != nil {
		t.Fatalf("Create: %v", err)
	}

	// Owner can destroy
	if err := mgr.Destroy("tv", "alice"); err != nil {
		t.Fatalf("Destroy: %v", err)
	}

	// Vault should no longer exist
	if mgr.HasAccess("tv", "alice") {
		t.Error("vault should not exist after destroy")
	}
}

func TestDestroyNonOwnerFails(t *testing.T) {
	dir := t.TempDir()
	store := storage.NewFileStore(dir)
	aliceAg, alicePub := newTestAgent(t)
	bobAg, bobPub := newTestAgent(t)

	mgr := vault.NewManager(store, []byte("server-secret"))
	if err := mgr.Create("tv", "alice", aliceAg, alicePub); err != nil {
		t.Fatalf("Create: %v", err)
	}

	token, _ := mgr.Invite("tv", "alice", "bob", aliceAg, alicePub)
	mgr.Accept("tv", "bob", token, bobAg, bobPub)

	err := mgr.Destroy("tv", "bob")
	if err == nil {
		t.Error("expected error when non-owner destroys vault")
	}

	// Vault should still exist
	if !mgr.HasAccess("tv", "alice") {
		t.Error("vault should still exist after failed destroy")
	}
}

func TestDestroyConcurrentWithAccept(t *testing.T) {
	dir := t.TempDir()
	store := storage.NewFileStore(dir)
	aliceAg, alicePub := newTestAgent(t)
	bobAg, bobPub := newTestAgent(t)

	mgr := vault.NewManager(store, []byte("server-secret"))
	if err := mgr.Create("tv", "alice", aliceAg, alicePub); err != nil {
		t.Fatalf("Create: %v", err)
	}

	token, err := mgr.Invite("tv", "alice", "bob", aliceAg, alicePub)
	if err != nil {
		t.Fatalf("Invite: %v", err)
	}

	// Run destroy and accept concurrently — no panics or data races
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		mgr.Destroy("tv", "alice")
	}()
	go func() {
		defer wg.Done()
		mgr.Accept("tv", "bob", token, bobAg, bobPub)
	}()
	wg.Wait()
}

func TestInviteDuplicateRejected(t *testing.T) {
	dir := t.TempDir()
	store := storage.NewFileStore(dir)
	aliceAg, alicePub := newTestAgent(t)

	mgr := vault.NewManager(store, []byte("server-secret"))
	if err := mgr.Create("tv", "alice", aliceAg, alicePub); err != nil {
		t.Fatalf("Create: %v", err)
	}

	// First invite should succeed
	token, err := mgr.Invite("tv", "alice", "bob", aliceAg, alicePub)
	if err != nil {
		t.Fatalf("Invite: %v", err)
	}
	if token == "" {
		t.Fatal("first invite token should not be empty")
	}

	// Second invite for same user should fail
	_, err = mgr.Invite("tv", "alice", "bob", aliceAg, alicePub)
	if err == nil {
		t.Error("expected error on duplicate invite")
	}
	if !strings.Contains(err.Error(), "pending invite") {
		t.Errorf("error = %q, want mention of pending invite", err)
	}
}

func TestAcceptRejectsExistingMember(t *testing.T) {
	dir := t.TempDir()
	store := storage.NewFileStore(dir)
	aliceAg, alicePub := newTestAgent(t)
	bobAg, bobPub := newTestAgent(t)

	mgr := vault.NewManager(store, []byte("server-secret"))
	if err := mgr.Create("tv", "alice", aliceAg, alicePub); err != nil {
		t.Fatalf("Create: %v", err)
	}

	// Invite and accept bob
	token, _ := mgr.Invite("tv", "alice", "bob", aliceAg, alicePub)
	if err := mgr.Accept("tv", "bob", token, bobAg, bobPub); err != nil {
		t.Fatalf("Accept: %v", err)
	}

	// Promote bob to admin
	if err := mgr.Promote("tv", "alice", "bob"); err != nil {
		t.Fatalf("Promote: %v", err)
	}

	// Manually create a pending invite file for bob (simulating edge case)
	inviteData := []byte(`{"wrapped_key":"AAAA","created":"` + time.Now().UTC().Format(time.RFC3339) + `"}`)
	if err := store.WritePendingInvite("tv", "bob", inviteData); err != nil {
		t.Fatalf("WritePendingInvite: %v", err)
	}

	// Accept should fail because bob is already a member
	err := mgr.Accept("tv", "bob", "dummy-token", bobAg, bobPub)
	if err == nil {
		t.Error("Accept should reject existing member")
	}

	// Bob should still be admin (not downgraded)
	members, _ := mgr.Members("tv")
	if members["bob"] != vault.RoleAdmin {
		t.Errorf("bob role = %q, want admin (should not be downgraded)", members["bob"])
	}
}

func TestRevokeNonMemberFails(t *testing.T) {
	dir := t.TempDir()
	store := storage.NewFileStore(dir)
	aliceAg, alicePub := newTestAgent(t)

	mgr := vault.NewManager(store, []byte("server-secret"))
	if err := mgr.Create("tv", "alice", aliceAg, alicePub); err != nil {
		t.Fatalf("Create: %v", err)
	}

	err := mgr.Revoke("tv", "alice", "bob")
	if err == nil {
		t.Error("expected error revoking a non-member")
	}
}

func TestAcceptAlreadyMemberWithoutInviteFails(t *testing.T) {
	dir := t.TempDir()
	store := storage.NewFileStore(dir)
	aliceAg, alicePub := newTestAgent(t)
	bobAg, bobPub := newTestAgent(t)

	mgr := vault.NewManager(store, []byte("server-secret"))
	if err := mgr.Create("tv", "alice", aliceAg, alicePub); err != nil {
		t.Fatalf("Create: %v", err)
	}
	token, err := mgr.Invite("tv", "alice", "bob", aliceAg, alicePub)
	if err != nil {
		t.Fatalf("Invite: %v", err)
	}
	if err := mgr.Accept("tv", "bob", token, bobAg, bobPub); err != nil {
		t.Fatalf("Accept: %v", err)
	}

	// Bob is a member with a working key and no pending invite; a second
	// Accept must fail regardless of the token.
	if err := mgr.Accept("tv", "bob", token, bobAg, bobPub); err == nil {
		t.Fatal("Accept with no pending invite should fail")
	}
}

func TestInviteKeylessMemberPreservesRole(t *testing.T) {
	dir := t.TempDir()
	store := storage.NewFileStore(dir)
	aliceAg, alicePub := newTestAgent(t)
	bobAg, bobPub := newTestAgent(t)

	mgr := vault.NewManager(store, []byte("server-secret"))
	if err := mgr.Create("tv", "alice", aliceAg, alicePub); err != nil {
		t.Fatalf("Create: %v", err)
	}
	token, err := mgr.Invite("tv", "alice", "bob", aliceAg, alicePub)
	if err != nil {
		t.Fatalf("Invite: %v", err)
	}
	if err := mgr.Accept("tv", "bob", token, bobAg, bobPub); err != nil {
		t.Fatalf("Accept: %v", err)
	}
	if err := mgr.Promote("tv", "alice", "bob"); err != nil {
		t.Fatalf("Promote: %v", err)
	}

	// Bob loses his wrapped key (e.g. a rotation re-key token expired).
	if err := store.DeleteVaultKey("tv", "bob"); err != nil {
		t.Fatalf("DeleteVaultKey: %v", err)
	}

	token2, err := mgr.Invite("tv", "alice", "bob", aliceAg, alicePub)
	if err != nil {
		t.Fatalf("Invite key-less member: %v", err)
	}
	if err := mgr.Accept("tv", "bob", token2, bobAg, bobPub); err != nil {
		t.Fatalf("Accept re-invite: %v", err)
	}

	members, err := mgr.Members("tv")
	if err != nil {
		t.Fatalf("Members: %v", err)
	}
	if members["bob"] != vault.RoleAdmin {
		t.Errorf("bob role = %q, want admin (role must be preserved)", members["bob"])
	}

	// Bob's restored key must actually unwrap the vault key.
	if _, err := mgr.VaultKey("tv", "bob", bobAg, bobPub); err != nil {
		t.Errorf("VaultKey after re-accept: %v", err)
	}
}

func TestInviteMemberWithKeyStillFails(t *testing.T) {
	dir := t.TempDir()
	store := storage.NewFileStore(dir)
	aliceAg, alicePub := newTestAgent(t)
	bobAg, bobPub := newTestAgent(t)

	mgr := vault.NewManager(store, []byte("server-secret"))
	if err := mgr.Create("tv", "alice", aliceAg, alicePub); err != nil {
		t.Fatalf("Create: %v", err)
	}
	token, err := mgr.Invite("tv", "alice", "bob", aliceAg, alicePub)
	if err != nil {
		t.Fatalf("Invite: %v", err)
	}
	if err := mgr.Accept("tv", "bob", token, bobAg, bobPub); err != nil {
		t.Fatalf("Accept: %v", err)
	}

	if _, err := mgr.Invite("tv", "alice", "bob", aliceAg, alicePub); err == nil {
		t.Fatal("Invite for a member with a working key should fail")
	}
}

func TestInviteKeylessMemberOverwritesStalePending(t *testing.T) {
	dir := t.TempDir()
	store := storage.NewFileStore(dir)
	aliceAg, alicePub := newTestAgent(t)
	bobAg, bobPub := newTestAgent(t)

	mgr := vault.NewManager(store, []byte("server-secret"))
	if err := mgr.Create("tv", "alice", aliceAg, alicePub); err != nil {
		t.Fatalf("Create: %v", err)
	}
	token, err := mgr.Invite("tv", "alice", "bob", aliceAg, alicePub)
	if err != nil {
		t.Fatalf("Invite: %v", err)
	}
	if err := mgr.Accept("tv", "bob", token, bobAg, bobPub); err != nil {
		t.Fatalf("Accept: %v", err)
	}
	if err := store.DeleteVaultKey("tv", "bob"); err != nil {
		t.Fatalf("DeleteVaultKey: %v", err)
	}

	// First re-invite creates a pending invite; a second re-invite must
	// replace it rather than being rejected (the first token may be lost).
	stale, err := mgr.Invite("tv", "alice", "bob", aliceAg, alicePub)
	if err != nil {
		t.Fatalf("Invite (first re-invite): %v", err)
	}
	fresh, err := mgr.Invite("tv", "alice", "bob", aliceAg, alicePub)
	if err != nil {
		t.Fatalf("Invite (second re-invite): %v", err)
	}

	if err := mgr.Accept("tv", "bob", stale, bobAg, bobPub); err == nil {
		t.Fatal("Accept with the replaced token should fail")
	}
	if err := mgr.Accept("tv", "bob", fresh, bobAg, bobPub); err != nil {
		t.Fatalf("Accept with the fresh token: %v", err)
	}
}

// writeVaultSecret encrypts plaintext under the vault's current key (as held
// by the given user) and stores it, mirroring what the set handler does.
func writeVaultSecret(t *testing.T, mgr *vault.Manager, store *storage.FileStore, serverSecret []byte, name, username string, ag agent.ExtendedAgent, pubKey ssh.PublicKey, path string, plaintext []byte) {
	t.Helper()
	vaultKey, err := mgr.VaultKey(name, username, ag, pubKey)
	if err != nil {
		t.Fatalf("VaultKey: %v", err)
	}
	secretKey, err := crypto.DeriveVaultSecretKey(vaultKey, path, serverSecret)
	if err != nil {
		t.Fatalf("DeriveVaultSecretKey: %v", err)
	}
	ciphertext, err := crypto.EncryptWithKey(secretKey, plaintext)
	if err != nil {
		t.Fatalf("EncryptWithKey: %v", err)
	}
	if err := store.WriteVaultSecret(name, path, ciphertext); err != nil {
		t.Fatalf("WriteVaultSecret: %v", err)
	}
}

// readVaultSecret decrypts a stored vault secret with the vault's current key
// as held by the given user.
func readVaultSecret(t *testing.T, mgr *vault.Manager, store *storage.FileStore, serverSecret []byte, name, username string, ag agent.ExtendedAgent, pubKey ssh.PublicKey, path string) ([]byte, error) {
	t.Helper()
	vaultKey, err := mgr.VaultKey(name, username, ag, pubKey)
	if err != nil {
		return nil, err
	}
	ciphertext, err := store.ReadVaultSecret(name, path)
	if err != nil {
		return nil, err
	}
	return crypto.DecryptVaultSecret(vaultKey, path, serverSecret, ciphertext, nil)
}

func TestRotateHappyPath(t *testing.T) {
	dir := t.TempDir()
	store := storage.NewFileStore(dir)
	serverSecret := []byte("server-secret")
	aliceAg, alicePub := newTestAgent(t)
	bobAg, bobPub := newTestAgent(t)

	mgr := vault.NewManager(store, serverSecret)
	if err := mgr.Create("tv", "alice", aliceAg, alicePub); err != nil {
		t.Fatalf("Create: %v", err)
	}
	token, err := mgr.Invite("tv", "alice", "bob", aliceAg, alicePub)
	if err != nil {
		t.Fatalf("Invite: %v", err)
	}
	if err := mgr.Accept("tv", "bob", token, bobAg, bobPub); err != nil {
		t.Fatalf("Accept: %v", err)
	}

	plaintext := []byte("db password")
	writeVaultSecret(t, mgr, store, serverSecret, "tv", "alice", aliceAg, alicePub, "db/pass", plaintext)

	oldKey, err := mgr.VaultKey("tv", "alice", aliceAg, alicePub)
	if err != nil {
		t.Fatalf("VaultKey before rotate: %v", err)
	}

	reinvites, err := mgr.Rotate("tv", "alice", aliceAg, alicePub)
	if err != nil {
		t.Fatalf("Rotate: %v", err)
	}

	// Only bob needs a re-invite, with his role and a token.
	if len(reinvites) != 1 || reinvites[0].User != "bob" {
		t.Fatalf("reinvites = %+v, want exactly bob", reinvites)
	}
	if reinvites[0].Role != vault.RoleMember {
		t.Errorf("bob reinvite role = %q, want member", reinvites[0].Role)
	}
	if reinvites[0].Token == "" {
		t.Error("bob reinvite token is empty")
	}

	// The vault key must have changed and the rotator must still decrypt.
	newKey, err := mgr.VaultKey("tv", "alice", aliceAg, alicePub)
	if err != nil {
		t.Fatalf("VaultKey after rotate: %v", err)
	}
	if bytes.Equal(oldKey, newKey) {
		t.Fatal("vault key did not change")
	}
	got, err := readVaultSecret(t, mgr, store, serverSecret, "tv", "alice", aliceAg, alicePub, "db/pass")
	if err != nil {
		t.Fatalf("read secret after rotate: %v", err)
	}
	if !bytes.Equal(got, plaintext) {
		t.Errorf("secret after rotate = %q, want %q", got, plaintext)
	}

	// The old vault key must not decrypt the re-encrypted secret.
	ciphertext, err := store.ReadVaultSecret("tv", "db/pass")
	if err != nil {
		t.Fatalf("ReadVaultSecret: %v", err)
	}
	oldDerived, err := crypto.DeriveVaultSecretKey(oldKey, "db/pass", serverSecret)
	if err != nil {
		t.Fatalf("DeriveVaultSecretKey old: %v", err)
	}
	if _, err := crypto.DecryptWithKey(oldDerived, ciphertext); err == nil {
		t.Error("old vault key still decrypts the rotated secret")
	}
	oldLegacy, err := crypto.DeriveVaultSecretKeyLegacy(oldKey, "db/pass")
	if err != nil {
		t.Fatalf("DeriveVaultSecretKeyLegacy old: %v", err)
	}
	if _, err := crypto.DecryptWithKey(oldLegacy, ciphertext); err == nil {
		t.Error("old vault key (legacy derivation) still decrypts the rotated secret")
	}

	// Bob's wrapped key is gone until he redeems the new token.
	if _, err := store.ReadVaultKey("tv", "bob"); err == nil {
		t.Error("bob's wrapped key should be deleted by rotation")
	}
	if _, err := mgr.VaultKey("tv", "bob", bobAg, bobPub); err == nil {
		t.Error("bob should not unwrap the vault key before re-accepting")
	}

	// Bob redeems the token, keeps his role, and can read the secret.
	if err := mgr.Accept("tv", "bob", reinvites[0].Token, bobAg, bobPub); err != nil {
		t.Fatalf("Accept re-key token: %v", err)
	}
	members, err := mgr.Members("tv")
	if err != nil {
		t.Fatalf("Members: %v", err)
	}
	if members["bob"] != vault.RoleMember {
		t.Errorf("bob role after re-accept = %q, want member", members["bob"])
	}
	got, err = readVaultSecret(t, mgr, store, serverSecret, "tv", "bob", bobAg, bobPub, "db/pass")
	if err != nil {
		t.Fatalf("bob read secret after re-accept: %v", err)
	}
	if !bytes.Equal(got, plaintext) {
		t.Errorf("bob secret = %q, want %q", got, plaintext)
	}
}

func TestRotatePermissionDenied(t *testing.T) {
	dir := t.TempDir()
	store := storage.NewFileStore(dir)
	serverSecret := []byte("server-secret")
	aliceAg, alicePub := newTestAgent(t)
	bobAg, bobPub := newTestAgent(t)
	carolAg, carolPub := newTestAgent(t)

	mgr := vault.NewManager(store, serverSecret)
	if err := mgr.Create("tv", "alice", aliceAg, alicePub); err != nil {
		t.Fatalf("Create: %v", err)
	}
	token, err := mgr.Invite("tv", "alice", "bob", aliceAg, alicePub)
	if err != nil {
		t.Fatalf("Invite: %v", err)
	}
	if err := mgr.Accept("tv", "bob", token, bobAg, bobPub); err != nil {
		t.Fatalf("Accept: %v", err)
	}
	plaintext := []byte("payload")
	writeVaultSecret(t, mgr, store, serverSecret, "tv", "alice", aliceAg, alicePub, "p", plaintext)

	if _, err := mgr.Rotate("tv", "bob", bobAg, bobPub); err == nil {
		t.Error("member should not be able to rotate")
	}
	if _, err := mgr.Rotate("tv", "carol", carolAg, carolPub); err == nil {
		t.Error("non-member should not be able to rotate")
	}

	// Nothing changed: both alice and bob still decrypt.
	for _, u := range []struct {
		name string
		ag   agent.ExtendedAgent
		pub  ssh.PublicKey
	}{{"alice", aliceAg, alicePub}, {"bob", bobAg, bobPub}} {
		got, err := readVaultSecret(t, mgr, store, serverSecret, "tv", u.name, u.ag, u.pub, "p")
		if err != nil {
			t.Errorf("%s read after denied rotate: %v", u.name, err)
		} else if !bytes.Equal(got, plaintext) {
			t.Errorf("%s secret = %q, want %q", u.name, got, plaintext)
		}
	}
}

func TestRotateReAcceptPreservesRoles(t *testing.T) {
	dir := t.TempDir()
	store := storage.NewFileStore(dir)
	serverSecret := []byte("server-secret")
	aliceAg, alicePub := newTestAgent(t)
	bobAg, bobPub := newTestAgent(t)
	carolAg, carolPub := newTestAgent(t)

	mgr := vault.NewManager(store, serverSecret)
	if err := mgr.Create("tv", "alice", aliceAg, alicePub); err != nil {
		t.Fatalf("Create: %v", err)
	}
	for _, u := range []struct {
		name string
		ag   agent.ExtendedAgent
		pub  ssh.PublicKey
	}{{"bob", bobAg, bobPub}, {"carol", carolAg, carolPub}} {
		token, err := mgr.Invite("tv", "alice", u.name, aliceAg, alicePub)
		if err != nil {
			t.Fatalf("Invite %s: %v", u.name, err)
		}
		if err := mgr.Accept("tv", u.name, token, u.ag, u.pub); err != nil {
			t.Fatalf("Accept %s: %v", u.name, err)
		}
	}
	if err := mgr.Promote("tv", "alice", "bob"); err != nil {
		t.Fatalf("Promote: %v", err)
	}

	// Bob (admin) rotates; the owner and a member must re-accept.
	reinvites, err := mgr.Rotate("tv", "bob", bobAg, bobPub)
	if err != nil {
		t.Fatalf("Rotate by admin: %v", err)
	}
	tokens := map[string]string{}
	roles := map[string]vault.Role{}
	for _, r := range reinvites {
		tokens[r.User] = r.Token
		roles[r.User] = r.Role
	}
	if roles["alice"] != vault.RoleOwner || roles["carol"] != vault.RoleMember {
		t.Fatalf("reinvite roles = %v, want alice owner, carol member", roles)
	}

	if err := mgr.Accept("tv", "alice", tokens["alice"], aliceAg, alicePub); err != nil {
		t.Fatalf("owner re-accept: %v", err)
	}
	if err := mgr.Accept("tv", "carol", tokens["carol"], carolAg, carolPub); err != nil {
		t.Fatalf("member re-accept: %v", err)
	}

	members, err := mgr.Members("tv")
	if err != nil {
		t.Fatalf("Members: %v", err)
	}
	if members["alice"] != vault.RoleOwner {
		t.Errorf("alice role = %q, want owner", members["alice"])
	}
	if members["bob"] != vault.RoleAdmin {
		t.Errorf("bob role = %q, want admin", members["bob"])
	}
	if members["carol"] != vault.RoleMember {
		t.Errorf("carol role = %q, want member", members["carol"])
	}

	// The re-accepted owner retains owner powers.
	if err := mgr.Destroy("tv", "alice"); err != nil {
		t.Errorf("owner Destroy after re-accept: %v", err)
	}
}

func TestRotateAfterRevokeLocksOut(t *testing.T) {
	dir := t.TempDir()
	store := storage.NewFileStore(dir)
	serverSecret := []byte("server-secret")
	aliceAg, alicePub := newTestAgent(t)
	bobAg, bobPub := newTestAgent(t)

	mgr := vault.NewManager(store, serverSecret)
	if err := mgr.Create("tv", "alice", aliceAg, alicePub); err != nil {
		t.Fatalf("Create: %v", err)
	}
	token, err := mgr.Invite("tv", "alice", "bob", aliceAg, alicePub)
	if err != nil {
		t.Fatalf("Invite: %v", err)
	}
	if err := mgr.Accept("tv", "bob", token, bobAg, bobPub); err != nil {
		t.Fatalf("Accept: %v", err)
	}
	plaintext := []byte("payload")
	writeVaultSecret(t, mgr, store, serverSecret, "tv", "alice", aliceAg, alicePub, "p", plaintext)

	// Bob saves the vault key while he legitimately has access.
	stolenKey, err := mgr.VaultKey("tv", "bob", bobAg, bobPub)
	if err != nil {
		t.Fatalf("VaultKey bob: %v", err)
	}

	if err := mgr.Revoke("tv", "alice", "bob"); err != nil {
		t.Fatalf("Revoke: %v", err)
	}
	reinvites, err := mgr.Rotate("tv", "alice", aliceAg, alicePub)
	if err != nil {
		t.Fatalf("Rotate: %v", err)
	}
	if len(reinvites) != 0 {
		t.Errorf("reinvites = %+v, want none (sole remaining member rotated)", reinvites)
	}

	// The revoked member's saved key must not decrypt the rotated secret.
	ciphertext, err := store.ReadVaultSecret("tv", "p")
	if err != nil {
		t.Fatalf("ReadVaultSecret: %v", err)
	}
	if _, err := crypto.DecryptVaultSecret(stolenKey, "p", serverSecret, ciphertext, nil); err == nil {
		t.Error("revoked member's saved vault key still decrypts the rotated secret")
	}
	if _, err := store.ReadPendingInvite("tv", "bob"); err == nil {
		t.Error("revoked member should not receive a re-invite")
	}
}

func TestRotateRegeneratesPendingInvites(t *testing.T) {
	dir := t.TempDir()
	store := storage.NewFileStore(dir)
	serverSecret := []byte("server-secret")
	aliceAg, alicePub := newTestAgent(t)
	carolAg, carolPub := newTestAgent(t)

	mgr := vault.NewManager(store, serverSecret)
	if err := mgr.Create("tv", "alice", aliceAg, alicePub); err != nil {
		t.Fatalf("Create: %v", err)
	}
	oldToken, err := mgr.Invite("tv", "alice", "carol", aliceAg, alicePub)
	if err != nil {
		t.Fatalf("Invite: %v", err)
	}

	reinvites, err := mgr.Rotate("tv", "alice", aliceAg, alicePub)
	if err != nil {
		t.Fatalf("Rotate: %v", err)
	}
	if len(reinvites) != 1 || reinvites[0].User != "carol" {
		t.Fatalf("reinvites = %+v, want exactly carol", reinvites)
	}
	if reinvites[0].Role != vault.Role("") {
		t.Errorf("pending invitee role = %q, want empty", reinvites[0].Role)
	}

	// The pre-rotation token is dead; the regenerated one works.
	if err := mgr.Accept("tv", "carol", oldToken, carolAg, carolPub); err == nil {
		t.Fatal("pre-rotation invite token should be invalid")
	}
	if err := mgr.Accept("tv", "carol", reinvites[0].Token, carolAg, carolPub); err != nil {
		t.Fatalf("Accept regenerated token: %v", err)
	}
	members, err := mgr.Members("tv")
	if err != nil {
		t.Fatalf("Members: %v", err)
	}
	if members["carol"] != vault.RoleMember {
		t.Errorf("carol role = %q, want member", members["carol"])
	}
}

func TestRotateZeroSecrets(t *testing.T) {
	dir := t.TempDir()
	store := storage.NewFileStore(dir)
	serverSecret := []byte("server-secret")
	aliceAg, alicePub := newTestAgent(t)

	mgr := vault.NewManager(store, serverSecret)
	if err := mgr.Create("tv", "alice", aliceAg, alicePub); err != nil {
		t.Fatalf("Create: %v", err)
	}

	oldKey, err := mgr.VaultKey("tv", "alice", aliceAg, alicePub)
	if err != nil {
		t.Fatalf("VaultKey: %v", err)
	}
	reinvites, err := mgr.Rotate("tv", "alice", aliceAg, alicePub)
	if err != nil {
		t.Fatalf("Rotate empty vault: %v", err)
	}
	if len(reinvites) != 0 {
		t.Errorf("reinvites = %+v, want none", reinvites)
	}
	newKey, err := mgr.VaultKey("tv", "alice", aliceAg, alicePub)
	if err != nil {
		t.Fatalf("VaultKey after rotate: %v", err)
	}
	if bytes.Equal(oldKey, newKey) {
		t.Error("vault key did not change")
	}
}

func TestRotateRecoversPreCommitCrash(t *testing.T) {
	dir := t.TempDir()
	store := storage.NewFileStore(dir)
	serverSecret := []byte("server-secret")
	aliceAg, alicePub := newTestAgent(t)

	mgr := vault.NewManager(store, serverSecret)
	if err := mgr.Create("tv", "alice", aliceAg, alicePub); err != nil {
		t.Fatalf("Create: %v", err)
	}
	plaintext := []byte("payload")
	writeVaultSecret(t, mgr, store, serverSecret, "tv", "alice", aliceAg, alicePub, "p", plaintext)

	// Hand-craft the state of a rotation that crashed before its commit
	// point: a staged wrapped key plus partial staged secrets.
	if err := store.StageVaultKey("tv", "alice", []byte("garbage-uncommitted-key")); err != nil {
		t.Fatalf("StageVaultKey: %v", err)
	}
	if err := store.BeginVaultSecretsStaging("tv"); err != nil {
		t.Fatalf("BeginVaultSecretsStaging: %v", err)
	}
	if err := store.StageVaultSecret("tv", "p", []byte("garbage-partial-secret")); err != nil {
		t.Fatalf("StageVaultSecret: %v", err)
	}

	// Rotation discards the stale staging and completes normally.
	if _, err := mgr.Rotate("tv", "alice", aliceAg, alicePub); err != nil {
		t.Fatalf("Rotate with stale staging: %v", err)
	}
	got, err := readVaultSecret(t, mgr, store, serverSecret, "tv", "alice", aliceAg, alicePub, "p")
	if err != nil {
		t.Fatalf("read after recovery rotate: %v", err)
	}
	if !bytes.Equal(got, plaintext) {
		t.Errorf("secret = %q, want %q", got, plaintext)
	}
	staged, err := store.ListStagedVaultKeys("tv")
	if err != nil {
		t.Fatalf("ListStagedVaultKeys: %v", err)
	}
	if len(staged) != 0 {
		t.Errorf("staged keys = %v, want none", staged)
	}
	if store.HasStagedVaultSecrets("tv") {
		t.Error("staging dir should be cleaned up")
	}
}

// countingAgent wraps an agent and counts Sign calls, to pin down how many
// agent round-trips (and potential confirmation prompts) an operation costs.
type countingAgent struct {
	agent.ExtendedAgent
	signs int
}

func (c *countingAgent) Sign(key ssh.PublicKey, data []byte) (*ssh.Signature, error) {
	c.signs++
	return c.ExtendedAgent.Sign(key, data)
}

func TestVaultKeySignsOnce(t *testing.T) {
	dir := t.TempDir()
	store := storage.NewFileStore(dir)
	ag, pubKey := newTestAgent(t)
	counter := &countingAgent{ExtendedAgent: ag}

	mgr := vault.NewManager(store, []byte("server-secret"))
	if err := mgr.Create("tv", "alice", ag, pubKey); err != nil {
		t.Fatalf("Create: %v", err)
	}

	// Unwrapping the vault key must cost one signature; the
	// timing-equalization legacy pass reuses it.
	if _, err := mgr.VaultKey("tv", "alice", counter, pubKey); err != nil {
		t.Fatalf("VaultKey: %v", err)
	}
	if counter.signs != 1 {
		t.Errorf("VaultKey signs = %d, want 1", counter.signs)
	}
}
