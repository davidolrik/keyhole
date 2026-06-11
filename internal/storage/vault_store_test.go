package storage_test

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"go.olrik.dev/keyhole/internal/storage"
)

func TestVaultStore_WriteReadSecret(t *testing.T) {
	dir := t.TempDir()
	store := storage.NewFileStore(dir)

	data := []byte("encrypted-vault-data")
	if err := store.WriteVaultSecret("teamvault", "db/password", data); err != nil {
		t.Fatalf("WriteVaultSecret: %v", err)
	}

	got, err := store.ReadVaultSecret("teamvault", "db/password")
	if err != nil {
		t.Fatalf("ReadVaultSecret: %v", err)
	}
	if string(got) != string(data) {
		t.Errorf("ReadVaultSecret = %q, want %q", got, data)
	}
}

func TestVaultStore_ReadSecretNotFound(t *testing.T) {
	dir := t.TempDir()
	store := storage.NewFileStore(dir)

	_, err := store.ReadVaultSecret("teamvault", "nonexistent")
	if !errors.Is(err, storage.ErrNotFound) {
		t.Errorf("ReadVaultSecret nonexistent = %v, want ErrNotFound", err)
	}
}

func TestVaultStore_ListSecrets(t *testing.T) {
	dir := t.TempDir()
	store := storage.NewFileStore(dir)

	secrets := []string{"db/prod", "db/staging", "api/key"}
	for _, s := range secrets {
		if err := store.WriteVaultSecret("tv", s, []byte("data")); err != nil {
			t.Fatalf("WriteVaultSecret %q: %v", s, err)
		}
	}

	t.Run("list all", func(t *testing.T) {
		got, err := store.ListVaultSecrets("tv", "")
		if err != nil {
			t.Fatalf("ListVaultSecrets: %v", err)
		}
		if len(got) != 3 {
			t.Errorf("ListVaultSecrets all = %v (len %d), want 3", got, len(got))
		}
	})

	t.Run("list with prefix", func(t *testing.T) {
		got, err := store.ListVaultSecrets("tv", "db")
		if err != nil {
			t.Fatalf("ListVaultSecrets: %v", err)
		}
		if len(got) != 2 {
			t.Errorf("ListVaultSecrets db = %v (len %d), want 2", got, len(got))
		}
	})

	t.Run("list empty vault", func(t *testing.T) {
		got, err := store.ListVaultSecrets("empty", "")
		if err != nil {
			t.Fatalf("ListVaultSecrets: %v", err)
		}
		if len(got) != 0 {
			t.Errorf("ListVaultSecrets empty = %v, want empty", got)
		}
	})
}

func TestVaultStore_DeleteSecret(t *testing.T) {
	dir := t.TempDir()
	store := storage.NewFileStore(dir)

	if err := store.WriteVaultSecret("tv", "secret", []byte("data")); err != nil {
		t.Fatalf("WriteVaultSecret: %v", err)
	}
	if err := store.DeleteVaultSecret("tv", "secret"); err != nil {
		t.Fatalf("DeleteVaultSecret: %v", err)
	}
	_, err := store.ReadVaultSecret("tv", "secret")
	if !errors.Is(err, storage.ErrNotFound) {
		t.Errorf("ReadVaultSecret after delete = %v, want ErrNotFound", err)
	}
}

func TestVaultStore_MetaRoundtrip(t *testing.T) {
	dir := t.TempDir()
	store := storage.NewFileStore(dir)

	meta := []byte(`{"owner":"alice","created":"2026-01-01T00:00:00Z"}`)
	if err := store.WriteVaultMeta("tv", meta); err != nil {
		t.Fatalf("WriteVaultMeta: %v", err)
	}
	got, err := store.ReadVaultMeta("tv")
	if err != nil {
		t.Fatalf("ReadVaultMeta: %v", err)
	}
	if string(got) != string(meta) {
		t.Errorf("ReadVaultMeta = %q, want %q", got, meta)
	}
}

func TestVaultStore_MembersRoundtrip(t *testing.T) {
	dir := t.TempDir()
	store := storage.NewFileStore(dir)

	members := []byte(`{"alice":"owner","bob":"member"}`)
	if err := store.WriteVaultMembers("tv", members); err != nil {
		t.Fatalf("WriteVaultMembers: %v", err)
	}
	got, err := store.ReadVaultMembers("tv")
	if err != nil {
		t.Fatalf("ReadVaultMembers: %v", err)
	}
	if string(got) != string(members) {
		t.Errorf("ReadVaultMembers = %q, want %q", got, members)
	}
}

func TestVaultStore_VaultKeyRoundtrip(t *testing.T) {
	dir := t.TempDir()
	store := storage.NewFileStore(dir)

	wrappedKey := []byte("wrapped-key-data")
	if err := store.WriteVaultKey("tv", "alice", wrappedKey); err != nil {
		t.Fatalf("WriteVaultKey: %v", err)
	}
	got, err := store.ReadVaultKey("tv", "alice")
	if err != nil {
		t.Fatalf("ReadVaultKey: %v", err)
	}
	if string(got) != string(wrappedKey) {
		t.Errorf("ReadVaultKey = %q, want %q", got, wrappedKey)
	}
}

func TestVaultStore_PendingInviteRoundtrip(t *testing.T) {
	dir := t.TempDir()
	store := storage.NewFileStore(dir)

	pending := []byte("pending-invite-data")
	if err := store.WritePendingInvite("tv", "bob", pending); err != nil {
		t.Fatalf("WritePendingInvite: %v", err)
	}
	got, err := store.ReadPendingInvite("tv", "bob")
	if err != nil {
		t.Fatalf("ReadPendingInvite: %v", err)
	}
	if string(got) != string(pending) {
		t.Errorf("ReadPendingInvite = %q, want %q", got, pending)
	}

	if err := store.DeletePendingInvite("tv", "bob"); err != nil {
		t.Fatalf("DeletePendingInvite: %v", err)
	}
	_, err = store.ReadPendingInvite("tv", "bob")
	if !errors.Is(err, storage.ErrNotFound) {
		t.Errorf("ReadPendingInvite after delete = %v, want ErrNotFound", err)
	}
}

func TestVaultStore_ReadSecretRejectsOversizedFile(t *testing.T) {
	dir := t.TempDir()
	store := storage.NewFileStore(dir)

	// Write a normal secret
	if err := store.WriteVaultSecret("tv", "small", []byte("ok")); err != nil {
		t.Fatalf("WriteVaultSecret: %v", err)
	}

	// Manually write an oversized file
	largePath := filepath.Join(dir, "vaults", "tv", "secrets", "huge.enc")
	if err := os.MkdirAll(filepath.Dir(largePath), 0700); err != nil {
		t.Fatalf("MkdirAll: %v", err)
	}
	large := make([]byte, 256*1024)
	if err := os.WriteFile(largePath, large, 0600); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}

	// Normal read should work
	if _, err := store.ReadVaultSecret("tv", "small"); err != nil {
		t.Fatalf("ReadVaultSecret small: %v", err)
	}

	// Oversized read should fail
	_, err := store.ReadVaultSecret("tv", "huge")
	if err == nil {
		t.Fatal("ReadVaultSecret oversized should fail")
	}
}

func TestVaultStore_WriteMetaRejectsSymlink(t *testing.T) {
	dir := t.TempDir()
	store := storage.NewFileStore(dir)

	// Create a real meta.json first
	if err := store.WriteVaultMeta("tv", []byte(`{"owner":"alice"}`)); err != nil {
		t.Fatalf("WriteVaultMeta: %v", err)
	}

	// Replace meta.json with a symlink
	metaPath := filepath.Join(dir, "vaults", "tv", "meta.json")
	targetDir := t.TempDir()
	targetFile := filepath.Join(targetDir, "evil.json")
	os.Remove(metaPath)
	if err := os.Symlink(targetFile, metaPath); err != nil {
		t.Fatalf("Symlink: %v", err)
	}

	err := store.WriteVaultMeta("tv", []byte(`{"owner":"evil"}`))
	if err == nil {
		t.Fatal("WriteVaultMeta through symlink should fail")
	}
}

func TestVaultStore_ReadMetaRejectsSymlink(t *testing.T) {
	dir := t.TempDir()
	store := storage.NewFileStore(dir)

	// Create real meta
	if err := store.WriteVaultMeta("tv", []byte(`{"owner":"alice"}`)); err != nil {
		t.Fatalf("WriteVaultMeta: %v", err)
	}

	// Replace with symlink to the real file
	metaPath := filepath.Join(dir, "vaults", "tv", "meta.json")
	realCopy := metaPath + ".real"
	os.Rename(metaPath, realCopy)
	if err := os.Symlink(realCopy, metaPath); err != nil {
		t.Fatalf("Symlink: %v", err)
	}

	_, err := store.ReadVaultMeta("tv")
	if err == nil {
		t.Fatal("ReadVaultMeta through symlink should fail")
	}
}

func TestVaultStore_WriteVaultKeyRejectsSymlink(t *testing.T) {
	dir := t.TempDir()
	store := storage.NewFileStore(dir)

	// Write a real key first
	if err := store.WriteVaultKey("tv", "alice", []byte("key-data")); err != nil {
		t.Fatalf("WriteVaultKey: %v", err)
	}

	// Replace with symlink
	keyPath := filepath.Join(dir, "vaults", "tv", "keys", "alice.enc")
	targetDir := t.TempDir()
	os.Remove(keyPath)
	if err := os.Symlink(filepath.Join(targetDir, "evil.enc"), keyPath); err != nil {
		t.Fatalf("Symlink: %v", err)
	}

	err := store.WriteVaultKey("tv", "alice", []byte("evil-key"))
	if err == nil {
		t.Fatal("WriteVaultKey through symlink should fail")
	}
}

func TestVaultStore_ReadVaultKeyRejectsSymlink(t *testing.T) {
	dir := t.TempDir()
	store := storage.NewFileStore(dir)

	if err := store.WriteVaultKey("tv", "alice", []byte("key-data")); err != nil {
		t.Fatalf("WriteVaultKey: %v", err)
	}

	keyPath := filepath.Join(dir, "vaults", "tv", "keys", "alice.enc")
	realCopy := keyPath + ".real"
	os.Rename(keyPath, realCopy)
	if err := os.Symlink(realCopy, keyPath); err != nil {
		t.Fatalf("Symlink: %v", err)
	}

	_, err := store.ReadVaultKey("tv", "alice")
	if err == nil {
		t.Fatal("ReadVaultKey through symlink should fail")
	}
}

func TestVaultStore_WritePendingInviteRejectsSymlink(t *testing.T) {
	dir := t.TempDir()
	store := storage.NewFileStore(dir)

	if err := store.WritePendingInvite("tv", "bob", []byte("invite")); err != nil {
		t.Fatalf("WritePendingInvite: %v", err)
	}

	invitePath := filepath.Join(dir, "vaults", "tv", "pending", "bob.invite")
	targetDir := t.TempDir()
	os.Remove(invitePath)
	if err := os.Symlink(filepath.Join(targetDir, "evil.invite"), invitePath); err != nil {
		t.Fatalf("Symlink: %v", err)
	}

	err := store.WritePendingInvite("tv", "bob", []byte("evil"))
	if err == nil {
		t.Fatal("WritePendingInvite through symlink should fail")
	}
}

func TestVaultStore_ReadPendingInviteRejectsSymlink(t *testing.T) {
	dir := t.TempDir()
	store := storage.NewFileStore(dir)

	if err := store.WritePendingInvite("tv", "bob", []byte("invite")); err != nil {
		t.Fatalf("WritePendingInvite: %v", err)
	}

	invitePath := filepath.Join(dir, "vaults", "tv", "pending", "bob.invite")
	realCopy := invitePath + ".real"
	os.Rename(invitePath, realCopy)
	if err := os.Symlink(realCopy, invitePath); err != nil {
		t.Fatalf("Symlink: %v", err)
	}

	_, err := store.ReadPendingInvite("tv", "bob")
	if err == nil {
		t.Fatal("ReadPendingInvite through symlink should fail")
	}
}

func TestVaultStore_DeleteVaultKeyRejectsSymlink(t *testing.T) {
	dir := t.TempDir()
	store := storage.NewFileStore(dir)

	if err := store.WriteVaultKey("tv", "alice", []byte("key-data")); err != nil {
		t.Fatalf("WriteVaultKey: %v", err)
	}

	keyPath := filepath.Join(dir, "vaults", "tv", "keys", "alice.enc")
	realCopy := keyPath + ".real"
	os.Rename(keyPath, realCopy)
	if err := os.Symlink(realCopy, keyPath); err != nil {
		t.Fatalf("Symlink: %v", err)
	}

	err := store.DeleteVaultKey("tv", "alice")
	if err == nil {
		t.Fatal("DeleteVaultKey through symlink should fail")
	}
}

func TestVaultStore_DeletePendingInviteRejectsSymlink(t *testing.T) {
	dir := t.TempDir()
	store := storage.NewFileStore(dir)

	if err := store.WritePendingInvite("tv", "bob", []byte("invite")); err != nil {
		t.Fatalf("WritePendingInvite: %v", err)
	}

	invitePath := filepath.Join(dir, "vaults", "tv", "pending", "bob.invite")
	realCopy := invitePath + ".real"
	os.Rename(invitePath, realCopy)
	if err := os.Symlink(realCopy, invitePath); err != nil {
		t.Fatalf("Symlink: %v", err)
	}

	err := store.DeletePendingInvite("tv", "bob")
	if err == nil {
		t.Fatal("DeletePendingInvite through symlink should fail")
	}
}

func TestVaultStore_WriteMembersRejectsSymlink(t *testing.T) {
	dir := t.TempDir()
	store := storage.NewFileStore(dir)

	if err := store.WriteVaultMembers("tv", []byte(`{"alice":"owner"}`)); err != nil {
		t.Fatalf("WriteVaultMembers: %v", err)
	}

	membersPath := filepath.Join(dir, "vaults", "tv", "members.json")
	targetDir := t.TempDir()
	os.Remove(membersPath)
	if err := os.Symlink(filepath.Join(targetDir, "evil.json"), membersPath); err != nil {
		t.Fatalf("Symlink: %v", err)
	}

	err := store.WriteVaultMembers("tv", []byte(`{"evil":"owner"}`))
	if err == nil {
		t.Fatal("WriteVaultMembers through symlink should fail")
	}
}

func TestVaultStore_ReadMembersRejectsSymlink(t *testing.T) {
	dir := t.TempDir()
	store := storage.NewFileStore(dir)

	if err := store.WriteVaultMembers("tv", []byte(`{"alice":"owner"}`)); err != nil {
		t.Fatalf("WriteVaultMembers: %v", err)
	}

	membersPath := filepath.Join(dir, "vaults", "tv", "members.json")
	realCopy := membersPath + ".real"
	os.Rename(membersPath, realCopy)
	if err := os.Symlink(realCopy, membersPath); err != nil {
		t.Fatalf("Symlink: %v", err)
	}

	_, err := store.ReadVaultMembers("tv")
	if err == nil {
		t.Fatal("ReadVaultMembers through symlink should fail")
	}
}

func TestVaultStore_ListVaults(t *testing.T) {
	dir := t.TempDir()
	store := storage.NewFileStore(dir)

	// Create two vaults with metadata
	if err := store.WriteVaultMeta("alpha", []byte(`{"owner":"alice"}`)); err != nil {
		t.Fatalf("WriteVaultMeta alpha: %v", err)
	}
	if err := store.WriteVaultMeta("beta", []byte(`{"owner":"bob"}`)); err != nil {
		t.Fatalf("WriteVaultMeta beta: %v", err)
	}

	vaults, err := store.ListVaults()
	if err != nil {
		t.Fatalf("ListVaults: %v", err)
	}
	if len(vaults) != 2 {
		t.Errorf("ListVaults = %v (len %d), want 2", vaults, len(vaults))
	}

	found := map[string]bool{}
	for _, v := range vaults {
		found[v] = true
	}
	if !found["alpha"] || !found["beta"] {
		t.Errorf("ListVaults = %v, want alpha and beta", vaults)
	}
}

func TestVaultStore_ListVaultsSkipsSymlinks(t *testing.T) {
	dir := t.TempDir()
	store := storage.NewFileStore(dir)

	// Create a real vault
	if err := store.WriteVaultMeta("real", []byte(`{"owner":"alice"}`)); err != nil {
		t.Fatalf("WriteVaultMeta: %v", err)
	}

	// Create a symlinked vault directory pointing to the real one
	vaultsDir := filepath.Join(dir, "vaults")
	realVaultDir := filepath.Join(vaultsDir, "real")
	symlinkDir := filepath.Join(vaultsDir, "evil")
	if err := os.Symlink(realVaultDir, symlinkDir); err != nil {
		t.Fatalf("Symlink: %v", err)
	}

	vaults, err := store.ListVaults()
	if err != nil {
		t.Fatalf("ListVaults: %v", err)
	}
	for _, v := range vaults {
		if v == "evil" {
			t.Error("ListVaults should skip symlinked vault directories")
		}
	}
	if len(vaults) != 1 {
		t.Errorf("ListVaults = %v (len %d), want 1", vaults, len(vaults))
	}
}

func TestVaultStore_DeleteVaultRejectsSymlink(t *testing.T) {
	dir := t.TempDir()
	store := storage.NewFileStore(dir)

	// Create a real vault
	if err := store.WriteVaultMeta("real", []byte(`{"owner":"alice"}`)); err != nil {
		t.Fatalf("WriteVaultMeta: %v", err)
	}

	// Create a target directory that should not be deleted
	targetDir := t.TempDir()
	targetFile := filepath.Join(targetDir, "important.txt")
	if err := os.WriteFile(targetFile, []byte("do not delete"), 0600); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}

	// Replace vault dir with a symlink to the target
	vaultPath := filepath.Join(dir, "vaults", "symvault")
	if err := os.Symlink(targetDir, vaultPath); err != nil {
		t.Fatalf("Symlink: %v", err)
	}

	err := store.DeleteVault("symvault")
	if err == nil {
		t.Fatal("DeleteVault should reject symlinked vault directory")
	}

	// Verify the target directory was not deleted
	if _, err := os.Stat(targetFile); err != nil {
		t.Errorf("target file was deleted through symlink: %v", err)
	}
}

func TestVaultStore_ListPendingInvites(t *testing.T) {
	dir := t.TempDir()
	store := storage.NewFileStore(dir)

	// Missing vault / pending dir → empty, no error
	users, err := store.ListPendingInvites("teamvault")
	if err != nil {
		t.Fatalf("ListPendingInvites empty: %v", err)
	}
	if len(users) != 0 {
		t.Errorf("ListPendingInvites = %v, want empty", users)
	}

	if err := store.WritePendingInvite("teamvault", "bob", []byte("invite-b")); err != nil {
		t.Fatalf("WritePendingInvite bob: %v", err)
	}
	if err := store.WritePendingInvite("teamvault", "carol", []byte("invite-c")); err != nil {
		t.Fatalf("WritePendingInvite carol: %v", err)
	}

	users, err = store.ListPendingInvites("teamvault")
	if err != nil {
		t.Fatalf("ListPendingInvites: %v", err)
	}
	if len(users) != 2 || users[0] != "bob" || users[1] != "carol" {
		t.Errorf("ListPendingInvites = %v, want [bob carol]", users)
	}
}

func TestVaultStore_StagedVaultKeyCommit(t *testing.T) {
	dir := t.TempDir()
	store := storage.NewFileStore(dir)

	if err := store.WriteVaultKey("teamvault", "alice", []byte("old-wrapped")); err != nil {
		t.Fatalf("WriteVaultKey: %v", err)
	}
	if err := store.StageVaultKey("teamvault", "alice", []byte("new-wrapped")); err != nil {
		t.Fatalf("StageVaultKey: %v", err)
	}

	// Before commit, ReadVaultKey must return the old key.
	got, err := store.ReadVaultKey("teamvault", "alice")
	if err != nil {
		t.Fatalf("ReadVaultKey before commit: %v", err)
	}
	if string(got) != "old-wrapped" {
		t.Errorf("ReadVaultKey before commit = %q, want old-wrapped", got)
	}

	staged, err := store.ListStagedVaultKeys("teamvault")
	if err != nil {
		t.Fatalf("ListStagedVaultKeys: %v", err)
	}
	if len(staged) != 1 || staged[0] != "alice" {
		t.Errorf("ListStagedVaultKeys = %v, want [alice]", staged)
	}

	if err := store.CommitStagedVaultKey("teamvault", "alice"); err != nil {
		t.Fatalf("CommitStagedVaultKey: %v", err)
	}

	got, err = store.ReadVaultKey("teamvault", "alice")
	if err != nil {
		t.Fatalf("ReadVaultKey after commit: %v", err)
	}
	if string(got) != "new-wrapped" {
		t.Errorf("ReadVaultKey after commit = %q, want new-wrapped", got)
	}

	staged, err = store.ListStagedVaultKeys("teamvault")
	if err != nil {
		t.Fatalf("ListStagedVaultKeys after commit: %v", err)
	}
	if len(staged) != 0 {
		t.Errorf("ListStagedVaultKeys after commit = %v, want empty", staged)
	}
}

func TestVaultStore_RemoveStagedVaultKey(t *testing.T) {
	dir := t.TempDir()
	store := storage.NewFileStore(dir)

	if err := store.StageVaultKey("teamvault", "alice", []byte("new-wrapped")); err != nil {
		t.Fatalf("StageVaultKey: %v", err)
	}
	if err := store.RemoveStagedVaultKey("teamvault", "alice"); err != nil {
		t.Fatalf("RemoveStagedVaultKey: %v", err)
	}
	staged, err := store.ListStagedVaultKeys("teamvault")
	if err != nil {
		t.Fatalf("ListStagedVaultKeys: %v", err)
	}
	if len(staged) != 0 {
		t.Errorf("ListStagedVaultKeys = %v, want empty", staged)
	}
}

func TestVaultStore_StageVaultSecretAndSwap(t *testing.T) {
	dir := t.TempDir()
	store := storage.NewFileStore(dir)

	if err := store.WriteVaultSecret("teamvault", "db/password", []byte("old-ct")); err != nil {
		t.Fatalf("WriteVaultSecret: %v", err)
	}

	if err := store.BeginVaultSecretsStaging("teamvault"); err != nil {
		t.Fatalf("BeginVaultSecretsStaging: %v", err)
	}
	if err := store.StageVaultSecret("teamvault", "db/password", []byte("new-ct")); err != nil {
		t.Fatalf("StageVaultSecret: %v", err)
	}
	if !store.HasStagedVaultSecrets("teamvault") {
		t.Fatal("HasStagedVaultSecrets should be true after staging")
	}

	// Live secret unchanged until swap.
	got, err := store.ReadVaultSecret("teamvault", "db/password")
	if err != nil {
		t.Fatalf("ReadVaultSecret before swap: %v", err)
	}
	if string(got) != "old-ct" {
		t.Errorf("ReadVaultSecret before swap = %q, want old-ct", got)
	}

	if err := store.SwapVaultSecrets("teamvault"); err != nil {
		t.Fatalf("SwapVaultSecrets: %v", err)
	}

	got, err = store.ReadVaultSecret("teamvault", "db/password")
	if err != nil {
		t.Fatalf("ReadVaultSecret after swap: %v", err)
	}
	if string(got) != "new-ct" {
		t.Errorf("ReadVaultSecret after swap = %q, want new-ct", got)
	}
	if store.HasStagedVaultSecrets("teamvault") {
		t.Error("staging dir should be gone after swap")
	}
	if store.HasOldVaultSecrets("teamvault") {
		t.Error("secrets.old should be gone after swap")
	}
}

func TestVaultStore_SwapVaultSecretsNoLiveDir(t *testing.T) {
	// A vault that never had a secret written has no secrets/ dir; the swap
	// must still install the staged dir.
	dir := t.TempDir()
	store := storage.NewFileStore(dir)

	if err := store.BeginVaultSecretsStaging("teamvault"); err != nil {
		t.Fatalf("BeginVaultSecretsStaging: %v", err)
	}
	if err := store.SwapVaultSecrets("teamvault"); err != nil {
		t.Fatalf("SwapVaultSecrets: %v", err)
	}
	if store.HasStagedVaultSecrets("teamvault") {
		t.Error("staging dir should be gone after swap")
	}
}

func TestVaultStore_SwapVaultSecretsRollForward(t *testing.T) {
	// Simulate the mid-swap crash state: live renamed to secrets.old, staged
	// dir still present. SwapVaultSecrets must converge to the staged content.
	dir := t.TempDir()
	store := storage.NewFileStore(dir)

	if err := store.WriteVaultSecret("teamvault", "db/password", []byte("old-ct")); err != nil {
		t.Fatalf("WriteVaultSecret: %v", err)
	}
	if err := store.BeginVaultSecretsStaging("teamvault"); err != nil {
		t.Fatalf("BeginVaultSecretsStaging: %v", err)
	}
	if err := store.StageVaultSecret("teamvault", "db/password", []byte("new-ct")); err != nil {
		t.Fatalf("StageVaultSecret: %v", err)
	}

	vaultDir := filepath.Join(dir, "vaults", "teamvault")
	if err := os.Rename(filepath.Join(vaultDir, "secrets"), filepath.Join(vaultDir, "secrets.old")); err != nil {
		t.Fatalf("simulate crash rename: %v", err)
	}

	if err := store.SwapVaultSecrets("teamvault"); err != nil {
		t.Fatalf("SwapVaultSecrets roll-forward: %v", err)
	}
	got, err := store.ReadVaultSecret("teamvault", "db/password")
	if err != nil {
		t.Fatalf("ReadVaultSecret: %v", err)
	}
	if string(got) != "new-ct" {
		t.Errorf("ReadVaultSecret = %q, want new-ct", got)
	}
	if store.HasOldVaultSecrets("teamvault") {
		t.Error("secrets.old should be cleaned up")
	}
}

func TestVaultStore_SwapVaultSecretsOldLeftoverOnly(t *testing.T) {
	// Crash state: swap completed (staged dir installed as live) but
	// secrets.old was not removed. Swap must just clean up.
	dir := t.TempDir()
	store := storage.NewFileStore(dir)

	if err := store.WriteVaultSecret("teamvault", "db/password", []byte("new-ct")); err != nil {
		t.Fatalf("WriteVaultSecret: %v", err)
	}
	vaultDir := filepath.Join(dir, "vaults", "teamvault")
	if err := os.MkdirAll(filepath.Join(vaultDir, "secrets.old"), 0700); err != nil {
		t.Fatalf("mkdir secrets.old: %v", err)
	}

	if err := store.SwapVaultSecrets("teamvault"); err != nil {
		t.Fatalf("SwapVaultSecrets cleanup: %v", err)
	}
	got, err := store.ReadVaultSecret("teamvault", "db/password")
	if err != nil {
		t.Fatalf("ReadVaultSecret: %v", err)
	}
	if string(got) != "new-ct" {
		t.Errorf("ReadVaultSecret = %q, want new-ct", got)
	}
	if store.HasOldVaultSecrets("teamvault") {
		t.Error("secrets.old should be cleaned up")
	}
}

func TestVaultStore_RemoveStagedVaultSecrets(t *testing.T) {
	dir := t.TempDir()
	store := storage.NewFileStore(dir)

	if err := store.BeginVaultSecretsStaging("teamvault"); err != nil {
		t.Fatalf("BeginVaultSecretsStaging: %v", err)
	}
	if err := store.StageVaultSecret("teamvault", "db/password", []byte("new-ct")); err != nil {
		t.Fatalf("StageVaultSecret: %v", err)
	}
	if err := store.RemoveStagedVaultSecrets("teamvault"); err != nil {
		t.Fatalf("RemoveStagedVaultSecrets: %v", err)
	}
	if store.HasStagedVaultSecrets("teamvault") {
		t.Error("staging dir should be gone")
	}
}

func TestVaultStore_StageVaultSecretRejectsTraversal(t *testing.T) {
	dir := t.TempDir()
	store := storage.NewFileStore(dir)

	if err := store.BeginVaultSecretsStaging("teamvault"); err != nil {
		t.Fatalf("BeginVaultSecretsStaging: %v", err)
	}
	// Traversal paths must not escape the staging root; the write lands on
	// the sentinel invalid-path file (or errors), never outside the root.
	if err := store.StageVaultSecret("teamvault", "../../escape", []byte("x")); err != nil {
		// An error is acceptable; escape is not.
		t.Logf("StageVaultSecret traversal returned error (ok): %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, "escape.enc")); !errors.Is(err, os.ErrNotExist) {
		t.Error("traversal path escaped the staging root")
	}
	if _, err := os.Stat(filepath.Join(dir, "vaults", "escape.enc")); !errors.Is(err, os.ErrNotExist) {
		t.Error("traversal path escaped into the vaults root")
	}
}
