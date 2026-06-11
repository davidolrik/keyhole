package storage

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"syscall"
)

const maxMetadataSize = 1024 * 1024  // 1MB limit for metadata files
const maxWrappedKeySize = 64 * 1024  // 64KB limit for wrapped key files

// Vault storage layout:
//   {dataDir}/vaults/{vaultname}/meta.json
//   {dataDir}/vaults/{vaultname}/members.json
//   {dataDir}/vaults/{vaultname}/keys/{username}.enc
//   {dataDir}/vaults/{vaultname}/pending/{username}.invite
//   {dataDir}/vaults/{vaultname}/secrets/{path}.enc

// WriteVaultSecret stores an encrypted secret in a vault.
func (s *FileStore) WriteVaultSecret(vault, secretPath string, ciphertext []byte) error {
	fpath := s.vaultSecretPath(vault, secretPath)
	if err := os.MkdirAll(filepath.Dir(fpath), 0700); err != nil {
		return err
	}
	return WriteFileNoFollow(fpath, ciphertext, 0600)
}

// ReadVaultSecret reads an encrypted secret from a vault.
func (s *FileStore) ReadVaultSecret(vault, secretPath string) ([]byte, error) {
	fpath := s.vaultSecretPath(vault, secretPath)
	return readFileNoFollow(fpath, maxSecretFileSize)
}

// ListVaultSecrets returns all secret paths in a vault that match the given prefix.
func (s *FileStore) ListVaultSecrets(vault, prefix string) ([]string, error) {
	root := s.vaultSecretsRoot(vault)
	var results []string

	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			if errors.Is(err, fs.ErrNotExist) {
				return nil
			}
			return err
		}
		if d.IsDir() {
			return nil
		}
		if !strings.HasSuffix(path, ".enc") {
			return nil
		}
		rel, err := filepath.Rel(root, path)
		if err != nil {
			return err
		}
		rel = strings.TrimSuffix(rel, ".enc")
		rel = filepath.ToSlash(rel)

		if prefix == "" || rel == prefix || strings.HasPrefix(rel, prefix+"/") {
			results = append(results, rel)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return results, nil
}

// DeleteVaultSecret removes a secret from a vault.
func (s *FileStore) DeleteVaultSecret(vault, secretPath string) error {
	fpath := s.vaultSecretPath(vault, secretPath)
	if err := removeNoFollow(fpath); err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return ErrNotFound
		}
		return err
	}
	return nil
}

// WriteVaultMeta writes the vault metadata (meta.json).
func (s *FileStore) WriteVaultMeta(vault string, data []byte) error {
	fpath := filepath.Join(s.vaultDir(vault), "meta.json")
	if err := os.MkdirAll(filepath.Dir(fpath), 0700); err != nil {
		return err
	}
	return WriteFileNoFollow(fpath, data, 0600)
}

// ReadVaultMeta reads the vault metadata.
func (s *FileStore) ReadVaultMeta(vault string) ([]byte, error) {
	fpath := filepath.Join(s.vaultDir(vault), "meta.json")
	return readFileNoFollow(fpath, maxMetadataSize)
}

// WriteVaultMembers writes the vault members file (members.json).
func (s *FileStore) WriteVaultMembers(vault string, data []byte) error {
	fpath := filepath.Join(s.vaultDir(vault), "members.json")
	if err := os.MkdirAll(filepath.Dir(fpath), 0700); err != nil {
		return err
	}
	return WriteFileNoFollow(fpath, data, 0600)
}

// ReadVaultMembers reads the vault members file.
func (s *FileStore) ReadVaultMembers(vault string) ([]byte, error) {
	fpath := filepath.Join(s.vaultDir(vault), "members.json")
	return readFileNoFollow(fpath, maxMetadataSize)
}

// WriteVaultKey writes a user's wrapped vault key.
func (s *FileStore) WriteVaultKey(vault, username string, wrappedKey []byte) error {
	fpath := s.vaultKeyPath(vault, username)
	if err := os.MkdirAll(filepath.Dir(fpath), 0700); err != nil {
		return err
	}
	return WriteFileNoFollow(fpath, wrappedKey, 0600)
}

// ReadVaultKey reads a user's wrapped vault key.
func (s *FileStore) ReadVaultKey(vault, username string) ([]byte, error) {
	fpath := s.vaultKeyPath(vault, username)
	return readFileNoFollow(fpath, maxWrappedKeySize)
}

// DeleteVaultKey removes a user's wrapped vault key.
func (s *FileStore) DeleteVaultKey(vault, username string) error {
	fpath := s.vaultKeyPath(vault, username)
	if err := removeNoFollow(fpath); err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return ErrNotFound
		}
		return err
	}
	return nil
}

// WritePendingInvite writes a pending invite for a user.
func (s *FileStore) WritePendingInvite(vault, username string, data []byte) error {
	fpath := s.pendingInvitePath(vault, username)
	if err := os.MkdirAll(filepath.Dir(fpath), 0700); err != nil {
		return err
	}
	return WriteFileNoFollow(fpath, data, 0600)
}

// ReadPendingInvite reads a pending invite for a user.
func (s *FileStore) ReadPendingInvite(vault, username string) ([]byte, error) {
	fpath := s.pendingInvitePath(vault, username)
	return readFileNoFollow(fpath, maxMetadataSize)
}

// DeletePendingInvite removes a pending invite.
func (s *FileStore) DeletePendingInvite(vault, username string) error {
	fpath := s.pendingInvitePath(vault, username)
	if err := removeNoFollow(fpath); err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return ErrNotFound
		}
		return err
	}
	return nil
}

// ListVaults returns the names of all vaults that have a meta.json.
func (s *FileStore) ListVaults() ([]string, error) {
	vaultsDir := filepath.Join(s.dataDir, "vaults")
	entries, err := os.ReadDir(vaultsDir)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil, nil
		}
		return nil, err
	}
	var vaults []string
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		// Reject symlinked vault directories to prevent directory traversal.
		entryPath := filepath.Join(vaultsDir, e.Name())
		info, err := os.Lstat(entryPath)
		if err != nil || info.Mode()&os.ModeSymlink != 0 {
			continue
		}
		metaPath := filepath.Join(vaultsDir, e.Name(), "meta.json")
		if _, err := os.Lstat(metaPath); err == nil {
			vaults = append(vaults, e.Name())
		}
	}
	return vaults, nil
}

// DeleteVault removes an entire vault directory and all its contents.
// It opens the directory with O_NOFOLLOW to atomically reject symlinks,
// preventing a TOCTOU attack where the directory is replaced with a
// symlink between validation and deletion.
func (s *FileStore) DeleteVault(vault string) error {
	vaultPath := s.vaultDir(vault)
	// Open with O_NOFOLLOW to atomically verify the path is not a symlink.
	// This eliminates the TOCTOU window between a stat check and RemoveAll.
	fd, err := syscall.Open(vaultPath, syscall.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		if err == syscall.ELOOP {
			return fmt.Errorf("vault directory is a symlink")
		}
		return &os.PathError{Op: "open", Path: vaultPath, Err: err}
	}
	syscall.Close(fd)
	return os.RemoveAll(vaultPath)
}

// VaultDirExists reports whether the vault directory exists on disk.
func (s *FileStore) VaultDirExists(vault string) bool {
	info, err := os.Lstat(s.vaultDir(vault))
	return err == nil && info.IsDir()
}

func (s *FileStore) vaultDir(vault string) string {
	vaultsRoot := filepath.Join(s.dataDir, "vaults")
	dir := filepath.Join(vaultsRoot, vault)
	if !strings.HasPrefix(dir, vaultsRoot+string(filepath.Separator)) {
		return filepath.Join(vaultsRoot, "invalid-vault")
	}
	return dir
}

func (s *FileStore) vaultSecretsRoot(vault string) string {
	return filepath.Join(s.vaultDir(vault), "secrets")
}

func (s *FileStore) vaultSecretPath(vault, secretPath string) string {
	root := s.vaultSecretsRoot(vault)
	fpath := filepath.Join(root, filepath.FromSlash(secretPath)+".enc")
	if !strings.HasPrefix(fpath, root+string(filepath.Separator)) {
		return filepath.Join(root, "invalid-path")
	}
	return fpath
}

func (s *FileStore) vaultKeyPath(vault, username string) string {
	return filepath.Join(s.vaultDir(vault), "keys", username+".enc")
}

func (s *FileStore) pendingInvitePath(vault, username string) string {
	return filepath.Join(s.vaultDir(vault), "pending", username+".invite")
}

// Vault key rotation staging. A rotation stages its writes so that a crash
// never leaves a partially rotated vault:
//   keys/{user}.enc.new   staged wrapped key; its existence marks an
//                         uncommitted rotation (ReadVaultKey only reads .enc)
//   secrets.rotating/     complete set of secrets re-encrypted under the new key
//   secrets.old/          displaced old-key secrets during the swap
// CommitStagedVaultKey is the atomic commit point (a single os.Rename).

// ListPendingInvites returns the usernames with a pending invite in the vault,
// sorted. A missing pending directory yields an empty list.
func (s *FileStore) ListPendingInvites(vault string) ([]string, error) {
	return s.listDirSuffix(filepath.Join(s.vaultDir(vault), "pending"), ".invite")
}

// StageVaultKey writes a user's wrapped vault key to the staging path
// (keys/{user}.enc.new). It is invisible to ReadVaultKey until committed.
func (s *FileStore) StageVaultKey(vault, username string, wrappedKey []byte) error {
	fpath := s.vaultKeyPath(vault, username) + ".new"
	if err := os.MkdirAll(filepath.Dir(fpath), 0700); err != nil {
		return err
	}
	return WriteFileNoFollow(fpath, wrappedKey, 0600)
}

// CommitStagedVaultKey atomically replaces a user's wrapped vault key with the
// staged one via a single rename.
func (s *FileStore) CommitStagedVaultKey(vault, username string) error {
	fpath := s.vaultKeyPath(vault, username)
	return os.Rename(fpath+".new", fpath)
}

// ListStagedVaultKeys returns the usernames with a staged (uncommitted)
// wrapped vault key, sorted.
func (s *FileStore) ListStagedVaultKeys(vault string) ([]string, error) {
	return s.listDirSuffix(filepath.Join(s.vaultDir(vault), "keys"), ".enc.new")
}

// RemoveStagedVaultKey deletes a user's staged wrapped vault key.
func (s *FileStore) RemoveStagedVaultKey(vault, username string) error {
	return removeNoFollow(s.vaultKeyPath(vault, username) + ".new")
}

// listDirSuffix returns the names of regular files in dir with the given
// suffix, stripped of that suffix and sorted. Missing dirs yield an empty list.
func (s *FileStore) listDirSuffix(dir, suffix string) ([]string, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil, nil
		}
		return nil, err
	}
	var names []string
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), suffix) {
			continue
		}
		names = append(names, strings.TrimSuffix(e.Name(), suffix))
	}
	sort.Strings(names)
	return names, nil
}

func (s *FileStore) stagingSecretsRoot(vault string) string {
	return filepath.Join(s.vaultDir(vault), "secrets.rotating")
}

func (s *FileStore) oldSecretsRoot(vault string) string {
	return filepath.Join(s.vaultDir(vault), "secrets.old")
}

// BeginVaultSecretsStaging creates an empty secrets staging directory,
// discarding any stale staging left by an interrupted rotation.
func (s *FileStore) BeginVaultSecretsStaging(vault string) error {
	if err := s.RemoveStagedVaultSecrets(vault); err != nil {
		return err
	}
	return os.MkdirAll(s.stagingSecretsRoot(vault), 0700)
}

// StageVaultSecret writes an encrypted secret into the staging directory.
func (s *FileStore) StageVaultSecret(vault, secretPath string, ciphertext []byte) error {
	root := s.stagingSecretsRoot(vault)
	fpath := filepath.Join(root, filepath.FromSlash(secretPath)+".enc")
	if !strings.HasPrefix(fpath, root+string(filepath.Separator)) {
		fpath = filepath.Join(root, "invalid-path")
	}
	if err := os.MkdirAll(filepath.Dir(fpath), 0700); err != nil {
		return err
	}
	return WriteFileNoFollow(fpath, ciphertext, 0600)
}

// RemoveStagedVaultSecrets deletes the secrets staging directory if present.
func (s *FileStore) RemoveStagedVaultSecrets(vault string) error {
	return removeDirNoFollow(s.stagingSecretsRoot(vault))
}

// HasStagedVaultSecrets reports whether a secrets staging directory exists.
func (s *FileStore) HasStagedVaultSecrets(vault string) bool {
	info, err := os.Lstat(s.stagingSecretsRoot(vault))
	return err == nil && info.IsDir()
}

// HasOldVaultSecrets reports whether a displaced secrets.old directory exists.
func (s *FileStore) HasOldVaultSecrets(vault string) bool {
	info, err := os.Lstat(s.oldSecretsRoot(vault))
	return err == nil && info.IsDir()
}

// SwapVaultSecrets installs the staged secrets directory as the live one.
// It is idempotent and converges from every state an interrupted swap can
// leave behind: {live, staging}, {old, staging}, and {live, old leftover}.
func (s *FileStore) SwapVaultSecrets(vault string) error {
	live := s.vaultSecretsRoot(vault)
	staging := s.stagingSecretsRoot(vault)
	old := s.oldSecretsRoot(vault)

	if s.HasStagedVaultSecrets(vault) {
		if _, err := os.Lstat(live); err == nil {
			// Discard any old leftover from an earlier interrupted swap
			// before displacing the live directory.
			if err := removeDirNoFollow(old); err != nil {
				return err
			}
			if err := os.Rename(live, old); err != nil {
				return fmt.Errorf("displace live secrets: %w", err)
			}
		}
		if err := os.Rename(staging, live); err != nil {
			return fmt.Errorf("install staged secrets: %w", err)
		}
	}
	return removeDirNoFollow(old)
}

// removeDirNoFollow removes a directory tree, atomically rejecting symlinks
// via O_NOFOLLOW (the DeleteVault pattern). Missing paths are not an error.
func removeDirNoFollow(path string) error {
	fd, err := syscall.Open(path, syscall.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		if err == syscall.ENOENT {
			return nil
		}
		if err == syscall.ELOOP {
			return fmt.Errorf("symlink detected at %q", filepath.Base(path))
		}
		return &os.PathError{Op: "open", Path: path, Err: err}
	}
	syscall.Close(fd)
	return os.RemoveAll(path)
}
