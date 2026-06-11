package command_test

import (
	"strings"
	"testing"

	"go.olrik.dev/keyhole/internal/command"
)

func TestParse(t *testing.T) {
	tests := []struct {
		name    string
		argv    []string
		want    command.Command
		wantErr bool
	}{
		{
			name: "get command",
			argv: []string{"get", "account/github"},
			want: command.Command{Op: command.OpGet, Path: "account/github"},
		},
		{
			name: "set command",
			argv: []string{"set", "account/twitter"},
			want: command.Command{Op: command.OpSet, Path: "account/twitter"},
		},
		{
			name: "list with prefix",
			argv: []string{"list", "account"},
			want: command.Command{Op: command.OpList, Path: "account"},
		},
		{
			name: "list without prefix",
			argv: []string{"list"},
			want: command.Command{Op: command.OpList, Path: ""},
		},
		{
			name: "invite command",
			argv: []string{"invite"},
			want: command.Command{Op: command.OpInvite},
		},
		{
			name: "register command",
			argv: []string{"register", "kh_00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff"},
			want: command.Command{Op: command.OpRegister, InviteCode: "kh_00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff"},
		},
		{
			name: "ls alias",
			argv: []string{"ls"},
			want: command.Command{Op: command.OpList, Path: ""},
		},
		{
			name: "ls alias with prefix",
			argv: []string{"ls", "account"},
			want: command.Command{Op: command.OpList, Path: "account"},
		},
		{
			name: "ls glob wildcard only",
			argv: []string{"ls", "*"},
			want: command.Command{Op: command.OpList, Path: "", GlobMatch: true},
		},
		{
			name: "ls glob prefix",
			argv: []string{"ls", "account/g*"},
			want: command.Command{Op: command.OpList, Path: "account/g", GlobMatch: true},
		},
		{
			name: "ls glob directory slash",
			argv: []string{"ls", "account/*"},
			want: command.Command{Op: command.OpList, Path: "account/", GlobMatch: true},
		},
		{
			name: "list glob prefix",
			argv: []string{"list", "foo/bar*"},
			want: command.Command{Op: command.OpList, Path: "foo/bar", GlobMatch: true},
		},
		{
			name: "help command",
			argv: []string{"help"},
			want: command.Command{Op: command.OpHelp},
		},
		{
			name: "del command",
			argv: []string{"del", "account/github"},
			want: command.Command{Op: command.OpDelete, Path: "account/github"},
		},
		{
			name: "delete alias",
			argv: []string{"delete", "account/github"},
			want: command.Command{Op: command.OpDelete, Path: "account/github"},
		},
		{
			name:    "del without path",
			argv:    []string{"del"},
			wantErr: true,
		},
		{
			name:    "del with extra args",
			argv:    []string{"del", "account/github", "extra"},
			wantErr: true,
		},
		{
			name:    "empty argv",
			argv:    []string{},
			wantErr: true,
		},
		{
			name:    "get without path",
			argv:    []string{"get"},
			wantErr: true,
		},
		{
			name:    "set without path",
			argv:    []string{"set"},
			wantErr: true,
		},
		{
			name:    "register without invite code",
			argv:    []string{"register"},
			wantErr: true,
		},
		{
			name:    "path with dot prefix component",
			argv:    []string{"get", ".hidden/secret"},
			wantErr: true,
		},
		{
			name:    "path with double dot traversal",
			argv:    []string{"get", "../etc/passwd"},
			wantErr: true,
		},
		{
			name:    "path with internal dot-prefix component",
			argv:    []string{"get", "account/.ssh/key"},
			wantErr: true,
		},
		{
			name:    "get with extra args",
			argv:    []string{"get", "account/github", "extra"},
			wantErr: true,
		},
		{
			name:    "invite with extra args",
			argv:    []string{"invite", "extra"},
			wantErr: true,
		},
		{
			name:    "register with path traversal invite code",
			argv:    []string{"register", "../../../etc/passwd"},
			wantErr: true,
		},
		{
			name:    "register with slash in invite code",
			argv:    []string{"register", "kh_abc/def"},
			wantErr: true,
		},
		{
			name:    "register with null byte in invite code",
			argv:    []string{"register", "kh_abc\x00def"},
			wantErr: true,
		},
		{
			name:    "register with backslash in invite code",
			argv:    []string{"register", "kh_abc\\def"},
			wantErr: true,
		},
		{
			name: "register with valid invite code",
			argv: []string{"register", "kh_aabbccdd11223344aabbccdd11223344aabbccdd11223344aabbccdd11223344"},
			want: command.Command{Op: command.OpRegister, InviteCode: "kh_aabbccdd11223344aabbccdd11223344aabbccdd11223344aabbccdd11223344"},
		},
		{
			name:    "register with newline in invite code",
			argv:    []string{"register", "kh_abc\ndef"},
			wantErr: true,
		},
		{
			name:    "register with tab in invite code",
			argv:    []string{"register", "kh_abc\tdef"},
			wantErr: true,
		},
		{
			name:    "register with carriage return in invite code",
			argv:    []string{"register", "kh_abc\rdef"},
			wantErr: true,
		},
		{
			name:    "register with empty invite code",
			argv:    []string{"register", ""},
			wantErr: true,
		},
		{
			name:    "register with reserved directory name as code",
			argv:    []string{"register", "consumed"},
			wantErr: true,
		},
		{
			name:    "register without kh_ prefix",
			argv:    []string{"register", "aabbccdd11223344aabbccdd11223344aabbccdd11223344aabbccdd11223344"},
			wantErr: true,
		},
		{
			name:    "register with too-short invite code",
			argv:    []string{"register", "kh_abc123"},
			wantErr: true,
		},
		{
			name:    "path with reserved double-underscore prefix",
			argv:    []string{"get", "__vault_key__/tv"},
			wantErr: true,
		},
		{
			name:    "set path with reserved double-underscore prefix",
			argv:    []string{"set", "__anything/foo"},
			wantErr: true,
		},
		{
			name: "path with double underscore in later component",
			argv: []string{"get", "a/__b"},
			want: command.Command{Op: command.OpGet, Path: "a/__b"},
		},
		{
			name: "path with single underscore prefix",
			argv: []string{"get", "_private/foo"},
			want: command.Command{Op: command.OpGet, Path: "_private/foo"},
		},
		{
			name:    "glob with reserved double-underscore prefix",
			argv:    []string{"ls", "__vault*"},
			wantErr: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := command.Parse(tt.argv)
			if tt.wantErr {
				if err == nil {
					t.Errorf("Parse(%v) expected error, got nil", tt.argv)
				}
				return
			}
			if err != nil {
				t.Fatalf("Parse(%v) unexpected error: %v", tt.argv, err)
			}
			if got.Op != tt.want.Op {
				t.Errorf("Op = %v, want %v", got.Op, tt.want.Op)
			}
			if got.Path != tt.want.Path {
				t.Errorf("Path = %q, want %q", got.Path, tt.want.Path)
			}
			if got.InviteCode != tt.want.InviteCode {
				t.Errorf("InviteCode = %q, want %q", got.InviteCode, tt.want.InviteCode)
			}
			if got.GlobMatch != tt.want.GlobMatch {
				t.Errorf("GlobMatch = %v, want %v", got.GlobMatch, tt.want.GlobMatch)
			}
			if got.Vault != tt.want.Vault {
				t.Errorf("Vault = %q, want %q", got.Vault, tt.want.Vault)
			}
		})
	}
}

func TestParseVaultSyntax(t *testing.T) {
	tests := []struct {
		name    string
		argv    []string
		want    command.Command
		wantErr bool
	}{
		// Colon syntax for get/set/list
		{
			name: "get with vault prefix",
			argv: []string{"get", "tv:foo/bar"},
			want: command.Command{Op: command.OpGet, Path: "foo/bar", Vault: "tv"},
		},
		{
			name: "set with vault prefix",
			argv: []string{"set", "tv:secret"},
			want: command.Command{Op: command.OpSet, Path: "secret", Vault: "tv"},
		},
		{
			name: "list vault all",
			argv: []string{"list", "tv:"},
			want: command.Command{Op: command.OpList, Vault: "tv"},
		},
		{
			name: "list vault prefix",
			argv: []string{"list", "tv:db"},
			want: command.Command{Op: command.OpList, Path: "db", Vault: "tv"},
		},
		{
			name: "list vault glob",
			argv: []string{"ls", "tv:db/*"},
			want: command.Command{Op: command.OpList, Path: "db/", Vault: "tv", GlobMatch: true},
		},
		{
			name: "personal vault explicit",
			argv: []string{"get", "personal:foo"},
			want: command.Command{Op: command.OpGet, Path: "foo", Vault: ""},
		},
		{
			name: "del with vault prefix",
			argv: []string{"del", "tv:secret"},
			want: command.Command{Op: command.OpDelete, Path: "secret", Vault: "tv"},
		},
		{
			name: "del with personal prefix",
			argv: []string{"del", "personal:secret"},
			want: command.Command{Op: command.OpDelete, Path: "secret", Vault: ""},
		},
		{
			name: "delete with vault prefix",
			argv: []string{"delete", "tv:foo/bar"},
			want: command.Command{Op: command.OpDelete, Path: "foo/bar", Vault: "tv"},
		},
		// Vault management commands
		{
			name: "vault create",
			argv: []string{"vault", "create", "teamvault"},
			want: command.Command{Op: command.OpVaultCreate, Vault: "teamvault"},
		},
		{
			name: "vault invite",
			argv: []string{"vault", "invite", "tv", "bob"},
			want: command.Command{Op: command.OpVaultInvite, Vault: "tv", TargetUser: "bob"},
		},
		{
			name: "vault accept",
			argv: []string{"vault", "accept", "tv", "abc123"},
			want: command.Command{Op: command.OpVaultAccept, Vault: "tv", InviteCode: "abc123"},
		},
		{
			name: "vault promote",
			argv: []string{"vault", "promote", "tv", "bob"},
			want: command.Command{Op: command.OpVaultPromote, Vault: "tv", TargetUser: "bob"},
		},
		{
			name: "vault members",
			argv: []string{"vault", "members", "tv"},
			want: command.Command{Op: command.OpVaultMembers, Vault: "tv"},
		},
		{
			name: "vault list",
			argv: []string{"vault", "list"},
			want: command.Command{Op: command.OpVaultList},
		},
		{
			name: "vault rotate",
			argv: []string{"vault", "rotate", "tv"},
			want: command.Command{Op: command.OpVaultRotate, Vault: "tv"},
		},
		// Move command
		{
			name: "move personal to vault",
			argv: []string{"move", "foo/bar", "tv:foo/bar"},
			want: command.Command{Op: command.OpMove, Path: "foo/bar", TargetVault: "tv", TargetPath: "foo/bar"},
		},
		{
			name: "move vault to personal",
			argv: []string{"move", "tv:secret", "secret"},
			want: command.Command{Op: command.OpMove, Vault: "tv", Path: "secret", TargetPath: "secret"},
		},
		// Error cases
		// Vault name validation across all subcommands
		{
			name:    "vault create with traversal name",
			argv:    []string{"vault", "create", "../evil"},
			wantErr: true,
		},
		{
			name:    "vault create with reserved name personal",
			argv:    []string{"vault", "create", "personal"},
			wantErr: true,
		},
		{
			name:    "vault create with underscore prefix",
			argv:    []string{"vault", "create", "_internal"},
			wantErr: true,
		},
		{
			name:    "vault invite with traversal name",
			argv:    []string{"vault", "invite", "../evil", "bob"},
			wantErr: true,
		},
		{
			name:    "vault accept with traversal name",
			argv:    []string{"vault", "accept", "../evil", "abc123"},
			wantErr: true,
		},
		{
			name:    "vault promote with traversal name",
			argv:    []string{"vault", "promote", "../evil", "bob"},
			wantErr: true,
		},
		{
			name:    "vault demote with traversal name",
			argv:    []string{"vault", "demote", "../evil", "bob"},
			wantErr: true,
		},
		{
			name:    "vault members with traversal name",
			argv:    []string{"vault", "members", "../evil"},
			wantErr: true,
		},
		{
			name:    "vault destroy with traversal name",
			argv:    []string{"vault", "destroy", "../evil"},
			wantErr: true,
		},
		{
			name:    "vault revoke with traversal name",
			argv:    []string{"vault", "revoke", "../evil", "bob"},
			wantErr: true,
		},
		{
			name:    "vault rotate with traversal name",
			argv:    []string{"vault", "rotate", "../evil"},
			wantErr: true,
		},
		// Control characters and invalid UTF-8 in paths and names are
		// rejected to prevent terminal escape injection via list output.
		{
			name:    "get path with ANSI escape",
			argv:    []string{"get", "evil\x1b[2J/path"},
			wantErr: true,
		},
		{
			name:    "set path with newline",
			argv:    []string{"set", "evil\npath"},
			wantErr: true,
		},
		{
			name:    "set path with DEL",
			argv:    []string{"set", "evil\x7fpath"},
			wantErr: true,
		},
		{
			name:    "get path with C1 control character",
			argv:    []string{"get", "evil\u009bpath"},
			wantErr: true,
		},
		{
			name:    "get path with invalid UTF-8",
			argv:    []string{"get", "evil\xffpath"},
			wantErr: true,
		},
		{
			name:    "list glob prefix with ANSI escape",
			argv:    []string{"ls", "evil\x1b[2J*"},
			wantErr: true,
		},
		{
			name:    "vault create with ANSI escape",
			argv:    []string{"vault", "create", "evil\x1b[2Jname"},
			wantErr: true,
		},
		{
			name:    "move destination with ANSI escape",
			argv:    []string{"move", "src", "evil\x1bpath"},
			wantErr: true,
		},
		{
			name: "get path with non-ASCII letters",
			argv: []string{"get", "konti/æble"},
			want: command.Command{Op: command.OpGet, Path: "konti/æble"},
		},
		{
			name:    "vault rotate no name",
			argv:    []string{"vault", "rotate"},
			wantErr: true,
		},
		{
			name:    "vault rotate extra args",
			argv:    []string{"vault", "rotate", "tv", "extra"},
			wantErr: true,
		},
		{
			name:    "vault create with wildcard star",
			argv:    []string{"vault", "create", "test*"},
			wantErr: true,
		},
		{
			name:    "vault create with wildcard question",
			argv:    []string{"vault", "create", "test?"},
			wantErr: true,
		},
		{
			name:    "vault create with bracket",
			argv:    []string{"vault", "create", "test[a]"},
			wantErr: true,
		},
		{
			name:    "get with wildcard in vault ref",
			argv:    []string{"get", "te*st:secret"},
			wantErr: true,
		},
		{
			name:    "vault no subcommand",
			argv:    []string{"vault"},
			wantErr: true,
		},
		{
			name:    "vault unknown subcommand",
			argv:    []string{"vault", "delete", "tv"},
			wantErr: true,
		},
		{
			name:    "vault create no name",
			argv:    []string{"vault", "create"},
			wantErr: true,
		},
		{
			name:    "vault invite missing user",
			argv:    []string{"vault", "invite", "tv"},
			wantErr: true,
		},
		{
			name:    "move missing args",
			argv:    []string{"move", "foo"},
			wantErr: true,
		},
		{
			name:    "path with colon rejected",
			argv:    []string{"get", "foo:bar:baz"},
			wantErr: true,
		},
		{
			name:    "vault ref with colon rejected",
			argv:    []string{"get", "v:a:u:lt:secret"},
			wantErr: true,
		},
		{
			name:    "vault invite target user with slash rejected",
			argv:    []string{"vault", "invite", "tv", "../admin"},
			wantErr: true,
		},
		{
			name:    "vault promote target user with dot rejected",
			argv:    []string{"vault", "promote", "tv", ".hidden"},
			wantErr: true,
		},
		{
			name:    "vault demote target user with backslash rejected",
			argv:    []string{"vault", "demote", "tv", "user\\name"},
			wantErr: true,
		},
		{
			name:    "vault revoke target user with null rejected",
			argv:    []string{"vault", "revoke", "tv", "user\x00name"},
			wantErr: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := command.Parse(tt.argv)
			if tt.wantErr {
				if err == nil {
					t.Errorf("Parse(%v) expected error, got nil", tt.argv)
				}
				return
			}
			if err != nil {
				t.Fatalf("Parse(%v) unexpected error: %v", tt.argv, err)
			}
			if got.Op != tt.want.Op {
				t.Errorf("Op = %v, want %v", got.Op, tt.want.Op)
			}
			if got.Path != tt.want.Path {
				t.Errorf("Path = %q, want %q", got.Path, tt.want.Path)
			}
			if got.Vault != tt.want.Vault {
				t.Errorf("Vault = %q, want %q", got.Vault, tt.want.Vault)
			}
			if got.InviteCode != tt.want.InviteCode {
				t.Errorf("InviteCode = %q, want %q", got.InviteCode, tt.want.InviteCode)
			}
			if got.TargetUser != tt.want.TargetUser {
				t.Errorf("TargetUser = %q, want %q", got.TargetUser, tt.want.TargetUser)
			}
			if got.TargetPath != tt.want.TargetPath {
				t.Errorf("TargetPath = %q, want %q", got.TargetPath, tt.want.TargetPath)
			}
			if got.TargetVault != tt.want.TargetVault {
				t.Errorf("TargetVault = %q, want %q", got.TargetVault, tt.want.TargetVault)
			}
			if got.GlobMatch != tt.want.GlobMatch {
				t.Errorf("GlobMatch = %v, want %v", got.GlobMatch, tt.want.GlobMatch)
			}
		})
	}
}

func TestFormatPath(t *testing.T) {
	tests := []struct {
		path      string
		color     bool
		wantColor bool // does the output contain ANSI codes?
		wantSlash bool // does the directory part end with /?
	}{
		{path: "mytoken", color: true, wantColor: false},
		{path: "mytoken", color: false, wantColor: false},
		{path: "account/github", color: false, wantColor: false},
		{path: "account/github", color: true, wantColor: true, wantSlash: true},
		{path: "prod/database/password", color: true, wantColor: true, wantSlash: true},
	}

	for _, tt := range tests {
		t.Run(tt.path+"/color="+boolStr(tt.color), func(t *testing.T) {
			got := command.FormatPath(tt.path, tt.color)
			hasAnsi := strings.Contains(got, "\033[")
			if hasAnsi != tt.wantColor {
				t.Errorf("FormatPath(%q, %v) = %q: ANSI codes present=%v, want %v",
					tt.path, tt.color, got, hasAnsi, tt.wantColor)
			}
			if tt.wantSlash {
				// The raw path without ANSI codes should end at the same leaf,
				// and the colored prefix must include the trailing slash in blue.
				plain := stripANSI(got)
				if plain != tt.path {
					t.Errorf("FormatPath plain text = %q, want %q", plain, tt.path)
				}
				// The blue segment must end with /
				// Find the reset code; everything before it is the blue segment.
				reset := "\033[0m"
				idx := strings.Index(got, reset)
				if idx == -1 {
					t.Fatalf("no reset code in colored output %q", got)
				}
				blueSegment := got[:idx]
				if !strings.HasSuffix(blueSegment, "/") {
					t.Errorf("blue segment %q does not end with /", blueSegment)
				}
			}
		})
	}
}

func boolStr(b bool) string {
	if b {
		return "true"
	}
	return "false"
}

// stripANSI removes ANSI escape sequences from s.
func stripANSI(s string) string {
	var out strings.Builder
	for i := 0; i < len(s); {
		if s[i] == '\033' && i+1 < len(s) && s[i+1] == '[' {
			// skip until 'm'
			j := i + 2
			for j < len(s) && s[j] != 'm' {
				j++
			}
			i = j + 1
			continue
		}
		out.WriteByte(s[i])
		i++
	}
	return out.String()
}

func TestReservedUsernamesRejected(t *testing.T) {
	reserved := []string{"vaults", "invites"}
	for _, name := range reserved {
		t.Run(name, func(t *testing.T) {
			// Reserved usernames should be rejected during registration
			_, err := command.Parse([]string{"vault", "invite", "tv", name})
			if err == nil {
				t.Fatalf("expected error for reserved username %q", name)
			}
			if !strings.Contains(err.Error(), "reserved") {
				t.Errorf("error = %q, expected to mention 'reserved'", err)
			}
		})
	}
}

func TestUsernameAllowlist(t *testing.T) {
	// Valid usernames
	valid := []string{"alice", "bob-smith", "user_123", "Alice", "A"}
	for _, name := range valid {
		t.Run("valid/"+name, func(t *testing.T) {
			_, err := command.Parse([]string{"vault", "invite", "tv", name})
			if err != nil {
				t.Errorf("expected valid username %q to be accepted, got: %v", name, err)
			}
		})
	}

	// Invalid usernames (control chars, special chars, spaces)
	invalid := []struct {
		name string
		user string
	}{
		{"newline", "user\nname"},
		{"tab", "user\tname"},
		{"space", "user name"},
		{"escape", "user\x1bname"},
		{"null", "user\x00name"},
		{"colon", "user:name"},
		{"slash", "user/name"},
		{"dot", "user.name"},
		{"backslash", "user\\name"},
		{"at", "user@name"},
	}
	for _, tt := range invalid {
		t.Run("invalid/"+tt.name, func(t *testing.T) {
			_, err := command.Parse([]string{"vault", "invite", "tv", tt.user})
			if err == nil {
				t.Errorf("expected username %q to be rejected", tt.user)
			}
		})
	}
}

func TestPathLengthLimit(t *testing.T) {
	longPath := strings.Repeat("a", 513)
	_, err := command.Parse([]string{"get", longPath})
	if err == nil {
		t.Error("expected error for path exceeding 512 characters")
	}

	// Just at the limit should be fine
	okPath := strings.Repeat("a", 512)
	_, err = command.Parse([]string{"get", okPath})
	if err != nil {
		t.Errorf("expected path of 512 characters to be accepted, got: %v", err)
	}

	// Glob with long prefix
	_, err = command.Parse([]string{"ls", longPath + "*"})
	if err == nil {
		t.Error("expected error for glob prefix exceeding 512 characters")
	}
}

func TestParsePathNormalization(t *testing.T) {
	// Paths with redundant slashes should be cleaned
	got, err := command.Parse([]string{"get", "account//github"})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if got.Path != "account/github" {
		t.Errorf("path = %q, want %q", got.Path, "account/github")
	}
}
