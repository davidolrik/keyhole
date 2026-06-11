# Data Layout

```plaintext
{data_dir}/
├── host_key                        # Ed25519 host key (PEM)
├── server_secret                   # Server-side encryption factor (alphanumeric)
├── keyhole.hcl                     # Config file (optional)
├── audit.log                       # Structured audit log
├── invites/
│   ├── kh_<random>                 # Pending invite codes (contain creation timestamp)
│   └── consumed/
│       └── kh_<random>             # Used invite codes (moved here atomically)
├── vaults/
│   └── {name}/
│       ├── meta.json               # {"owner","created"}
│       ├── members.json            # {"user":"role",...}
│       ├── keys/
│       │   └── {user}.enc          # Wrapped vault key per member
│       ├── pending/
│       │   └── {user}.invite       # Invite-wrapped vault key (JSON: wrapped key + timestamp)
│       └── secrets/
│           └── {path}.enc          # Encrypted vault secret
└── {username}/
    ├── .ssh/
    │   └── authorized_keys         # User's registered public key
    └── account/
        ├── github.enc              # Encrypted secret: nonce(12B) + ciphertext
        └── tokens/
            └── api.enc
```

## File permissions

- Directories: `0700`
- Files: `0600`

## Transient files

Vault metadata (`meta.json`, `members.json`, wrapped keys, pending invites) is written via a temp file and an atomic rename, so `*.tmp*` files may briefly appear alongside these and can be ignored. During a `vault rotate`, staging artifacts appear inside the vault directory — `keys/{user}.enc.new` (staged wrapped key), `secrets.rotating/` (secrets re-encrypted under the new key), and `secrets.old/` (displaced secrets mid-swap) — and are cleaned up when the rotation completes or is recovered by the next rotate.
