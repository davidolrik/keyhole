# Configuration

Configuration is resolved in precedence order: **defaults < config file < environment < CLI flags**.

## CLI flags

| Flag       | Short | Default      | Description                             |
| ---------- | ----- | ------------ | --------------------------------------- |
| `--listen` | `-L`  | `:2222`      | Address to listen on                    |
| `--data`   | `-D`  | `~/.keyhole` | Data directory                          |
| `--admin`  |       |              | Comma-separated list of admin usernames |
| `--config` | `-C`  |              | Path to HCL config file                 |

## Environment variables

| Variable                     | Description                              |
| ---------------------------- | ---------------------------------------- |
| `KEYHOLE_LISTEN`             | Address to listen on                     |
| `KEYHOLE_DATA_DIR`           | Data directory                           |
| `KEYHOLE_ADMINS`             | Comma-separated list of admin usernames  |
| `KEYHOLE_SERVER_SECRET_FILE` | Path to a file holding the server secret |

::: warning DEPRECATED
`KEYHOLE_SERVER_SECRET` is deprecated and will be removed in a future release. Environment variables are visible through `/proc`, `ps`, and are inherited by child processes. Use the `server_secret` field in your HCL config file (with `0600` permissions) or let keyhole auto-generate the secret file in the data directory instead.
:::

## Config file (HCL)

By default, keyhole looks for `keyhole.hcl` inside the data directory. Override with `--config`.

```hcl
listen        = ":2222"
data_dir      = "/var/lib/keyhole"
admins        = ["alice", "bob"]
server_secret = "your-alphanumeric-secret"  # minimum 64 characters
```

## Server secret file

Set `server_secret_file` in the config file, or `KEYHOLE_SERVER_SECRET_FILE` in the environment, to the path of a file holding only the server secret. This keeps the secret outside the data directory, so a copy of the data directory (a backup, snapshot or stolen volume) does not include it.

```hcl
server_secret_file = "/run/secrets/server_secret"
```

- The server secret is taken from the first source that is set: `server_secret`, then `server_secret_file`, then `server_secret` inside the data directory.
- Setting both `server_secret` and `server_secret_file` is an error.
- The file must be a regular file, not group- or world-readable (`chmod 600`), holding at least 64 characters.
- keyhole never generates this file. If it is missing, the server refuses to start, so a mistyped path cannot silently create a new secret.
- keyhole logs a warning at startup if the secret is stored inside the data directory, or if an unused `server_secret` is left behind there.

To create a secret for a new installation:

```sh
openssl rand -hex 32 > /path/to/server_secret
chmod 600 /path/to/server_secret
```

To move an existing installation, stop the server, move `server_secret` out of the data directory to the new path, set `server_secret_file`, and start the server again.
