# Server Setup

## Binary

```sh
keyhole serve --listen :2222 --data ~/.keyhole --admin alice
```

## Docker Compose

```yaml
services:
  keyhole:
    image: ghcr.io/davidolrik/keyhole:latest
    ports:
      - "2222:2222"
    volumes:
      - ./data:/data
      - ./secret/server_secret:/run/secrets/server_secret:ro
    environment:
      - KEYHOLE_LISTEN=:2222
      - KEYHOLE_DATA_DIR=/data
      - KEYHOLE_ADMINS=alice
      - KEYHOLE_SERVER_SECRET_FILE=/run/secrets/server_secret
```

Create the secret file on the host before the first start — keyhole never generates it, and Docker creates an empty directory in place of a missing bind-mounted file:

```sh
mkdir -p secret
openssl rand -hex 32 > secret/server_secret
chmod 600 secret/server_secret
```

Keep `./secret` out of the backups of `./data` and back it up separately. See [server secret file](/guide/configuration#server-secret-file).

::: warning
Do **not** pass the server secret via `KEYHOLE_SERVER_SECRET`. This environment variable is deprecated — environment variables are visible through `/proc`, `ps`, and are inherited by child processes. Mount the secret as a file and point `KEYHOLE_SERVER_SECRET_FILE` at it, as shown above.
:::

## First run

On first start keyhole generates and persists:

- `host_key` — Ed25519 SSH host key (fingerprint logged on startup)
- `server_secret` — 64-character alphanumeric string (minimum 64 characters required; the server will refuse to start with a shorter secret). Not generated when `server_secret_file` is set.

::: warning
**Back up `server_secret`.** Losing it makes all stored secrets permanently unrecoverable.
:::

## Bootstrap the first admin

After starting the server, add your public key manually (one-time setup):

```sh
mkdir -p ~/.keyhole/alice/.ssh
cp ~/.ssh/id_ed25519.pub ~/.keyhole/alice/.ssh/authorized_keys
```

From then on, new users self-register with an [invite code](/guide/invites).
