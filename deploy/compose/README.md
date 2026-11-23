# Running koru with Docker Compose

Two images are built from the repository's `Dockerfile`:

| Image | Contents |
|---|---|
| `koru:<version>` (`--target full`) | proxy, admin API and web interface |
| `koru:<version>-lite` (`--target lite`) | proxy only; an `[admin]` section is refused |

Both are distroless, run unprivileged, read `/etc/koru/koru.toml` and keep
state in `/var/lib/koru`. Inside the container koru listens on 8080 (HTTP),
8443 (HTTPS) and, for the full image, 9443 (admin); publish them as you like.

- `lite/`: config folder mounted read-only, nothing to persist. Edit
  `koru/koru.toml`, then `docker compose kill -s HUP koru` to apply it.
- `full/`: config folder mounted writable (the interface saves to it), state
  in `./data`. Create the first user with
  `docker compose run --rm koru admin user add admin -c /etc/koru/koru.toml`.

Mount the configuration folder, never `koru.toml` alone: editors (and the
admin interface) save by replacing the file, and a single-file bind mount
keeps showing the old one, so a reload would silently apply nothing new.

For HTTPS on the proxy, add `listen_https = ["0.0.0.0:8443"]`, publish
`443:8443`, and give sites `tls = "acme"` (with `[server.acme]` and port 80
published) or certificate files mounted under `/etc/koru`.
