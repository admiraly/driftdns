# driftdns

driftdns updates Cloudflare DNS records when a home connection changes address.
By default it publishes the host's public IPv6 address as an AAAA record.
This works on DS-Lite without a public IPv4 address.

## Docker Compose

Create a Cloudflare API token using the **Edit zone DNS** template limited to one zone.
Copy [compose.yaml](compose.yaml), set the token and change `nas.example.com` to your name.
Run these commands from the directory containing the file.

```sh
docker compose run --rm driftdns detect
docker compose run --rm driftdns check
docker compose up -d
```

`detect` prints the local public IPv6 address without requiring credentials.
`check` compares DNS once without writes or notifications.
Use `docker compose exec driftdns health` to check the running container.
`version` prints the build version.

## TrueNAS Custom App

- Repository — `ghcr.io/admiraly/driftdns`
- Tag — `latest`
- Restart Policy — Unless Stopped
- Host Network — on
- Timezone — select your local zone here. Do not add `TZ` again.
- Environment Variables — set `CLOUDFLARE_API_TOKEN` and `DOMAINS`.

Nothing else is needed.

## Environment

| Variable | Default | Meaning |
| --- | --- | --- |
| `CLOUDFLARE_API_TOKEN` | required* | Cloudflare API token |
| `CLOUDFLARE_API_TOKEN_FILE` | unset | *Read the token from this file instead |
| `DOMAINS` | required | Full names separated by commas, spaces or newlines. Wildcards such as `*.example.com` are allowed. |
| `IPV6` | `local` | `local` prefers a stable source address, `trace` asks Cloudflare, `off` disables AAAA updates |
| `IPV4` | `off` | `trace` asks Cloudflare for the IPv4 address for A records |
| `INTERFACE` | system route | Linux interface for local IPv6 detection |
| `INTERVAL` | `5m` | Full check interval, from `1m` to `24h`, as whole seconds, minutes or hours |
| `TTL` | `1` | New records only, automatic or 60–86400 seconds |
| `PROXIED` | `false` | Enable Cloudflare proxying for new records |
| `DRY_RUN` | `false` | Log proposed changes without writing |
| `LISTEN` | disabled | Private or loopback IP and port, e.g. `127.0.0.1:8053` |
| `NOTIFY_URL` | disabled | HTTP(S) endpoint for plain text or a Discord webhook |
| `NOTIFY_URL_FILE` | unset | Read the notification URL from this file instead |
| `TZ` | UTC in Docker | Time zone for logs and the status page, e.g. `Europe/Berlin` |

For another device on the same /64, use `name=::suffix`, for example
`DOMAINS=nas.example.com,pi.example.com=::1234:56ff:fe78:9abc`.
The first 64 bits come from the detected IPv6 address. The last 64 bits must
match the other device's stable interface ID. A records ignore the suffix.

Local IPv6 is checked every 10 seconds. Failures retry after 30 seconds,
doubling up to the full interval. Notifications cover changes, the third
consecutive failure and recovery. Health fails after three consecutive
failures or five minutes without a heartbeat.

## Security and limits

Use one source per secret. Keep secrets out of version control and use HTTPS
for notifications. Mounted secret files must be readable by UID 568.
The optional status page at `/` and `/status.json` expose addresses and errors
without authentication. Bind only on a trusted network and open by IP.

driftdns never deletes records. It changes only the address of an existing
record and refuses multiple records of the same name and type.
IPv6-only names are unreachable from IPv4-only networks.
A router firewall rule is still needed for inbound connections.

## License

[MIT](LICENSE)
