# Both2 Linux 39.2 for iOS build 44

This foreground launcher pairs one iPhone with a Linux amd64 VPS running Yggdrasil 0.5.16 with the Both2 patches. The iPhone routes only Yggdrasil IPv6 traffic in `200::/7` through the VPN. Ordinary Internet traffic keeps its current route. Performance measurements cover TCP services terminating on the VPS.

## Build the pinned server

The [iOS 0.2 build 44 client](https://github.com/mateo-moon/yggdrasil-ios/tree/both2-stable-44) and this server use separate Go source trees. Start in an empty directory. Use Go 1.27.1 with the default build settings and a clean module cache or a cache populated with the required versions.

```sh
git clone --single-branch --branch both2-server-39.2-44 https://github.com/mateo-moon/yggdrasil-go.git
for project in ironwood quic-go; do
    git clone --single-branch --branch both2-stable-44 "https://github.com/mateo-moon/$project.git"
done
cd yggdrasil-go
GOWORK=off GOTOOLCHAIN=local go mod download
cd contrib/both2
sh build.sh
```

The build uses the local module cache, disables VCS stamping and checks both executable hashes against `SHA256SUMS`. It targets Linux amd64 even when built on a Mac. The launcher checks those same hashes before each operation. Transfer the launcher, `SHA256SUMS` and both files in `bin/` to a trusted directory on the Linux host if cross-compiling. Preserve the executable bits. Run `sha256sum -c SHA256SUMS` there and perform the remaining steps on Linux.

## Pair the phone

1. Use a trusted directory on a host with Python 3.9+, IPv6, Linux TUN and iproute2. Keep the launcher beside `bin/yggdrasil` and `bin/yggdrasilctl`. Use a separate machine or network namespace if Yggdrasil is already running.
2. Run `./both2 selftest` for a temporary loopback pair with no TUN. It checks the binary fingerprints, ten TLS connections, queue budgets and listener settings. Then run `sudo ./both2 init`. Save the printed server **public key** and IPv6 address. This creates or reuses the server identity in `/var/lib/ygg-both2/key.pem`. Keep that file private.
3. Open the signed Both2 app and copy the phone's **public key**. Exchange only public keys over a trusted channel. Choose a long random group password for this pair. Allow the phone to reach TCP 39761 on the VPS. Restrict exposure to the intended client where possible.
4. Replace both placeholders below with the VPS's **local listening IPv4 address** and the **phone's public key**. Enter the group password at the prompt. Leave the terminal running.

   ```sh
   sudo ./both2 server VPS_IPV4 PHONE_PUBLIC_KEY --mode combined
   ```

5. Within five minutes, enter the reachable VPS hostname or IPv4 address, TCP port 39761, server public key and same password on the phone. Tap **Connect** and approve the VPN prompt. If the VPS is behind NAT, use its public address on the phone and forward the chosen TCP port. For a different port, pass `--port PORT` and match it in the app.
6. Wait for **Both2 ready** in the terminal. Run `sudo ./both2 status` in a second terminal to verify the active server mode, peer and route. Reach an existing IPv6 service using the server's Yggdrasil address. Enclose IPv6 literals in square brackets in URLs. Use the usual certificate checks.

## Change mode or stop

Disconnect the phone, press Ctrl-C in the server terminal, restart with the desired mode, then reconnect. This gives TCP a fresh handshake. Changing mode leaves the identity and phone profile intact. The launcher passes the group password to the daemon over standard input. It writes no password or mode to disk.

| Server mode | Download window and pacing | Small upload reply priority |
| --- | --- | --- |
| `combined` (default) | On | On |
| `paced` | On | Off |
| `reference` | Off | Off |

Use `--mode paced` or `--mode reference` on the same command for a settings rollback within this binary. The self-test accepts the same options. Keep an earlier server archive separately for a binary rollback.

All modes use MTU 32768, eight 2 MiB data lanes, a 512 KiB ACK receive queue, and interactive port 8443 inside the tunnel. Keep the default interactive port with this iOS build. The launcher sets `advmss 8132 initrwnd 32 window 524280 congctl reno` on the phone's IPv6 /128 only. Stopping the foreground server removes its TUN and routes. No host-wide TCP settings, firewall rules, forwarding or boot services are changed.
