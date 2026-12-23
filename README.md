> **Note:** This project is no longer actively developed. The code and releases stay available.

# ufwlied

**`ufw status` says that everything is closed. Is it?**

When Docker publishes a port, it writes its own firewall rules, and they come before those of UFW. So `ports: "5432:5432"` opens your database to the whole internet, even after `ufw deny 5432`. Nothing warns you.

`ufwlied` looks at the rules that are really there and tells you.

```console
$ sudo ufwlied
1 port is open to the internet although your firewall says that it is closed.

  5432/tcp            shop-db-1   OPEN, though the firewall says no  PostgreSQL
  443/tcp             shop-web-1  open, and the firewall allows it
  127.0.0.1:6379/tcp  cache       only this computer

Docker sends these ports on before UFW gets to see them. If only this server needs one, publish it like this:

  /srv/shop/compose.yaml, service db
    ports:
      - "127.0.0.1:5432:5432"

Containers of one Compose project reach each other without any published port.

A firewall of your hosting company or a router in front of this computer is not seen from here.
```

## Install

One file without dependencies, for Linux:

```sh
curl -sSfL https://github.com/z00mggwp/ufwlied/releases/latest/download/ufwlied-linux-amd64.tar.gz | tar xz ufwlied
sudo ./ufwlied
```

There are also `arm64` and `arm` (Raspberry Pi) in the [releases](https://github.com/z00mggwp/ufwlied/releases/latest). With Go: `go install github.com/z00mggwp/ufwlied@latest`.

It needs root because only root may read the firewall. **It only reads**: it changes no rule, starts no container and connects to nothing. You can read the few commands that it runs in [`main.go`](main.go).

## How it knows

It does not compare lists of ports. It takes the output of `iptables -S` and sends an imaginary packet from the internet through the chains, once the way UFW sees it and once the way Docker sends it. So it understands your own rules in `DOCKER-USER`, limits, networks and port ranges, and does the same for IPv6. When a rule is of a kind that it does not know, and it matters, it says "not sure" instead of guessing.

Every change is compared with the truth: in CI, a real UFW and a real Docker run beside a "stranger" in a network of its own, who tries every port. See [`tests/real.sh`](tests/real.sh).

## In a script

It ends with 1 when a port goes past the firewall, and `--json` prints everything.

```sh
ufwlied > /dev/null || echo "A container is open to the internet"
```

## Good to know

- **To close the hole for good**, see [ufw-docker](https://github.com/chaifeng/ufw-docker), which makes UFW rules count for containers, or [udwall](https://github.com/HexmosTech/udwall). `ufwlied` then shows whether it worked.
- **IPv6 is easily forgotten.** A rule in `DOCKER-USER` that you add with `iptables` does nothing for IPv6. Then the line ends with "over IPv6".
- Containers with `network_mode: host` are not listed. UFW works for them.
- It works with every firewall that uses `iptables`. Docker with its new `nftables` backend, rootless Docker and Podman are not covered.

MIT
