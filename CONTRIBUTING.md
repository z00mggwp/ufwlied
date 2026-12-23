# Contributing

`chain.go` reads iptables rules and decides about a packet, `look.go` asks for every published port, `tell.go` writes the result.

```sh
go test ./...
```

`tests/real.sh` compares the answers with a real firewall. It **changes the firewall**, so it only runs in CI.

Does it say "not sure" for you? Open an issue with the rule from `sudo iptables -S` that it does not know. Change addresses that you do not want to show.
