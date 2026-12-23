package main

import (
	"fmt"
	"net"
	"strconv"
	"strings"
)

var words = map[State][2]string{
	Lied:   {"31", "OPEN, though the firewall says no"},
	Unsure: {"33", "not sure"},
	Open:   {"36", "open, and the firewall allows it"},
	Closed: {"32", "closed"},
	Local:  {"32", "only this computer"},
}

// Tell writes the result for a person
func Tell(found []Port, color bool) string {
	paint := func(code, s string) string {
		if !color {
			return s
		}
		return "\x1b[" + code + "m" + s + "\x1b[0m"
	}
	if len(found) == 0 {
		return "No running container publishes a port.\n"
	}
	var b strings.Builder
	bad, unsure := 0, 0
	for _, p := range found {
		if p.State == Lied {
			bad++
		}
		if p.State == Unsure {
			unsure++
		}
	}
	switch {
	case bad == 1:
		b.WriteString(paint("1;31", "1 port is open to the internet although your firewall says that it is closed.") + "\n\n")
	case bad > 1:
		b.WriteString(paint("1;31", fmt.Sprintf("%d ports are open to the internet although your firewall says that they are closed.", bad)) + "\n\n")
	default:
		b.WriteString(paint("1", "Docker opens nothing behind the back of your firewall.") + "\n\n")
	}
	address := func(p Port) string {
		if p.Address != "" {
			return fmt.Sprintf("%s/%s", net.JoinHostPort(p.Address, strconv.Itoa(p.HostPort)), p.Proto)
		}
		return fmt.Sprintf("%d/%s", p.HostPort, p.Proto)
	}
	first, second := 0, 0
	for _, p := range found {
		first, second = max(first, len(address(p))), max(second, len(p.Container))
	}
	for _, p := range found {
		what := ""
		if p.What != "" && (p.State == Lied || p.State == Open) {
			what = "  " + p.What
		}
		if p.Only6 && (p.State == Lied || p.State == Open) {
			what += "  over IPv6"
		}
		w := words[p.State]
		fmt.Fprintf(&b, "  %-*s  %-*s  %s%s\n", first, address(p), second, p.Container, paint(w[0], w[1]), paint("1", what))
	}
	if bad > 0 {
		b.WriteString("\nDocker sends these ports on before UFW gets to see them. If only this server needs one, publish it like this:\n\n")
		for _, p := range found {
			if p.State != Lied {
				continue
			}
			proto := ""
			if p.Proto != "tcp" {
				proto = "/" + p.Proto
			}
			line := fmt.Sprintf("127.0.0.1:%d:%d%s", p.HostPort, p.Inner, proto)
			if p.Service != "" {
				fmt.Fprintf(&b, "  %s, service %s\n    ports:\n      - \"%s\"\n", p.File, p.Service, line)
			} else {
				fmt.Fprintf(&b, "  docker run -p %s ... %s\n", line, p.Image)
			}
		}
		b.WriteString("\nContainers of one Compose project reach each other without any published port.\n")
	}
	if unsure > 0 {
		b.WriteString("\n\"Not sure\" means that your firewall has a rule that ufwlied does not know. Try the port from another computer.\n")
	}
	b.WriteString("\nA firewall of your hosting company or a router in front of this computer is not seen from here.\n")
	return b.String()
}
