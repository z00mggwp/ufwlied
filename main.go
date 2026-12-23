// ufwlied shows which ports of Docker containers are open to the internet although the firewall says that they are closed.
package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strings"
)

var version = "dev"

const help = `ufwlied shows which ports of your containers are open although your firewall says no.

  sudo ufwlied

  --json              for scripts
  --outside NAME      the network interface to the internet, when it is not the default route
  --version, --help

It only reads. Ends with 1 when a port goes past the firewall, and with 2 when it could not look.`

func command(name string, args ...string) (string, error) {
	out, err := exec.Command(name, args...).Output()
	var e *exec.ExitError
	if errors.As(err, &e) {
		return "", fmt.Errorf("%s: %s", name, strings.TrimSpace(string(e.Stderr)))
	}
	return string(out), err
}

func outside(family string) string {
	out, _ := command("ip", family, "-o", "route", "show", "default")
	f := strings.Fields(out)
	for i, w := range f {
		if w == "dev" && i+1 < len(f) {
			return f[i+1]
		}
	}
	return ""
}

func gather(iface string) (Host, error) {
	var h Host
	ids, err := command("docker", "ps", "-q", "--no-trunc")
	if err != nil {
		return h, fmt.Errorf("cannot ask Docker: %w", err)
	}
	if list := strings.Fields(ids); len(list) > 0 {
		if h.Inspect, err = command("docker", append([]string{"inspect"}, list...)...); err != nil {
			return h, err
		}
	}
	if h.Filter4, err = command("iptables", "-S"); err != nil {
		return h, fmt.Errorf("cannot read the firewall, try it with sudo: %w", err)
	}
	if h.Nat4, err = command("iptables", "-t", "nat", "-S"); err != nil {
		return h, err
	}
	// Without IPv6 there is nothing to read
	h.Filter6, _ = command("ip6tables", "-S")
	h.Nat6, _ = command("ip6tables", "-t", "nat", "-S")
	h.Outside4, h.Outside6 = outside("-4"), outside("-6")
	if iface != "" {
		h.Outside4, h.Outside6 = iface, iface
	}
	if h.Outside4 == "" && h.Outside6 == "" {
		return h, errors.New("this computer has no default route. Name the interface to the internet with --outside")
	}
	return h, nil
}

func main() {
	asJSON, iface := false, ""
	for i := 1; i < len(os.Args); i++ {
		switch a := os.Args[i]; a {
		case "--json":
			asJSON = true
		case "--outside":
			i++
			if i == len(os.Args) {
				fail(errors.New("--outside needs a name such as eth0"))
			}
			iface = os.Args[i]
		case "--version":
			fmt.Println("ufwlied", version)
			return
		case "--help", "-h":
			fmt.Println(help)
			return
		default:
			fail(fmt.Errorf("there is no %s\n\n%s", a, help))
		}
	}
	h, err := gather(iface)
	if err != nil {
		fail(err)
	}
	found, err := Look(h)
	if err != nil {
		fail(err)
	}
	if asJSON {
		if found == nil {
			found = []Port{}
		}
		e := json.NewEncoder(os.Stdout)
		e.SetIndent("", "  ")
		_ = e.Encode(found)
	} else {
		info, _ := os.Stdout.Stat()
		color := info != nil && info.Mode()&os.ModeCharDevice != 0 && os.Getenv("NO_COLOR") == ""
		fmt.Print(Tell(found, color))
	}
	for _, p := range found {
		if p.State == Lied {
			os.Exit(1)
		}
	}
}

func fail(err error) {
	fmt.Fprintln(os.Stderr, "ufwlied:", err)
	os.Exit(2)
}
