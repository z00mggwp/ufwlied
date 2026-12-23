package main

import (
	"net"
	"strconv"
	"strings"
)

// Packet is the first packet of a new connection from somewhere on the internet.
type Packet struct {
	In, Out  string // interfaces; Out is empty for a packet that stays on this computer
	Src, Dst net.IP
	Proto    string
	Port     int // where it goes now
	Asked    int // the port that was asked for, before Docker sent it on
}

type Verdict int

const (
	Unknown Verdict = iota
	Drop
	Accept
)

type rule struct {
	args   []string
	target string
	rest   []string // what stands behind the target
}

// to is the address of --to-destination
func (r rule) to() string {
	for i, a := range r.rest {
		if a == "--to-destination" && i+1 < len(r.rest) {
			return r.rest[i+1]
		}
	}
	return ""
}

// Table is what "iptables -S" prints.
type Table struct {
	policy map[string]Verdict
	chains map[string][]rule
}

func parse(text string) Table {
	t := Table{map[string]Verdict{}, map[string][]rule{}}
	for _, line := range strings.Split(text, "\n") {
		f := split(line)
		if len(f) < 2 {
			continue
		}
		switch f[0] {
		case "-P":
			t.chains[f[1]] = nil
			if len(f) > 2 && f[2] == "ACCEPT" {
				t.policy[f[1]] = Accept
			} else {
				t.policy[f[1]] = Drop
			}
		case "-N":
			t.chains[f[1]] = nil
		case "-A":
			r := rule{args: f[2:]}
			for i, a := range f {
				if (a == "-j" || a == "-g") && i+1 < len(f) {
					r.target, r.args, r.rest = f[i+1], f[2:i], f[i+2:]
					if a == "-g" {
						r.target = "goto " + r.target
					}
					break
				}
			}
			t.chains[f[1]] = append(t.chains[f[1]], r)
		}
	}
	return t
}

// split cuts at spaces, but not inside quotation marks, which comments have
func split(line string) []string {
	var out []string
	var word strings.Builder
	quoted, some := false, false
	for _, c := range strings.TrimSpace(line) {
		switch {
		case c == '"':
			quoted, some = !quoted, true
		case c == ' ' && !quoted:
			if some || word.Len() > 0 {
				out = append(out, word.String())
			}
			word.Reset()
			some = false
		default:
			word.WriteRune(c)
		}
	}
	if some || word.Len() > 0 {
		out = append(out, word.String())
	}
	return out
}

// Decide sends the packet through a chain such as INPUT or FORWARD.
func (t Table) Decide(chain string, p Packet) Verdict {
	v, done := t.walk(chain, p, 0)
	if !done {
		return t.policy[chain]
	}
	return v
}

// walk says what happens to the packet, and whether that is final
func (t Table) walk(chain string, p Packet, depth int) (Verdict, bool) {
	if depth > 30 {
		return Unknown, true
	}
	for _, r := range t.chains[chain] {
		yes, sure := matches(r.args, p)
		if sure && !yes {
			continue
		}
		var v Verdict
		done, leave := true, false
		switch name := strings.TrimPrefix(r.target, "goto "); name {
		case "ACCEPT":
			v = Accept
		case "DROP", "REJECT", "TARPIT":
			v = Drop
		case "RETURN":
			done, leave = false, true
		case "", "LOG", "NFLOG", "MARK", "CONNMARK", "TCPMSS", "AUDIT", "TRACE":
			continue
		default:
			if _, ok := t.chains[name]; !ok {
				return Unknown, true
			}
			v, done = t.walk(name, p, depth+1)
			leave = !done && name != r.target // goto does not come back
		}
		if !sure {
			// Would it matter if the rule matched? Only if the rest of the way ends differently.
			if !done && !leave {
				continue
			}
			rest := Table{t.policy, map[string][]rule{}}
			for k, c := range t.chains {
				rest.chains[k] = c
			}
			rest.chains[chain] = after(t.chains[chain], r)
			other, otherDone := rest.walk(chain, p, depth+1)
			if done == otherDone && (v == other || !done) {
				return other, otherDone
			}
			return Unknown, true
		}
		if done {
			return v, true
		}
		if leave {
			return Unknown, false
		}
	}
	return Unknown, false
}

func after(rules []rule, r rule) []rule {
	for i := range rules {
		if rules[i].target == r.target && strings.Join(rules[i].args, " ") == strings.Join(r.args, " ") {
			return rules[i+1:]
		}
	}
	return nil
}

// matches says whether a rule is meant for the packet, and whether that is sure
func matches(args []string, p Packet) (yes, sure bool) {
	not, unsure := false, false
	recent := ""
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "!" {
			not = true
			continue
		}
		value := ""
		if i+1 < len(args) {
			value = args[i+1]
		}
		ok, known, takes := true, true, 1
		switch a {
		case "-m", "--comment", "--limit", "--limit-burst", "--seconds", "--name", "--mask", "--log-prefix", "--reject-with":
			// Modules and remarks. A limit is not reached by one packet.
			i++
			not = false
			continue
		case "--rsource", "--rdest":
			not = false
			continue
		case "--set", "--update", "--rcheck":
			recent, takes = a, 0
		case "--hitcount":
			// "Six times in thirty seconds" is not true for the first connection
			ok = recent == "--set"
		case "-i":
			ok = iface(value, p.In)
		case "-o":
			ok = p.Out != "" && iface(value, p.Out)
		case "-p":
			ok = value == "all" || value == p.Proto
		case "-s":
			ok = inside(p.Src, value)
		case "-d":
			ok = inside(p.Dst, value)
		case "--dport", "--dports":
			ok = ports(value, p.Port)
		case "--ctorigdstport":
			ok = ports(value, p.Asked)
		case "--sport", "--sports":
			ok, known = false, value != "" && !strings.Contains(value, ":")
		case "--ctstate", "--state":
			// DNAT is a state for packets that Docker sent on
			ok = false
			for _, s := range strings.Split(value, ",") {
				ok = ok || s == "NEW" || (s == "DNAT" && p.Asked != 0 && p.Out != "")
			}
		case "--dst-type":
			ok = value == "LOCAL" && p.Out == "" || value == "UNICAST" && p.Out != ""
		case "--icmp-type", "--icmpv6-type":
			ok = false
		case "--tcp-flags":
			// Mask and flags: only SYN is set in a first packet
			takes = 2
			ok = i+2 < len(args) && args[i+2] == "SYN" && strings.Contains(value, "SYN")
		case "--syn":
			takes = 0
			ok = p.Proto == "tcp"
		default:
			known = false
			if strings.HasPrefix(value, "-") || value == "" {
				takes = 0
			}
		}
		i += takes
		if !known {
			unsure = true
		} else if ok == not {
			return false, true
		}
		not = false
	}
	return true, !unsure
}

func iface(want, have string) bool {
	if strings.HasSuffix(want, "+") {
		return strings.HasPrefix(have, strings.TrimSuffix(want, "+"))
	}
	return want == have
}

func inside(ip net.IP, want string) bool {
	if !strings.Contains(want, "/") {
		return ip.Equal(net.ParseIP(want))
	}
	_, n, err := net.ParseCIDR(want)
	return err == nil && n.Contains(ip)
}

func ports(want string, have int) bool {
	for _, w := range strings.Split(want, ",") {
		from, to, both := strings.Cut(w, ":")
		if !both {
			to = from
		}
		a, _ := strconv.Atoi(from)
		b, err := strconv.Atoi(to)
		if err != nil {
			b = 65535
		}
		if have >= a && have <= b {
			return true
		}
	}
	return false
}
