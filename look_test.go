package main

import (
	"net"
	"strings"
	"testing"
)

const ufw = `-P INPUT DROP
-P FORWARD DROP
-P OUTPUT ACCEPT
-N DOCKER
-N DOCKER-USER
-N ufw-before-input
-N ufw-user-input
-N ufw-not-local
-N ufw-logging-deny
-N ufw-after-input
-N ufw-skip-to-policy-input
-A INPUT -j ufw-before-input
-A INPUT -j ufw-after-input
-A FORWARD -j DOCKER-USER
-A FORWARD -o docker0 -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT
-A FORWARD -o docker0 -j DOCKER
-A FORWARD -i docker0 ! -o docker0 -j ACCEPT
-A DOCKER -d 172.17.0.2/32 ! -i docker0 -o docker0 -p tcp -m tcp --dport 5432 -j ACCEPT
-A DOCKER -d 172.17.0.3/32 ! -i docker0 -o docker0 -p tcp -m tcp --dport 80 -j ACCEPT
-A ufw-before-input -i lo -j ACCEPT
-A ufw-before-input -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT
-A ufw-before-input -m conntrack --ctstate INVALID -j DROP
-A ufw-before-input -p icmp -m icmp --icmp-type 8 -j ACCEPT
-A ufw-before-input -j ufw-not-local
-A ufw-before-input -d 224.0.0.251/32 -p udp -m udp --dport 5353 -j ACCEPT
-A ufw-before-input -j ufw-user-input
-A ufw-not-local -m addrtype --dst-type LOCAL -j RETURN
-A ufw-not-local -m limit --limit 3/min --limit-burst 10 -j ufw-logging-deny
-A ufw-not-local -j DROP
-A ufw-logging-deny -m limit --limit 3/min -j LOG --log-prefix "[UFW BLOCK] "
-A ufw-after-input -p udp -m udp --dport 137 -j ufw-skip-to-policy-input
-A ufw-skip-to-policy-input -j DROP
-A ufw-user-input -p tcp -m tcp --dport 22 -m conntrack --ctstate NEW -m recent --set --name DEFAULT --mask 255.255.255.255 --rsource
-A ufw-user-input -p tcp -m tcp --dport 22 -m conntrack --ctstate NEW -m recent --update --seconds 30 --hitcount 6 --name DEFAULT --mask 255.255.255.255 --rsource -j DROP
-A ufw-user-input -p tcp -m tcp --dport 22 -j ACCEPT
-A ufw-user-input -p tcp -m multiport --dports 80,8000:8010 -m comment --comment "the web site" -j ACCEPT
-A ufw-user-input -s 10.0.0.0/8 -p tcp -m tcp --dport 5432 -j ACCEPT
`

const nat = `-P PREROUTING ACCEPT
-N DOCKER
-A PREROUTING -m addrtype --dst-type LOCAL -j DOCKER
-A DOCKER ! -i docker0 -p tcp -m tcp --dport 5432 -j DNAT --to-destination 172.17.0.2:5432
-A DOCKER ! -i docker0 -p tcp -m tcp --dport 8001 -j DNAT --to-destination 172.17.0.3:80
`

const inspect = `[
 {"Name":"/db","Config":{"Image":"postgres:17","Labels":{"com.docker.compose.project":"shop","com.docker.compose.service":"db","com.docker.compose.project.config_files":"/srv/shop/compose.yaml"}},
  "NetworkSettings":{"Ports":{"5432/tcp":[{"HostIp":"0.0.0.0","HostPort":"5432"},{"HostIp":"::","HostPort":"5432"}]}}},
 {"Name":"/web","Config":{"Image":"nginx"},"NetworkSettings":{"Ports":{"80/tcp":[{"HostIp":"0.0.0.0","HostPort":"8001"}],"443/tcp":null}}},
 {"Name":"/cache","Config":{"Image":"redis"},"NetworkSettings":{"Ports":{"6379/tcp":[{"HostIp":"127.0.0.1","HostPort":"6379"}]}}}
]`

func host() Host {
	return Host{Inspect: inspect, Filter4: ufw, Nat4: nat, Outside4: "eth0"}
}

func states(t *testing.T, h Host) string {
	t.Helper()
	found, err := Look(h)
	if err != nil {
		t.Fatal(err)
	}
	var s []string
	for _, p := range found {
		s = append(s, p.Container+" "+string(p.State))
	}
	return strings.Join(s, ", ")
}

func want(t *testing.T, got, want string) {
	t.Helper()
	if got != want {
		t.Errorf("got  %s\nwant %s", got, want)
	}
}

func TestDockerGoesPastTheFirewall(t *testing.T) {
	want(t, states(t, host()), "db bypassed, web open, cache local")
}

func TestARuleInDockerUserHelps(t *testing.T) {
	h := host()
	h.Filter4 += "-A DOCKER-USER -i eth0 -p tcp -m conntrack --ctorigdstport 5432 --ctdir ORIGINAL -j DROP\n"
	want(t, states(t, h), "web open, db closed, cache local")
	h.Filter4 = ufw + "-A DOCKER-USER -m geoip --source-country XX -j DROP\n"
	want(t, states(t, h), "db unsure, web unsure, cache local")
	h.Filter4 = ufw + "-A DOCKER-USER -i eth0 -p tcp -m tcp --dport 5432 -j DROP\n-A DOCKER-USER -j RETURN\n"
	want(t, states(t, h), "web open, db closed, cache local")
	h.Filter4 = ufw + "-A DOCKER-USER ! -s 10.0.0.0/8 -i eth0 -j DROP\n"
	want(t, states(t, h), "db closed, web closed, cache local")
}

func TestUnknownRulesThatDoNotMatter(t *testing.T) {
	h := host()
	h.Filter4 += "-A DOCKER-USER -m geoip --source-country XX -j ACCEPT\n"
	want(t, states(t, h), "db bypassed, web open, cache local")
	h.Filter4 += "-A DOCKER-USER -m set --match-set bad src -j LOG\n"
	want(t, states(t, h), "db bypassed, web open, cache local")
}

func TestDockerWithoutItsOwnRules(t *testing.T) {
	// "iptables": false, a small program of Docker takes the connection, and UFW sees it
	h := host()
	h.Nat4 = ""
	want(t, states(t, h), "web open, db closed, cache local")
}

func TestNoFirewall(t *testing.T) {
	h := host()
	h.Filter4 = strings.Replace(ufw, "-P INPUT DROP", "-P INPUT ACCEPT", 1)
	h.Filter4 = strings.ReplaceAll(h.Filter4, "-A INPUT -j ufw-before-input\n", "")
	want(t, states(t, h), "db open, web open, cache local")
}

func TestIPv6(t *testing.T) {
	h := host()
	h.Filter4 = ufw + "-A DOCKER-USER -i eth0 -p tcp -m tcp --dport 5432 -j DROP\n"
	h.Outside6 = "eth0"
	h.Filter6 = "-P INPUT DROP\n-P FORWARD ACCEPT\n"
	h.Nat6 = "-N DOCKER\n-A DOCKER ! -i docker0 -p tcp -m tcp --dport 5432 -j DNAT --to-destination [fd00::2]:5432\n"
	want(t, states(t, h), "db bypassed, web open, cache local")
	found, _ := Look(h)
	if !found[0].Only6 || !strings.Contains(Tell(found, false), "PostgreSQL  over IPv6") {
		t.Error("IPv4 is closed, and that must be seen")
	}
	// The first rule of UFW for IPv6 is about a header that a normal packet does not have
	h.Filter6 = "-P INPUT DROP\n-P FORWARD DROP\n-A INPUT -m rt --rt-type 0 -j DROP\n-A INPUT -p tcp -m tcp --dport 5432 -j ACCEPT\n"
	h.Nat6 = ""
	want(t, states(t, h), "db open, web open, cache local")
}

func TestInput(t *testing.T) {
	table := parse(ufw)
	for port, w := range map[int]Verdict{22: Accept, 80: Accept, 8005: Accept, 8011: Drop, 5432: Drop} {
		p := Packet{In: "eth0", Src: net.ParseIP("203.0.113.7"), Dst: net.ParseIP("198.51.100.1"), Proto: "tcp", Port: port}
		if got := table.Decide("INPUT", p); got != w {
			t.Errorf("port %d: %v, not %v", port, got, w)
		}
	}
	p := Packet{In: "eth0", Src: net.ParseIP("10.1.2.3"), Dst: net.ParseIP("198.51.100.1"), Proto: "tcp", Port: 5432}
	if table.Decide("INPUT", p) != Accept {
		t.Error("the own network may in")
	}
}

func TestChainsThatCallEachOther(t *testing.T) {
	table := parse("-P INPUT DROP\n-N a\n-A INPUT -j a\n-A a -j a\n")
	if table.Decide("INPUT", Packet{}) != Unknown {
		t.Error("must end")
	}
}

func TestTell(t *testing.T) {
	found, _ := Look(host())
	said := Tell(found, false)
	for _, w := range []string{"1 port is open", "PostgreSQL", "/srv/shop/compose.yaml, service db", `- "127.0.0.1:5432:5432"`, "only this computer"} {
		if !strings.Contains(said, w) {
			t.Errorf("%q is missing in\n%s", w, said)
		}
	}
	if strings.Contains(said, "\x1b") {
		t.Error("colour without a terminal")
	}
	want(t, Tell(nil, false), "No running container publishes a port.\n")
}
