package main

import (
	"encoding/json"
	"net"
	"sort"
	"strconv"
	"strings"
)

// Host is what the commands on this computer said.
type Host struct {
	Inspect            string // docker inspect of all running containers
	Filter4, Nat4      string // iptables -S, iptables -t nat -S
	Filter6, Nat6      string
	Outside4, Outside6 string // the interface to the internet
}

type State string

const (
	Lied   State = "bypassed" // open, and the firewall says that it is closed
	Open   State = "open"     // open, and the firewall agrees
	Closed State = "closed"
	Local  State = "local"
	Unsure State = "unsure"
)

type Port struct {
	Container string `json:"container"`
	Image     string `json:"image"`
	Address   string `json:"address"`
	HostPort  int    `json:"host_port"`
	Inner     int    `json:"container_port"`
	Proto     string `json:"protocol"`
	What      string `json:"service,omitempty"`
	Project   string `json:"compose_project,omitempty"`
	Service   string `json:"compose_service,omitempty"`
	File      string `json:"compose_file,omitempty"`
	State     State  `json:"state"`
	Only6     bool   `json:"only_ipv6,omitempty"` // IPv4 is in a better state
}

var known = map[int]string{
	5432: "PostgreSQL", 3306: "MySQL", 1433: "SQL Server", 1521: "Oracle", 27017: "MongoDB", 6379: "Redis", 11211: "Memcached",
	9200: "Elasticsearch", 9300: "Elasticsearch", 5984: "CouchDB", 9042: "Cassandra", 8086: "InfluxDB", 7687: "Neo4j", 8123: "ClickHouse",
	5672: "RabbitMQ", 15672: "RabbitMQ management", 9092: "Kafka", 2379: "etcd", 2375: "the Docker API", 6333: "Qdrant",
	11434: "Ollama", 9090: "Prometheus", 8081: "an admin page", 5601: "Kibana", 9001: "the MinIO console", 445: "file sharing",
}

type container struct {
	Name   string
	Config struct {
		Image  string
		Labels map[string]string
	}
	NetworkSettings struct {
		Ports map[string][]struct{ HostIp, HostPort string }
	}
}

func Look(h Host) ([]Port, error) {
	var all []container
	if strings.TrimSpace(h.Inspect) != "" {
		if err := json.Unmarshal([]byte(h.Inspect), &all); err != nil {
			return nil, err
		}
	}
	four := side{parse(h.Filter4), parse(h.Nat4), h.Outside4, net.ParseIP("203.0.113.7"), net.ParseIP("198.51.100.1")}
	six := side{parse(h.Filter6), parse(h.Nat6), h.Outside6, net.ParseIP("2001:db8::7"), net.ParseIP("2001:db8:1::1")}
	var out []Port
	for _, c := range all {
		for inner, binds := range c.NetworkSettings.Ports {
			number, proto, _ := strings.Cut(inner, "/")
			in, _ := strconv.Atoi(number)
			seen := map[int]int{} // 0.0.0.0 and :: are one line
			for _, b := range binds {
				hp, _ := strconv.Atoi(b.HostPort)
				ip := net.ParseIP(b.HostIp)
				s, is6 := four, ip != nil && ip.To4() == nil
				if is6 {
					s = six
				}
				p := Port{Container: strings.TrimPrefix(c.Name, "/"), Image: c.Config.Image, Address: b.HostIp, HostPort: hp, Inner: in, Proto: proto,
					What: known[in], Project: c.Config.Labels["com.docker.compose.project"], Service: c.Config.Labels["com.docker.compose.service"],
					File: c.Config.Labels["com.docker.compose.project.config_files"], State: s.state(ip, hp, proto)}
				if ip == nil || ip.IsUnspecified() {
					p.Address = ""
					if at, ok := seen[hp]; ok {
						if worse(p.State, out[at].State) {
							out[at].State, out[at].Only6 = p.State, is6
						} else if !is6 {
							out[at].Only6 = out[at].Only6 && worse(out[at].State, p.State)
						}
						continue
					}
					seen[hp] = len(out)
					p.Only6 = is6
				}
				out = append(out, p)
			}
		}
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].State != out[j].State {
			return worse(out[i].State, out[j].State)
		}
		return out[i].HostPort < out[j].HostPort
	})
	return out, nil
}

func worse(a, b State) bool {
	order := map[State]int{Lied: 0, Unsure: 1, Open: 2, Closed: 3, Local: 4}
	return order[a] < order[b]
}

// side is IPv4 or IPv6
type side struct {
	filter, nat Table
	outside     string
	guest, host net.IP
}

func (s side) state(ip net.IP, port int, proto string) State {
	if ip != nil && ip.IsLoopback() {
		return Local
	}
	if s.outside == "" {
		return Closed // no way in from the internet
	}
	host := s.host
	if ip != nil && !ip.IsUnspecified() {
		host = ip
	}
	direct := Packet{In: s.outside, Src: s.guest, Dst: host, Proto: proto, Port: port, Asked: port}
	if len(s.filter.chains) == 0 {
		return Unsure
	}
	says := s.filter.Decide("INPUT", direct)
	real := says
	if to, bridge, inner := s.sentOn(direct); to != nil {
		sent := direct
		sent.Dst, sent.Port, sent.Out = to, inner, bridge
		real = s.filter.Decide("FORWARD", sent)
	}
	switch {
	case real == Unknown:
		return Unsure
	case real == Drop:
		return Closed
	case says == Drop:
		return Lied
	case says == Unknown:
		return Unsure
	}
	return Open
}

// sentOn finds the rule with which Docker sends the port on to a container
func (s side) sentOn(p Packet) (net.IP, string, int) {
	for _, r := range s.nat.chains["DOCKER"] {
		if r.target != "DNAT" {
			continue
		}
		if yes, sure := matches(r.args, p); !yes || !sure {
			continue
		}
		bridge := ""
		for i, a := range r.args {
			if a == "-i" && i+1 < len(r.args) {
				bridge = r.args[i+1]
			}
		}
		host, port, err := net.SplitHostPort(r.to())
		if err != nil {
			continue
		}
		n, _ := strconv.Atoi(port)
		return net.ParseIP(host), bridge, n
	}
	return nil, "", 0
}
