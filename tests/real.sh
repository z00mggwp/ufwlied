#!/bin/bash
# Compares ufwlied with the truth: a real UFW, a real Docker, and a "stranger" who tries every port.
# Changes the firewall. Only for a computer that you throw away afterwards, such as a CI runner.
set -e
[ "$CI" = true ] || { echo "Only in CI: this changes the firewall."; exit 2; }
U=$PWD/ufwlied; bad=0
ip netns add stranger; ip link add v0 type veth peer name v1; ip link set v1 netns stranger
ip addr add 198.18.0.1/24 dev v0; ip link set v0 up
ip netns exec stranger ip addr add 198.18.0.2/24 dev v1; ip netns exec stranger ip link set v1 up; ip netns exec stranger ip route add default via 198.18.0.1
# Docker also listens on IPv6, so the stranger tries that too
sysctl -qw net.ipv6.conf.v0.disable_ipv6=0; ip addr add fd18::1/64 dev v0 nodad; ip netns exec stranger ip addr add fd18::2/64 dev v1 nodad

ufw --force reset >/dev/null; ufw default deny incoming >/dev/null; ufw allow 22/tcp >/dev/null; ufw allow 7002/tcp >/dev/null; ufw limit 7007/tcp >/dev/null; ufw --force enable
I=nginx:alpine; docker pull -q $I
docker run -d --name plain -p 7001:80 $I; docker run -d --name allowed -p 7002:80 $I; docker run -d --name local -p 127.0.0.1:7003:80 $I
docker run -d --name guarded -p 7004:80 $I; docker network create other; docker run -d --name othernet --network other -p 7005:80 $I
docker run -d --name oneaddress -p 198.18.0.1:7006:80 $I; docker run -d --name limited -p 7007:80 $I
mkdir -p /tmp/shop; printf 'services:\n  web:\n    image: nginx:alpine\n    ports: ["7008:80"]\n' > /tmp/shop/compose.yaml; docker compose -f /tmp/shop/compose.yaml up -d
sleep 3

compare() {
  echo "== $1"
  "$U" --outside v0 --json > /tmp/found.json || true
  for port in 7001 7002 7003 7004 7005 7006 7007 7008; do
    says=$(jq -r ".[] | select(.host_port == $port) | .state" /tmp/found.json)
    truth=blocked; over=
    for address in 198.18.0.1 "[fd18::1]"; do
      if ip netns exec stranger curl -g -s -m 2 -o /dev/null "http://$address:$port"; then truth=reachable; over="$over $address"; fi
    done
    case "$says $truth" in "bypassed reachable"|"open reachable"|"closed blocked"|"local blocked") ok=ok;; *) ok=WRONG; bad=1;; esac
    echo "$ok $port says $says, is $truth$over"
  done
}
compare "UFW and Docker"
"$U" --outside v0 || [ $? -eq 1 ]
iptables -I DOCKER-USER -i v0 -p tcp -m conntrack --ctorigdstport 7004 -j DROP
compare "with a rule in DOCKER-USER"
iptables -I DOCKER-USER -i v0 -m conntrack --ctstate NEW -j DROP
compare "with everything closed in DOCKER-USER"
"$U" --outside v0 | head -12
ufw delete allow 7002/tcp >/dev/null; ufw delete limit 7007/tcp >/dev/null
compare "and nothing allowed in UFW"
"$U" --outside v0 >/dev/null && echo "ok ends with 0"
exit $bad
