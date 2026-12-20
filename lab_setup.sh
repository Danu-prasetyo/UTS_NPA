#!/bin/bash
# Membuat lab virtual: server + client LAN + client WLAN (disimulasikan) di satu bridge
set -e
ip link add br-lab type bridge 2>/dev/null || true
ip link set br-lab up
for n in srv cli wifi; do
  ip netns add $n 2>/dev/null || true
  ip link add v-$n type veth peer name p-$n 2>/dev/null || true
  ip link set v-$n netns $n
  ip link set p-$n master br-lab
  ip link set p-$n up
  ip netns exec $n ip link set lo up
  ip netns exec $n ip link set v-$n up
done
ip netns exec srv  ip addr add 192.168.10.10/24 dev v-srv
ip netns exec cli  ip addr add 192.168.10.20/24 dev v-cli
ip netns exec wifi ip addr add 192.168.10.30/24 dev v-wifi
ip netns exec cli ping -c1 -W1 192.168.10.10 >/dev/null && echo "lab siap"
