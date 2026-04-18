#!/bin/bash
echo "[STARTUP] IoT Lab starting..."

# Routing
sudo sysctl -w net.ipv6.conf.all.forwarding=1
sudo sysctl -w net.ipv6.conf.enp0s8.proxy_ndp=1
sudo ip -6 route add fd00::/64 dev tun0 2>/dev/null
sudo ip6tables -A FORWARD -i enp0s8 -o tun0 -j ACCEPT 2>/dev/null
sudo ip6tables -A FORWARD -i tun0 -o enp0s8 -j ACCEPT 2>/dev/null
sudo ip -6 neigh add proxy fd00::202:2:2:2 dev enp0s8 2>/dev/null
sudo ip -6 neigh add proxy fd00::203:3:3:3 dev enp0s8 2>/dev/null
sudo ip -6 neigh add proxy fd00::204:4:4:4 dev enp0s8 2>/dev/null
sudo ip -6 neigh add proxy fd00::205:5:5:5 dev enp0s8 2>/dev/null
sudo ip -6 neigh add proxy fd00::206:6:6:6 dev enp0s8 2>/dev/null
sudo ip -6 neigh add proxy fd00::207:7:7:7 dev enp0s8 2>/dev/null
echo "[STARTUP] Routing configured"

# Start detector
echo "[STARTUP] Starting detector..."
sudo python3 ~/iot-lab/detector.py
