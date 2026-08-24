"""Demo attack generator.

Generates real network traffic on the loopback interface that Sumud, running in
live-capture mode, will detect. This is not the simulator: these are actual TCP
and ICMP packets crafted with scapy and sent on the wire, so the demo proves the
live capture path end to end.

Three attacks run in sequence, matched to the detector thresholds:

1. port scan     - SYN packets to many distinct ports on one target
2. brute force   - repeated SYN connections to the SSH port
3. SYN flood     - a burst of SYNs to one port

Run as root (raw sockets require privileges):

    sudo python demo_attack.py
"""

from __future__ import annotations

import time

from scapy.all import IP, TCP, send  # type: ignore[import-untyped]

TARGET = "127.0.0.1"


def _banner(text: str) -> None:
    print(f"\n{'=' * 60}\n  {text}\n{'=' * 60}", flush=True)


def port_scan() -> None:
    _banner("ATTACK 1/3  -  PORT SCAN  (25 distinct ports)")
    for port in range(20, 45):
        pkt = IP(dst=TARGET) / TCP(dport=port, flags="S")
        send(pkt, verbose=False)
        print(f"  SYN -> {TARGET}:{port}", flush=True)
        time.sleep(0.05)


def brute_force() -> None:
    _banner("ATTACK 2/3  -  SSH BRUTE FORCE  (25 attempts on port 22)")
    for i in range(25):
        pkt = IP(dst=TARGET) / TCP(dport=22, flags="S")
        send(pkt, verbose=False)
        print(f"  login attempt {i + 1:>2} -> {TARGET}:22", flush=True)
        time.sleep(0.08)


def syn_flood() -> None:
    _banner("ATTACK 3/3  -  SYN FLOOD  (120 SYNs to port 80)")
    for i in range(120):
        pkt = IP(dst=TARGET) / TCP(dport=80, flags="S")
        send(pkt, verbose=False)
        if i % 20 == 0:
            print(f"  flood packet {i:>3} -> {TARGET}:80", flush=True)
        time.sleep(0.01)


def main() -> None:
    print("Sumud live-capture demo - generating real attack traffic")
    print(f"Target: {TARGET} (loopback)")
    time.sleep(1.0)
    port_scan()
    time.sleep(1.5)
    brute_force()
    time.sleep(1.5)
    syn_flood()
    _banner("DEMO COMPLETE")


if __name__ == "__main__":
    main()
