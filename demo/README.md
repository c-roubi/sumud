# Sumud live demo

Scripts to demonstrate Sumud detecting real attack traffic, for a screen
recording or live presentation.

## What it shows

Sumud runs in live-capture mode watching an interface, while `demo_attack.py`
generates three real attacks against the loopback address:

1. **port scan** - SYN packets to 25 distinct ports
2. **SSH brute force** - 25 repeated SYN connections to port 22
3. **SYN flood** - 140 SYNs to port 80

These are real packets sent with scapy, not the simulator, so the demo exercises
the live capture path end to end.

## How to record it (two terminals)

Both the dashboard and the attack need root, because raw sockets require
privileges.

**Terminal 1 - start the dashboard in live mode:**

```bash
sudo sumud dashboard --live --interface lo
```

Open http://127.0.0.1:8000/ in a browser. On Linux the loopback interface is
`lo`; on macOS it is `lo0`. List interfaces with `sumud interfaces`.

**Terminal 2 - run the attacks:**

```bash
sudo python demo/demo_attack.py
```

Watch the dashboard: the three attacks appear in the alert feed as they are
detected, the counters and timeline update, and clicking an alert opens the full
analysis. You can also export the captured alerts with the dashboard buttons.

## CLI version

To show the same thing on the command line instead of the dashboard:

```bash
# Terminal 1
sudo sumud monitor --live --interface lo --filter tcp

# Terminal 2
sudo python demo/demo_attack.py
```

## Note on Windows

Windows has no loopback capture by default. To record on Windows, either run the
whole demo inside WSL2 or a Linux VM, or point the attack at a second machine and
capture on the real network interface. The simulator (`sumud monitor --simulate`)
needs no privileges and works everywhere, if a no-setup demo is preferred.
