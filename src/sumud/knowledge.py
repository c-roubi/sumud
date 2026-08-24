"""Attack knowledge base.

For each detection rule, this module holds the material an analyst needs to make
sense of an alert: what the attack is, how it works, what the detector keyed on,
and what to do about it. The dashboard shows this when an alert is opened, so an
operator does not need to leave the tool to understand and act on a finding.

Keeping this as structured data (rather than free text scattered through the
detectors) means every alert of a given kind carries a consistent, reviewed
explanation, and the same content drives the CLI, the web UI, and the docs.
"""

from __future__ import annotations

from dataclasses import dataclass, field


@dataclass(frozen=True, slots=True)
class RuleKnowledge:
    """Explanatory material for one detection rule."""

    title: str
    #: One-paragraph description of what the attack is.
    what: str
    #: How the attack works, mechanically.
    how: str
    #: What this detector specifically looks for.
    detection: str
    #: Concrete, ordered mitigation steps an operator can take.
    mitigations: tuple[str, ...] = field(default_factory=tuple)
    #: External reference identifiers (for example MITRE ATT&CK technique IDs).
    references: tuple[str, ...] = field(default_factory=tuple)

    def to_dict(self) -> dict[str, object]:
        return {
            "title": self.title,
            "what": self.what,
            "how": self.how,
            "detection": self.detection,
            "mitigations": list(self.mitigations),
            "references": list(self.references),
        }


_KNOWLEDGE: dict[str, RuleKnowledge] = {
    "port-scan": RuleKnowledge(
        title="Port Scan",
        what=(
            "A port scan probes a host for open TCP ports to map which services "
            "it is running. It is almost always the reconnaissance step that "
            "precedes a targeted attack: an adversary learns what is reachable "
            "before deciding how to exploit it."
        ),
        how=(
            "The scanner sends TCP SYN packets to a range of destination ports "
            "on one host and watches the responses. A SYN-ACK means the port is "
            "open; a RST means it is closed. By sending SYNs without completing "
            "the handshake (a half-open scan), the attacker maps services "
            "quickly and with less logging on the target."
        ),
        detection=(
            "Sumud counts the distinct destination ports a single source touches "
            "within a rolling time window, considering only connection attempts "
            "(SYN set, ACK not set). When one source reaches many distinct ports "
            "faster than legitimate traffic would, the rule fires."
        ),
        mitigations=(
            "Confirm whether the source is an authorized scanner "
            "(vulnerability management, monitoring) before treating it as hostile.",
            "Rate-limit or block the source IP at the firewall if it is external "
            "and unexpected.",
            "Ensure only required ports are exposed; close or firewall the rest.",
            "Deploy a SYN-cookie-aware firewall so half-open scans gain less "
            "information.",
        ),
        references=("MITRE ATT&CK T1046 - Network Service Discovery",),
    ),
    "syn-flood": RuleKnowledge(
        title="SYN Flood",
        what=(
            "A SYN flood is a denial-of-service attack that exhausts a server's "
            "capacity to accept new connections, making a service unavailable to "
            "legitimate users."
        ),
        how=(
            "The attacker sends a high rate of TCP SYN packets, often with spoofed "
            "source addresses, and never completes the three-way handshake. Each "
            "SYN makes the server allocate a half-open connection and wait; the "
            "backlog fills, and further connection attempts are refused."
        ),
        detection=(
            "Sumud counts SYN packets per source over a short window. A rate far "
            "above normal from a single source trips the rule. Spoofed floods "
            "spread across many sources are better caught by upstream volumetric "
            "defenses."
        ),
        mitigations=(
            "Enable SYN cookies so the server does not hold state for half-open "
            "connections.",
            "Reduce the SYN-ACK retry count and the half-open connection timeout.",
            "Place the service behind a DDoS-scrubbing provider or upstream "
            "rate limiting for large floods.",
            "Block or rate-limit the offending source where it is a single origin.",
        ),
        references=("MITRE ATT&CK T1499.001 - Endpoint Denial of Service",),
    ),
    "brute-force": RuleKnowledge(
        title="Credential Brute Force",
        what=(
            "A brute-force attack tries many login attempts against an "
            "authentication service to guess valid credentials, targeting weak or "
            "reused passwords on services such as SSH, RDP, or databases."
        ),
        how=(
            "The attacker opens repeated connections to an authentication port and "
            "submits guessed username and password pairs, either from a wordlist "
            "or by systematic enumeration, until one succeeds or defenses stop it."
        ),
        detection=(
            "Sumud counts connection attempts from a single source to known "
            "authentication ports (SSH, RDP, database services, and similar) over "
            "a rolling window, and alerts when the attempt count is abnormally "
            "high."
        ),
        mitigations=(
            "Enforce key-based authentication for SSH and disable password login.",
            "Require multi-factor authentication on exposed services.",
            "Deploy account lockout or progressive delays after failed attempts.",
            "Restrict access to management ports by source IP or VPN.",
            "Install a tool such as fail2ban to block repeat offenders "
            "automatically.",
        ),
        references=("MITRE ATT&CK T1110 - Brute Force",),
    ),
    "icmp-flood": RuleKnowledge(
        title="ICMP Flood",
        what=(
            "An ICMP flood (ping flood) is a denial-of-service attack that "
            "overwhelms a target with ICMP Echo Request packets, consuming "
            "bandwidth and processing capacity."
        ),
        how=(
            "The attacker sends ICMP Echo Requests as fast as possible, sometimes "
            "from spoofed or amplifying sources. The target spends resources "
            "generating Echo Replies, and the sheer packet volume can saturate the "
            "link for everyone."
        ),
        detection=(
            "Sumud counts ICMP packets per source over a short window and alerts "
            "when the rate is abnormally high. This covers both ICMPv4 and ICMPv6."
        ),
        mitigations=(
            "Rate-limit ICMP at the firewall or router rather than blocking it "
            "entirely, so diagnostics still work.",
            "Drop ICMP Echo Requests at the network edge if ping is not needed "
            "externally.",
            "Use upstream scrubbing for large volumetric floods.",
            "Verify source addresses are not spoofed before blocking specific IPs.",
        ),
        references=("MITRE ATT&CK T1499.001 - Endpoint Denial of Service",),
    ),
    "distributed-scan": RuleKnowledge(
        title="Distributed Port Scan",
        what=(
            "A distributed scan is a coordinated reconnaissance effort spread "
            "across many hosts, typically a botnet or a set of compromised "
            "machines in the same network, so that no single source looks "
            "suspicious on its own."
        ),
        how=(
            "Each participating host scans only a small slice of the target space, "
            "staying under any per-source threshold. Collectively the group maps "
            "the target thoroughly. This defeats naive per-IP scan detection."
        ),
        detection=(
            "Sumud aggregates SYN-based connection attempts by the source /24 "
            "subnet and counts the distinct (target host, port) combinations the "
            "subnet touches within a window. When the collective footprint is "
            "large, the rule fires even though each individual source stayed quiet."
        ),
        mitigations=(
            "Investigate the whole source subnet, not just individual IPs.",
            "Correlate with threat intelligence to identify known botnet ranges.",
            "Apply firewall rules at the subnet level where the range is external "
            "and clearly hostile.",
            "Increase logging and watch for the follow-on exploitation attempt "
            "that reconnaissance usually precedes.",
        ),
        references=(
            "MITRE ATT&CK T1046 - Network Service Discovery",
            "MITRE ATT&CK T1595 - Active Scanning",
        ),
    ),
}


def knowledge_for(rule: str) -> RuleKnowledge | None:
    """Return the knowledge entry for a rule, or None if unknown."""
    return _KNOWLEDGE.get(rule)


def all_rules() -> tuple[str, ...]:
    """Return every rule identifier that has knowledge material."""
    return tuple(_KNOWLEDGE.keys())


__all__ = ["RuleKnowledge", "all_rules", "knowledge_for"]
