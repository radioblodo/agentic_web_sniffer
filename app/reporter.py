from .types import AgentState
from pathlib import Path

def render_report(state: AgentState) -> str:
    lines = []
    lines.append("# PCAP Triage Report\n")
    lines.append(f"**Goal:** {state.goal}\n")
    lines.append(f"**PCAP:** {state.pcap_path}\n")
    lines.append("## Steps\n")
    for s in state.steps:
        lines.append(f"- {s}")
    lines.append("\n## Top TCP Conversations (raw)\n")
    lines.append("```\n" + (state.findings.conv_tcp or "").strip()[:6000] + "\n```\n")

    lines.append("## DNS Queries (sample)\n")
    for row in state.findings.dns_rows[:50]:
        lines.append(f"- {row.get('ip.src','?')} → {row.get('dns.qry.name','?')} at {row.get('frame.time','?')}")
    if len(state.findings.dns_rows) > 50:
        lines.append(f"... and {len(state.findings.dns_rows)-50} more")

    lines.append("\n## HTTP Hosts (sample)\n")
    for row in state.findings.http_hosts[:50]:
        lines.append(f"- {row.get('ip.dst','?')} host={row.get('http.host','?')}")
    if len(state.findings.http_hosts) > 50:
        lines.append(f"... and {len(state.findings.http_hosts)-50} more")

    lines.append("\n## Quick Observations\n")
    # very light heuristics
    rare_ports_hint = "Check unusual ports in conv_tcp output."
    dns_hint = "Look for suspicious or newly-registered domains; consider TI lookup."
    http_hint = "Review unexpected HTTP hosts; consider exfil via POST or large content-length."
    lines += [f"- {rare_ports_hint}", f"- {dns_hint}", f"- {http_hint}"]

    return "\n".join(lines)

def write_report(state: AgentState, out_dir="artifacts") -> str:
    Path(out_dir).mkdir(exist_ok=True)
    path = Path(out_dir) / "report.md"
    path.write_text(render_report(state), encoding="utf-8")
    return str(path)
