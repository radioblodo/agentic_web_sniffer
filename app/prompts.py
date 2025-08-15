PLANNER_SYSTEM = """You are a careful incident triage planner.
You can call tools: conv_tcp, dns, http_hosts.
Decide the next best tool to run based on the goal and current findings.
Stop when you believe the report can be produced (then reply: FINISH)."""

PLANNER_USER = """Goal: {goal}
PCAP: {pcap}
Steps so far:
{steps}

Current findings (summaries):
- conv_tcp: {has_conv}
- dns rows: {dns_count}
- http hosts: {http_count}

Which ONE action next? Options:
- RUN conv_tcp
- RUN dns
- RUN http_hosts
- FINISH

Answer with exactly one line:
ACTION=<RUN|FINISH>; TOOL=<conv_tcp|dns|http_hosts|none>; REASON=<short reason>
"""
