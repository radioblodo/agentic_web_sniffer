from langgraph.graph import StateGraph, END
from langchain_openai import ChatOpenAI
import re

from .types import AgentState
from .prompts import PLANNER_SYSTEM, PLANNER_USER
from .tools import conv_tcp_tool, dns_tool, http_hosts_tool
from .reporter import write_report

def planner_node(state: AgentState):
    llm = ChatOpenAI(model="gpt-4o-mini")  # swap to your model
    has_conv = "yes" if state.findings.conv_tcp else "no"
    dns_count = len(state.findings.dns_rows)
    http_count = len(state.findings.http_hosts)
    msg = PLANNER_USER.format(
        goal=state.goal, pcap=state.pcap_path,
        steps="\n".join(state.steps) or "(none)",
        has_conv=has_conv, dns_count=dns_count, http_count=http_count
    )
    resp = llm.invoke([{"role":"system","content":PLANNER_SYSTEM},
                       {"role":"user","content":msg}]).content.strip()
    # Expect: ACTION=RUN; TOOL=dns; REASON=...
    m = re.match(r"ACTION=(RUN|FINISH);\s*TOOL=(\w+|none);\s*REASON=(.+)", resp, re.I)
    if not m:
        # Fallback plan
        action, tool = "RUN", "conv_tcp" if not state.findings.conv_tcp else "dns"
        reason = "Fallback decision"
    else:
        action, tool, reason = m.group(1).upper(), m.group(2), m.group(3)

    state.steps.append(f"Planner: {action} {tool} ({reason})")
    if action == "FINISH":
        state.done = True
    else:
        state.last_tool = tool
    return state

def tool_node(state: AgentState):
    tool = (state.last_tool or "").lower()
    if tool == "conv_tcp":
        res = conv_tcp_tool(state.pcap_path)
        if res.ok:
            state.findings.conv_tcp = res.stdout
    elif tool == "dns":
        res = dns_tool(state.pcap_path)
        if res.ok and res.parsed is not None:
            state.findings.dns_rows.extend(res.parsed)
    elif tool == "http_hosts":
        res = http_hosts_tool(state.pcap_path)
        if res.ok and res.parsed is not None:
            state.findings.http_hosts.extend(res.parsed)
    else:
        state.steps.append(f"Tool skipped: unknown tool '{tool}'")
    # clear last_tool so planner decides again
    state.last_tool = None
    return state

def reporter_node(state: AgentState):
    path = write_report(state)
    state.steps.append(f"Reporter wrote: {path}")
    return state

def build_graph():
    g = StateGraph(AgentState)
    g.add_node("planner", planner_node)
    g.add_node("tool", tool_node)
    g.add_node("reporter", reporter_node)

    # planner → tool or reporter → END
    def edge_from_planner(state: AgentState):
        return "reporter" if state.done else "tool"

    g.add_conditional_edges("planner", edge_from_planner, {
        "reporter": "reporter",
        "tool": "tool",
    })

    # tool → planner
    g.add_edge("tool", "planner")
    # reporter → END
    g.add_edge("reporter", END)

    g.set_entry_point("planner")
    return g.compile()
