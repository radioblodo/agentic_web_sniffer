import os
from dotenv import load_dotenv
from app.types import AgentState
from app.graph import build_graph

load_dotenv()

def main(pcap="data/sample.pcap", goal="Analyze PCAP for notable activity"):
    state = AgentState(pcap_path=pcap, goal=goal)
    app = build_graph()

    result = app.invoke(state)  # LangGraph returns a dict at the end

    # Coerce to AgentState if possible (for nice attribute access)
    if isinstance(result, dict):
        try:
            result = AgentState(**result)
        except Exception:
            pass  # fall back to dict

    steps = result.steps if hasattr(result, "steps") else result.get("steps", [])
    print("\n".join(steps))
    print("\nReport at: artifacts/report.md")

if __name__ == "__main__":
    import sys
    pcap = sys.argv[1] if len(sys.argv) > 1 else "data/sample.pcap"
    main(pcap)
