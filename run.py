import os
from dotenv import load_dotenv
from app.types import AgentState
from app.graph import build_graph

load_dotenv()  # expects OPENAI_API_KEY or your provider’s envs

def main(pcap="data/sample.pcap", goal="Analyze PCAP for notable activity"):
    state = AgentState(pcap_path=pcap, goal=goal)
    app = build_graph()
    final = app.invoke(state)
    print("\n".join(final.steps))
    print("\nReport at: artifacts/report.md")

if __name__ == "__main__":
    import sys
    pcap = sys.argv[1] if len(sys.argv) > 1 else "data/sample.pcap"
    main(pcap)
