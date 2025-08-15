from pydantic import BaseModel, Field
from typing import List, Dict, Any, Optional

class ToolResult(BaseModel):
    name: str
    ok: bool
    stdout: str = ""
    stderr: str = ""
    parsed: Optional[Any] = None

class Findings(BaseModel):
    conv_tcp: Optional[str] = None
    dns_rows: List[Dict[str, str]] = Field(default_factory=list)
    http_hosts: List[Dict[str, str]] = Field(default_factory=list)

class AgentState(BaseModel):
    pcap_path: str
    goal: str = "Analyze PCAP for notable activity"
    steps: List[str] = Field(default_factory=list)
    findings: Findings = Field(default_factory=Findings)
    last_tool: Optional[str] = None
    done: bool = False
