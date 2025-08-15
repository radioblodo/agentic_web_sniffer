import subprocess, shlex, csv
from io import StringIO
from typing import List, Dict 
from .types import ToolResult 

def _run(cmd: str) -> ToolResult:
    res = subprocess.run(cmd, shell=True, capture_output=True, text=True)
    ok = (res.returncode == 0)
    return ToolResult(name=cmd, ok=ok, stdout=res.stdout, stderr=res.stderr)

def conv_tcp_tool(pcap: str) -> ToolResult:
    cmd = f'tshark -r {shlex.quote(pcap)} -q -z conv, tcp'
    return _run(cmd)

def dns_tool(pcap: str) -> ToolResult:
    # CSV for easy parsing
    cmd = (
        f'tshark -r {shlex.quote(pcap)} '
        f'-Y "dns && dns.qry.name" '
        f'-T fields -Eheader=y -Eseparator=, '
        f'-e frame.time -e ip.src -e dns.qry.name'
    )
    res = _run(cmd)
    if res.ok and res.stdout.strip():
        f = StringIO(res.stdout)
        reader = csv.DictReader(f)
        res.parsed = [row for row in reader]
    return res

def http_hosts_tool(pcap: str) -> ToolResult:
    cmd = (
        f'tshark -r {shlex.quote(pcap)} '
        f'-Y "http.host" '
        f'-T fields -Eheader=y -Eseparator=, '
        f'-e ip.dst -e http.host'
    )
    res = _run(cmd)
    if res.ok and res.stdout.strip():
        f = StringIO(res.stdout)
        reader = csv.DictReader(f)
        res.parsed = [row for row in reader]
    return res