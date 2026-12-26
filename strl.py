import csv
import ipaddress
import json
import socket
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime
from pathlib import Path

import streamlit as st

st.set_page_config(
    page_title="Network Port Scanner & Threat Analyzer",
    page_icon="🛡️",
    layout="wide",
)

COMMON_PORTS = [
    20, 21, 22, 23, 25, 53, 80, 110, 143,
    443, 445, 3306, 3389, 5432, 5900, 8080,
]

THREAT_RULES = {
    21: ("Medium", "FTP can expose credentials in plain text.", "Move to SFTP/FTPS and restrict access."),
    22: ("Low", "SSH exposed; check brute-force controls.", "Use SSH keys, disable root login, allowlist IPs."),
    23: ("High", "Telnet is unencrypted.", "Disable Telnet and use SSH."),
    25: ("Medium", "SMTP service reachable.", "Check relay rules and TLS."),
    53: ("Low", "DNS responder active.", "Restrict recursion and zone transfers."),
    80: ("Medium", "Unencrypted HTTP open.", "Redirect to HTTPS (443)."),
    445: ("High", "SMB exposed; lateral movement risk.", "Block at firewall and patch."),
    3306: ("High", "MySQL database port reachable.", "Bind to localhost or private subnet."),
    3389: ("High", "RDP exposed; brute-force/exploit risk.", "Put behind VPN and enable NLA."),
    5432: ("High", "PostgreSQL port reachable.", "Restrict pg_hba.conf and firewall rules."),
    5900: ("High", "VNC remote desktop reachable.", "Tunnel over SSH/VPN."),
    8080: ("Medium", "Alternate HTTP/proxy port open.", "Audit auth and exposure."),
}


def validate_ip(raw_ip: str):
    try:
        ip = ipaddress.ip_address(raw_ip.strip())
        if not (ip.is_private or ip.is_loopback):
            return None, "Only private or loopback IPs (like 127.0.0.1) are allowed."
        return str(ip), None
    except ValueError:
        return None, "Invalid IP address."


def parse_ports(raw_ports: str):
    ports = set()
    for part in raw_ports.split(","):
        part = part.strip()
        if not part:
            continue
        if "-" in part:
            start_s, end_s = part.split("-", 1)
            start, end = int(start_s), int(end_s)
            if not (1 <= start <= end <= 65535):
                raise ValueError(f"Invalid range: {part}")
            ports.update(range(start, end + 1))
        else:
            port = int(part)
            if not (1 <= port <= 65535):
                raise ValueError(f"Invalid port: {part}")
            ports.add(port)
    return sorted(ports)


def scan_port(target: str, port: int, timeout: float):
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.settimeout(timeout)
            if sock.connect_ex((target, port)) != 0:
                return None

        try:
            service = socket.getservbyport(port, "tcp")
        except OSError:
            service = "unknown"

        severity, assessment, remediation = THREAT_RULES.get(
            port,
            ("Info", "Open TCP port without custom rule.", "Confirm service is intended and updated."),
        )
        return {
            "port": port,
            "service": service,
            "status": "Open",
            "severity": severity,
            "assessment": assessment,
            "remediation": remediation,
        }
    except OSError:
        return None


def save_reports(target: str, timestamp: str, results: list[dict]):
    reports_dir = Path("reports")
    reports_dir.mkdir(exist_ok=True)

    csv_path = reports_dir / "scan_report.csv"
    fields = ["target", "timestamp", "port", "service", "status", "severity", "assessment", "remediation"]
    with csv_path.open("w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=fields)
        writer.writeheader()
        for row in results:
            writer.writerow({"target": target, "timestamp": timestamp, **row})

    json_path = reports_dir / "scan_report.json"
    payload = {
        "target": target,
        "timestamp": timestamp,
        "open_ports": len(results),
        "results": results,
    }
    json_path.write_text(json.dumps(payload, indent=2), encoding="utf-8")
    return csv_path, json_path


st.title("Network Port Scanner & Threat Analyzer")
st.caption("Authorized local/private lab Streamlit dashboard")

with st.sidebar:
    st.header("Scan Settings")
    target_input = st.text_input("Target IP", value="127.0.0.1")
    ports_input = st.text_area("Ports / Ranges", value=",".join(str(p) for p in COMMON_PORTS), height=85)
    timeout = st.slider("Timeout (sec)", 0.1, 2.0, 0.4, 0.1)
    workers = st.slider("Threads", 4, 100, 32, 4)
    run_btn = st.button("Start Scan", type="primary", use_container_width=True)

if run_btn:
    ip_str, err = validate_ip(target_input)
    if err:
        st.error(err)
        st.stop()
    try:
        ports = parse_ports(ports_input)
    except ValueError as exc:
        st.error(str(exc))
        st.stop()

    progress = st.progress(0.0)
    status_text = st.empty()
    timestamp = datetime.now().isoformat(timespec="seconds")
    results = []

    with ThreadPoolExecutor(max_workers=workers) as pool:
        futures = {pool.submit(scan_port, ip_str, p, timeout): p for p in ports}
        done = 0
        for fut in as_completed(futures):
            done += 1
            item = fut.result()
            if item:
                results.append(item)
            progress.progress(done / len(ports))
            status_text.caption(f"Checked {done}/{len(ports)} ports on {ip_str}")

    results.sort(key=lambda x: x["port"])
    csv_path, json_path = save_reports(ip_str, timestamp, results)

    st.session_state["scan_data"] = {
        "target": ip_str,
        "timestamp": timestamp,
        "total_ports": len(ports),
        "results": results,
        "csv_bytes": csv_path.read_bytes(),
        "json_bytes": json_path.read_bytes(),
    }

data = st.session_state.get("scan_data")
if data:
    results = data["results"]
    high_cnt = sum(1 for r in results if r["severity"] == "High")
    med_cnt = sum(1 for r in results if r["severity"] == "Medium")

    k1, k2, k3, k4 = st.columns(4)
    k1.metric("Target", data["target"])
    k2.metric("Ports Checked", data["total_ports"])
    k3.metric("Open Ports", len(results))
    k4.metric("High / Medium", f"{high_cnt} / {med_cnt}")

    selected_sev = st.multiselect(
        "Filter Severity",
        ["High", "Medium", "Low", "Info"],
        default=["High", "Medium", "Low", "Info"],
    )
    filtered = [r for r in results if r["severity"] in selected_sev]
    st.dataframe(filtered, use_container_width=True, hide_index=True)

    c1, c2 = st.columns(2)
    c1.download_button("Download CSV", data=data["csv_bytes"], file_name="scan_report.csv", mime="text/csv", use_container_width=True)
    c2.download_button("Download JSON", data=data["json_bytes"], file_name="scan_report.json", mime="application/json", use_container_width=True)