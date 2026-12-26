# Network Port Scanner & Threat Analyzer

A Python and Streamlit-based tool to scan TCP ports on a target host, inspect open services, and export results as CSV/JSON.

## Usability
- Enter a target IP/host (e.g., `127.0.0.1`) in the Streamlit UI (`strl.py`) and run the scan.
- Launch quickly on Windows using the `run.bat` file without typing terminal commands.
- View open ports and export the scan report in CSV or JSON format.

## Advantages
- Simple web interface, easy to use and demo.
- One-click Windows launcher (`run.bat`) saves setup time.
- Built-in CSV/JSON export makes reporting convenient.

## Disadvantages
- Best suited for local/authorized testing only; not a replacement for full enterprise scanners like Nmap.
- Basic threat analysis without deep vulnerability fingerprinting.
- Requires Python and Streamlit environment setup on a new machine.

![alt text](image.png)
![alt text](image-1.png)
![alt text](image-2.png)