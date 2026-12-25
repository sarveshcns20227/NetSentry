\# NetSentry – Network Security Monitor



NetSentry is a Python-based desktop application designed to capture, monitor, analyze, and inspect network packets in real time.



Built with \*\*Python, Scapy, PySide6, and SQLite\*\*, NetSentry provides a graphical interface for understanding network traffic and exploring basic network security indicators.



\## Features



\- \*\*Live Packet Capture:\*\* Capture network traffic through available network interfaces.

\- \*\*Protocol Analysis:\*\* Identify and inspect TCP, UDP, DNS, ICMP, ARP, and IPv6 traffic.

\- \*\*Packet Inspection:\*\* Examine packet headers, addresses, ports, flags, and other protocol fields.

\- \*\*Packet History:\*\* Store and retrieve captured packet records using SQLite.

\- \*\*Traffic Filtering:\*\* Filter packets by protocol and search for IP addresses or other information.

\- \*\*Traffic Statistics:\*\* View packet counts and protocol distribution.

\- \*\*PCAP Support:\*\* Import and export packet capture files.

\- \*\*CSV Export:\*\* Export packet records for further analysis.

\- \*\*Threat Detection:\*\* Identify suspicious traffic patterns using rule-based indicators.

\- \*\*Desktop Interface:\*\* Interactive GUI developed using PySide6.



\## Technologies Used



| Technology | Purpose |

|---|---|

| Python | Core programming language |

| Scapy | Packet capture and analysis |

| PySide6 | Desktop GUI |

| SQLite | Packet history storage |

| Matplotlib | Traffic visualization |

| Npcap | Windows packet capture support |



\## Project Structure



```text

NetSentry/

│

├── core/

│   ├── capture\_engine.py

│   ├── packet\_analyzer.py

│   ├── packet\_filter.py

│   ├── database\_manager.py

│   ├── statistics\_manager.py

│   ├── export\_manager.py

│   └── pcap\_manager.py

│

├── security/

│   └── threat\_detector.py

│

├── ui/

│   ├── dashboard.py

│   ├── packet\_details.py

│   ├── packet\_history.py

│   ├── packet\_table.py

│   └── styles.py

│

├── tests/

├── data/

├── captures/

├── exports/

├── logs/

│

├── main.py

├── requirements.txt

└── README.md

```



\## Requirements



\- Windows 10 or Windows 11

\- Python 3.10 or later

\- Npcap installed

\- Administrator privileges may be required for packet capture, depending on system configuration.



\## Installation



\*\*1. Clone the repository\*\*



```bash

git clone https://github.com/YOUR\_USERNAME/NetSentry.git

cd NetSentry

```



\*\*2. Create a virtual environment\*\*



```bash

python -m venv venv

```



\*\*3. Activate the environment\*\*



PowerShell:



```powershell
