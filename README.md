<img width="838" height="596" alt="01" src="https://github.com/user-attachments/assets/d752957c-79d1-4717-8fe4-a9c953153135" />

# Huawei B310s-925 Control Tool

A lightweight terminal dashboard and CLI utility for managing **Huawei B310s-925** (and compatible Huawei LTE) routers without opening the web portal.

## Features

- **Live Dashboard**: Operator, network type (`4G` / `4G+` / `3G`), band, cell ID, PCI, WAN IP, uptime, RSRP/SINR/RSRQ signal bars, live speed, session & monthly data usage, and connected device count.
- **Signal Monitor & CSV Logger**: Real-time RSRP/SINR/RSRQ tracking with min/max history for antenna alignment, plus CSV export.
- **Router Controls**: Soft reconnect (toggle mobile data), mobile data ON/OFF, network mode switcher (`Auto` / `4G Only` / `3G Only`), SMS inbox & send SMS, connected devices list, API latency check, and safe router reboot.
- **Encrypted Settings (`[S]`)**:
  - Credentials (`B310_IP`, `B310_USER`, `B310_PASS`) are stored in an encrypted `b310_config.enc` file next to `b310.py` (using **Windows DPAPI** bound to your Windows user account, with an HMAC-SHA256 fallback on non-Windows systems).
  - Saved values are masked (`***`) by default and require a **passcode** (default: `8080`) to reveal.
  - Passcode can be changed only after verifying the current passcode.
  - Common **Refresh Rate** (default: `1s`) applies across all live auto-refreshing screens.
  - Optional **Wipe credentials on exit** toggle to overwrite and reset saved credentials when exiting.
 
<img width="800" height="543" alt="02" src="https://github.com/user-attachments/assets/c8bd206b-e269-414c-8f5f-2aaf120761ee" />


## Installation

```bash
git clone <your-repo-url>
cd b310
pip install -r requirements.txt
```

## Quick Start

Run the interactive tool:

```bash
python b310.py
```

### First-Time Setup
On the very first run (when no saved credentials exist), a step-wise setup wizard runs automatically:
1. **Router IP**: Auto-detects your default gateway IP (falls back to `192.168.8.1`). Press `Enter` to accept or type a custom IP.
2. **Username**: Prompts for your router username (default `admin`).
3. **Password**: Prompts for your router password (hidden input).

Credentials are saved in `b310_config.enc` (excluded from Git via `.gitignore`) and the main menu launches immediately.

## CLI Commands (Optional)

You can also run direct commands from the terminal:

```bash
python b310.py signal
python b310.py watch --interval 2 --log signal.csv
python b310.py info
python b310.py traffic
python b310.py devices
python b310.py data on
python b310.py data off
python b310.py sms
python b310.py reconnect
python b310.py reboot
```

Override credentials for a single command with `--ip`, `--user`, and `--password` (or `B310_IP`, `B310_USER`, `B310_PASS` environment variables).

## Security Notes

- `b310_config.enc` is listed in `.gitignore` so your encrypted credentials are never pushed to GitHub.
- On Windows, DPAPI ensures `b310_config.enc` cannot be decrypted on another machine or under a different Windows user account.
- Enable **`Wipe creds on exit`** inside **Settings (`[S]`)** if you are running the tool on a shared computer.

## Developer

- **Name**: Malinda AKA Neroousl
- **LinkedIn**: [malinda-vitharana-b91255224](https://www.linkedin.com/in/malinda-vitharana-b91255224/)
