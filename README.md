# NetworkSniffer

NetworkSniffer is an interactive, terminal-based network packet sniffer written in Rust. It captures network traffic in real-time using `pcap`, parses protocols using `etherparse`, and renders a live, scrollable interface in the terminal powered by `ratatui`.

---

## Features

* **Real-Time Packet Capture:** Intercepts network traffic on the default network device using `pcap`.
* **Multi-Protocol Parsing:** Parses Network layer (IPv4, IPv6, ARP) and Transport layer (TCP, UDP, ICMPv4, ICMPv6) protocols.
* **Payload Preview:** Extracts and safely converts packet payloads into readable ASCII previews.
* **Interactive TUI:** Built with `ratatui` and `crossterm` for a responsive, full-screen terminal dashboard.
* **Navigation & Control:** Pause/resume packet sniffing on the fly and navigate through captured packets using intuitive keybindings.
* **Thread-Safe Architecture:** Uses cross-thread messaging (`mpsc`) and atomic variables (`Arc<AtomicBool>`) to separate packet processing from the UI rendering loop.

---

## Prerequisites

### 1. Rust Toolchain
Ensure Rust and Cargo are installed on your system:
```bash
curl --proto '=https' --tlsv1.2 -sSf [https://sh.rustup.rs](https://sh.rustup.rs) | sh
