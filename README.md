# Cyber Security Sandbox: Brute-Force Login Detection & Mitigation Simulator

A lightweight, self-contained interactive sandbox demonstrating brute-force login detection and threat mitigation. This project implements a **Sliding Window Log** algorithm to rate-limit and temporarily block malicious client IPs based on login failure thresholds.

> [!NOTE]
> This simulator runs completely on Python standard library data structures (`collections.deque`, `threading.Lock`) for its core detection logic, making it highly resource-efficient and thread-safe.

---

## Architecture & Components

The codebase is split into modular components with clear separation of concerns:

- **[`threat_types.py`](./threat_types.py)**: Contains standard models (`LoginEvent`, `MitigationResponse`) and status states (`MitigationStatus`).
- **[`mitigator.py`](./mitigator.py)**: The mitigation core containing `BruteForceMitigator`. Implements sliding window memory cleaning and a `threading.Lock` context to prevent race conditions during concurrent API bursts.
- **[`simulation.py`](./simulation.py)**: A standalone script executing a deterministic, real-time command-line simulation to demonstrate rate-limiting state transitions.
- **[`server.py`](./server.py)**: A lightweight Flask backend utilizing `collections.deque` for O(1) circular log management.
- **[`templates/index.html`](./templates/index.html)**: A premium glassmorphism dark-mode UI displaying a login form, IP spoofing console, and a live-scrolling Security Operations Center (SOC) audit terminal.

---

## Getting Started

Ensure you have [`uv`](https://github.com/astral-sh/uv) installed.

### Run the Command Line Simulator

To see the sliding window log state transitions streamed directly to your terminal:

```bash
uv run simulation.py
```

### Run the Web Interface Sandbox

To start the interactive web application:

```bash
uv run server.py
```

Then open `http://127.0.0.1:5000` in your web browser.

---

## Defensive Sandbox Mechanics

1. **Sliding Window Log**: Cleanups run on every request. Old logs outside the specified window duration are automatically evicted to prevent memory leaks.
2. **IP Cooldown Blocking**: Exceeding the failure limit sets a future expiration timestamp. Subsequent attempts from that IP return `REJECTED_ACTIVE_BLOCK` immediately.
3. **Self-Healing & Reset**: Once the block duration expires, the IP transitions back to an active state. A successful login completely flushes the IP's failure history from memory.
