# Wireshark PCAP & Flow Analysis Dashboard (V1 + V2)

A Streamlit dashboard that analyses `.pcap` / `.pcapng` captures with PyShark (tshark).
It has two modes, selected under **Dashboard mode** in the sidebar:

- **V1: Capture & HTTP Analysis.** Whole-capture metrics, protocol and IP breakdowns,
  HTTP request/response matching, error filters, and Gemini AI Q&A about the capture.
- **V2: Flow & Feature Analysis.** Bidirectional 5-tuple flows, automatic client/server
  detection, fixed-length 30-packet feature vectors, custom transport and EX2 NDJSON
  application-layer features, ML-ready CSV/JSON export, and Gemini AI Q&A about the
  selected flow.

The raw capture is never sent to the AI model. PyShark first turns it into structured
data, and only that structured data is placed in the model's prompt.

---

## Contents

1. [V1 vs. V2](#v1-vs-v2)
2. [Repository structure](#repository-structure)
3. [Setup and installation](#setup-and-installation)
4. [Using Dashboard V1](#using-dashboard-v1)
5. [Using Dashboard V2 (Tasks 11-13)](#using-dashboard-v2-tasks-11-13)
6. [Sample captures](#sample-captures)
7. [Notes and limitations](#notes-and-limitations)

---

## V1 vs. V2

| | **V1: Capture & HTTP Analysis** | **V2: Flow & Feature Analysis** |
|---|---|---|
| Purpose | Overview and HTTP forensics of a whole capture | Per-flow features for ML traffic classification |
| Unit of analysis | Whole capture / one HTTP transaction | One bidirectional 5-tuple flow |
| Parsing | All packets, plus the `http` display filter | `tcp or udp` packets: sizes, timestamps, TCP flags, payload |
| Client / server | Sender of the HTTP request | Priority rules: SYN, SYN-ACK, service port, lower port, first packet |
| Main outputs | Totals, top IPs and protocols, traffic over time, HTTP transaction table, status-code and response-time charts | Flow summary card, 30-slot size/direction/IAT vectors, per-direction totals, custom features, feature comparison across flows |
| Encrypted traffic | Not shown as HTTP | Transport features still computed; application features shown as `N/A` |
| Export | None | CSV / JSON, one row per flow |
| AI (Gemini) | Questions about the capture summary and HTTP transactions | Questions about the selected flow, its feature vector and an index of all flows |

---

## Repository structure

```text
wireshark-dashboard/
├── app.py                  # Streamlit UI: sidebar, mode switch, V1 tabs, V2 tabs
├── core/
│   ├── capture_io.py       # PyShark helpers: open a capture safely, read IP fields
│   ├── pcap_stats.py       # V1: totals, time range, top IPs and protocols, time series
│   ├── http_matcher.py     # V1: HTTP request/response extraction and matching
│   ├── flow_features.py    # V2: 5-tuple flows, client/server roles, Task 12-13 features
│   ├── ai_chat.py          # Gemini client, prompt building for V1 and V2
│   └── utils.py            # Timestamp and duration formatting
├── captures/
│   ├── scenario1_server_only.pcapng
│   ├── scenario2_server_proxy.pcapng
│   └── scenario3_server_down.pcapng
├── requirements.txt
├── .env.example            # Template for your own .env (no real key)
└── .env                    # Your API key (git-ignored, not in the repository)
```

All parsing and AI logic lives in `core/`. `app.py` contains presentation code only.
In `flow_features.py`, only the first step touches PyShark. Flow building and feature
extraction are plain Python and can be tested on their own.

---

## Setup and installation

### Prerequisites

| Requirement | Notes |
|---|---|
| **Python 3.10+** | Check with `python3 --version` |
| **Wireshark / tshark** | PyShark launches `tshark` to dissect packets |
| **Google Gemini API key** | Free from [Google AI Studio](https://aistudio.google.com/app/apikey). Only needed for the AI tabs |

Installing tshark:

- **macOS:** install Wireshark from [wireshark.org](https://www.wireshark.org/) or run
  `brew install --cask wireshark`.
- **Windows:** install Wireshark from [wireshark.org](https://www.wireshark.org/). In
  the installer, select **TShark** and add Wireshark to your `PATH`.
- **Linux (Debian/Ubuntu):** `sudo apt update && sudo apt install tshark`

If `tshark` is not on your `PATH`, enter its full path in the sidebar field
**tshark path**, or set `TSHARK_PATH` in `.env`.

### 1. Clone the repository

```bash
git clone https://github.com/shlomi56/wireshark-dashboard.git
cd wireshark-dashboard
```

### 2. Create a virtual environment and install dependencies

**macOS / Linux**

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

**Windows (Command Prompt)**

```cmd
python -m venv .venv
.venv\Scripts\activate
pip install -r requirements.txt
```

**Windows (PowerShell)**

```powershell
python -m venv .venv
.venv\Scripts\Activate.ps1
pip install -r requirements.txt
```

Dependencies: `streamlit`, `pyshark`, `pandas`, `plotly`, `openai` (used as the client
for Gemini's OpenAI-compatible endpoint) and `python-dotenv`.

### 3. Configure the Gemini API key

Copy the template and add your own key:

```bash
cp .env.example .env        # Windows: copy .env.example .env
```

```env
GEMINI_API_KEY=your-google-gemini-api-key-here
GEMINI_MODEL=gemini-3.8-flash
```

- `.env` is listed in `.gitignore`. Never commit it or put the key in source code.
- `GEMINI_MODEL` is optional; the default is `gemini-3.8-flash`. You can also change the
  model in the sidebar.
- Without a key, everything except the AI tabs still works. The AI tabs show setup
  instructions instead of an answer.

### 4. Run the dashboard

```bash
streamlit run app.py
```

The app opens at `http://localhost:8501`. Upload a capture in the sidebar (for example
one from `captures/`) and choose a mode under **Dashboard mode**.

In VS Code, select the `.venv` interpreter (*Python: Select Interpreter*). The included
launch configuration **Streamlit: app.py** runs the app under the debugger.

---

## Using Dashboard V1

| Tab | Contents | Code |
|---|---|---|
| **Overview** | Total packets, duration, start/end time (UTC), top IPs (sent + received, top sources, top destinations), top protocols, protocol pie chart, traffic-over-time chart | `core/pcap_stats.py`, `render_overview` |
| **HTTP transactions** | Matched requests and responses (method, host, URI, IPs, ports, status, response time, frame numbers), quick error filters, and a details panel with a ready-made Wireshark filter | `core/http_matcher.py`, `render_transactions` |
| **AI assistant** | Gemini Q&A grounded in the capture summary and HTTP transactions, with frame-number citations | `core/ai_chat.py`, `render_chat` |
| **Bonus** | Transactions by status class, response-time scatter plot, five slowest responses | `render_bonus` |

Requests and responses are matched per TCP stream. Wireshark's `http.request_in` link
is used first, with FIFO order as the fallback (HTTP/1.x answers requests in order).

---

## Using Dashboard V2 (Tasks 11-13)

Select **V2: Flow & Feature Analysis**. Choose a flow from the selector at the top; it
applies to all V2 tabs. The flow with decodable application data is pre-selected, and a
toggle can limit the list to EX2 NDJSON flows.

| Tab | Contents |
|---|---|
| **Task 11: Flow & endpoints** | Summary card, the client/server rule used, and a Wireshark display filter for the flow |
| **Task 12: Basic features** | Per-direction totals, 30-slot vectors, size/direction/IAT charts, slot table |
| **Task 13: Custom features** | Transport and application-layer features, *Feature Guide & Classification Rationale*, comparison chart across flows |
| **AI assistant (V2)** | Gemini Q&A about the selected flow and its features (separate history from V1) |
| **All flows & export** | Feature vectors of every flow in one table; CSV and JSON download |

### Task 11: Flow and endpoint identification

**Flow key.** A flow is the 5-tuple `(src_ip, src_port, dst_ip, dst_port, protocol)`,
normalised in both directions: the two `(ip, port)` endpoints are sorted, so A→B and
B→A map to the same flow. TCP and UDP are supported.

**Client/server rules.** The first rule that applies wins, and the UI shows which one
was used:

| # | Rule | Client / server decision |
|---|---|---|
| 1 | `syn` | Sender of a SYN (without ACK) is the **client** |
| 2 | `syn_ack` | Sender of a SYN-ACK is the **server** (used when the SYN was not captured) |
| 3 | `service_port` | The endpoint on a known service port (`5554`, `5555`, `80`, `443`, `53`, ...) is the **server** |
| 4 | `lower_port` | Otherwise the lower port is the **server** and the higher (ephemeral) port is the **client** |
| 5 | `first_packet` | Equal ports: the sender of the first captured packet is the **client** |

**Summary card:** client IP and port, server IP and port, protocol, start and end time
(UTC), and total packet count.

### Task 12: Basic 30-packet features

| Feature | Definition |
|---|---|
| `sizes[30]` | Packet size in bytes = `frame.len` (Wireshark's *Length* column) |
| `directions[30]` | `+1` = Client→Server, `-1` = Server→Client, `0` = padding |
| `iat_ms[30]` | Inter-arrival time to the previous packet of the same flow, in ms. `0.0` for packet 1 and for padding |
| `packets_c2s`, `packets_s2c` | Total packets in each direction (whole flow) |
| `bytes_c2s`, `bytes_s2c` | Total bytes in each direction (`frame.len`; matches *Statistics > Conversations*) |
| `payload_bytes_c2s`, `payload_bytes_s2c` | Transport payload bytes only |
| `duration_s`, `duration_ms` | Last packet time minus first packet time |

**Zero padding.** The sequences always have 30 slots. If a flow has `N < 30` packets,
slots `N+1` to `30` are filled with size `0`, direction `0` and IAT `0.0`.
`n_real_packets` and `n_padded_slots` record which slots are real. The UI shows an
explanation and shades the padded region in every chart.

### Task 13: Custom engineered features and classification rationale

**Transport-level features.** Computed over the whole flow, so they also work for
encrypted traffic.

| Feature | What it measures | Why it helps classification |
|---|---|---|
| `direction_changes` | Number of flips between `+1` and `-1` | Request/response dialogue flips often; bulk transfers rarely |
| `avg_burst_length` | Mean consecutive packets in one direction before a reply | About 1-2 means ping-pong interaction; large values mean streaming |
| `byte_asymmetry_s2c_over_c2s`, `payload_asymmetry_s2c_over_c2s` | Server bytes divided by client bytes | Separates compact queries with larger responses from uploads |
| `iat_mean_ms`, `iat_var_ms2`, `iat_std_ms`, `iat_min_ms`, `iat_max_ms` | Statistics of gaps between packets | Human-paced input gives second-long gaps and high variance; automated traffic is sub-millisecond and regular |
| `turnaround_min_ms`, `turnaround_mean_ms`, `turnaround_max_ms` | Time from a client data packet to the next server data packet | A proxy cache hit answers in under 1 ms; a request forwarded upstream takes longer |
| `tcp_syn_count`, `tcp_fin_count`, `tcp_rst_count` | Connection events | A SYN answered by RST means the connection was refused (upstream down); healthy flows close with FIN/FIN |

**Application-layer features (EX2 NDJSON).** EX2 traffic on ports `5554` (proxy) and
`5555` (server) is plaintext, newline-delimited JSON. Requests look like
`{"mode": "calc", "data": {...}, "options": {...}}` and responses like
`{"ok": true, "result": ..., "meta": {"from_cache": ..., "served_by": ...}}`.
The payload is reassembled per direction (retransmissions skipped), split on `\n`, and
each line decoded as JSON.

| Feature | Source | Why it helps classification |
|---|---|---|
| `app_request_count`, `app_response_count` | Number of JSON messages per direction | Number of logical operations, independent of TCP segmentation |
| `cache_hit_ratio`, `cache_hits` | `meta.from_cache == true` among responses that have `meta` | Separates cached from uncached workloads |
| `served_by_proxy`, `served_by_server` | `meta.served_by` | Shows where answers came from: proxy cache or end-to-end |
| `repeated_identical_requests` | Requests whose canonical JSON already appeared in the flow | Repeats are what make caching effective |
| `app_error_count` | Responses with `"ok": false` or an `error` field | Together with `tcp_rst_count`, marks a degraded upstream |

**Fallback for encrypted or non-JSON flows.** If no JSON can be decoded, the UI shows
`N/A (Encrypted or non-JSON traffic)` with the reason: no payload, TLS-encrypted, or
binary/other protocol. In the CSV export these cells are empty and
`app_available = False`, so the numeric columns stay numeric. One feature schema
therefore covers both encrypted and plaintext flows: transport features are always
present, and application features are added when the payload is readable.

### Export

**All flows & export** builds one ML-ready row per flow: identifiers, Task 12 totals,
Task 13 features, and the 30-slot vectors expanded as `size_1..size_30`,
`dir_1..dir_30` and `iat_ms_1..iat_ms_30`. Download as `flow_features.csv` or
`flow_features.json`.

---

## Sample captures

The `captures/` folder contains three EX2 test captures, recorded on the loopback
interface. Upload any of them in V2 to try the features immediately.

| File | Scenario | What to look for in V2 |
|---|---|---|
| `scenario1_server_only.pcapng` | Client talks directly to the server on port `5555` | 3 requests, one a repeat answered from the server's own cache (`served_by: server`); second-long IATs from manual input |
| `scenario2_server_proxy.pcapng` | Client talks to the proxy on `5554`; the proxy opens short upstream connections to `5555` | Cache hit served by the proxy (turnaround under 1 ms) vs. forwarded requests; short upstream flows (12 packets, zero-padded to 30) |
| `scenario3_server_down.pcapng` | Proxy on `5554` with the server stopped part-way through | One cache hit from the proxy, an `"ok": false` response (`Upstream server unavailable`), and a 2-packet SYN to RST flow to `5555` (`tcp_rst_count = 1`, no payload) |

The captures also contain unrelated local background traffic (mDNS and other loopback
TCP connections). V2 lists these as separate flows, which is useful for seeing the
`N/A` fallback and the port-based client/server rules.

---

## Notes and limitations

- **HTTP in V1** is only visible for plain-text HTTP (usually port 80). HTTPS/TLS and
  QUIC are encrypted, so captures without plain HTTP show no transactions.
- **Frame numbers** are Wireshark's `frame.number`. An HTTP message spanning several TCP
  segments is reported at the frame where Wireshark finishes reassembling it.
- **Flow keys** use the 5-tuple only. If a client reuses the same source port for a new
  connection, both connections are treated as one flow.
- **Packet sizes** use `frame.len`, which includes the link-layer header (4 bytes on
  loopback captures).
- **AI privacy:** only extracted, structured data is sent to Gemini. In V1, HTTP request
  bodies are included unless you untick **Send request bodies to the LLM** in the
  sidebar. On the free tier, Google may use submitted content to improve its products.
- **Rate limits:** a `429` error in the chat means the free-tier limit was reached. Wait
  a minute and try again.
- **Secrets:** keep your key in `.env` only. `.env` is git-ignored and must not be
  submitted.
