"""Streamlit dashboard for PCAP / HTTP analysis (Assignment Part 3, Q23-34).

This file contains ONLY presentation code. All PyShark parsing and LLM logic is
in the ``core`` package so each piece can be explained and tested separately:

    core/pcap_stats.py    -> Q23-26  capture overview + charts data
    core/http_matcher.py  -> Q27-29  request/response matching
    core/ai_chat.py       -> Q30-34  prompt building + Gemini calls
    core/flow_features.py -> V2 Tasks 11-13  flows, client/server roles, features

Dashboard V2 adds a sidebar "Dashboard mode" switch. "V1" shows the original four
tabs unchanged; "V2" shows the flow & feature-extraction views.

Run with:  streamlit run app.py
"""

from __future__ import annotations

import hashlib
import inspect
import json
import os
from dataclasses import asdict
from typing import Dict, List, Optional

import pandas as pd
import plotly.express as px
import plotly.graph_objects as go
import streamlit as st
import streamlit.components.v1 as components

from core import ai_chat
from core import flow_features as ff
from core.capture_io import TSHARK_HELP, save_upload_to_temp
from core.http_matcher import analyze_http, transactions_to_dataframe
from core.pcap_stats import (
    build_traffic_timeseries,
    choose_bucket_seconds,
    collect_capture_overview,
    combine_endpoint_counts,
    top_n_table,
)
from core.utils import format_duration, format_ts

st.set_page_config(page_title="PCAP / HTTP Dashboard", layout="wide")


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------
def stretch_kwargs(widget) -> dict:
    """Return the keyword that makes a Streamlit widget fill its container.

    Streamlit renamed ``use_container_width=True`` to ``width="stretch"`` and
    later removed the old argument. Inspecting the signature keeps this app
    working on both old and new Streamlit versions.

    Args:
        widget: A Streamlit function such as ``st.plotly_chart``.

    Returns:
        ``{"use_container_width": True}``, ``{"width": "stretch"}`` or ``{}``.
    """
    params = inspect.signature(widget).parameters
    if "use_container_width" in params:
        return {"use_container_width": True}
    if "width" in params:
        return {"width": "stretch"}
    return {}


def install_dataframe_scroll_fix() -> None:
    """Dismiss Glide Data Grid's floating cell overlay when the user scrolls.

    Streamlit's ``st.dataframe`` renders a double-clicked cell inside a
    ``position: fixed`` portal overlay (``.gdg-clip-region``) that does not
    reposition or close on scroll. Installing capture-phase ``scroll`` and
    ``wheel`` listeners on the parent document dismisses the overlay as soon as
    the user scrolls outside it.
    """
    components.html(
        """
        <script>
        (function () {
            const parentWin = window.parent;
            const parentDoc = parentWin.document;
            if (parentWin.__gdgOverlayScrollFixInstalled) return;
            parentWin.__gdgOverlayScrollFixInstalled = true;

            const dismissOverlay = (event) => {
                const clipRegion = parentDoc.querySelector(".gdg-clip-region");
                if (!clipRegion) return;
                // Keep the overlay open if the user is scrolling inside the cell text itself.
                if (event && event.target && clipRegion.contains(event.target)) return;

                // Trigger Glide Data Grid's own Escape handler to unmount the overlay cleanly.
                clipRegion.dispatchEvent(
                    new parentWin.KeyboardEvent("keydown", {
                        key: "Escape",
                        code: "Escape",
                        keyCode: 27,
                        bubbles: true,
                        cancelable: true,
                    })
                );
                // Fallback: trigger ClickOutsideContainer's capture-phase pointerdown handler.
                parentDoc.body.dispatchEvent(
                    new parentWin.PointerEvent("pointerdown", {
                        bubbles: true,
                        cancelable: true,
                    })
                );
            };

            parentDoc.addEventListener("scroll", dismissOverlay, { capture: true, passive: true });
            parentWin.addEventListener("scroll", dismissOverlay, { capture: true, passive: true });
            parentDoc.addEventListener("wheel", dismissOverlay, { capture: true, passive: true });
        })();
        </script>
        """,
        height=0,
    )


@st.cache_data(show_spinner=False)
def analyze_capture(file_bytes: bytes, suffix: str, tshark_path: str) -> dict:
    """Parse an uploaded capture ONCE and cache the result.

    Streamlit re-runs the whole script on every click. Without caching, each
    interaction would re-launch tshark; with caching, identical inputs return
    the stored result instantly.

    Args:
        file_bytes: Content of the uploaded capture (part of the cache key).
        suffix: File extension, ``.pcap`` or ``.pcapng``.
        tshark_path: Optional tshark path ("" means search the PATH).

    Returns:
        Dict with ``overview`` (dict), ``transactions`` (list of dicts),
        ``orphan_responses`` and ``informational_skipped``. Only plain types are
        returned so Streamlit can pickle them safely.
    """
    path = save_upload_to_temp(file_bytes, suffix)
    try:
        # Pass 1: statistics over every packet (Q24-26).
        overview = collect_capture_overview(path, tshark_path or None)
        # Pass 2: HTTP-only extraction and request/response matching (Q27-29).
        match = analyze_http(path, tshark_path or None)
    finally:
        os.remove(path)  # never leave user captures behind in the temp folder
    return {
        "overview": asdict(overview),
        "transactions": [asdict(t) for t in match.transactions],
        "orphan_responses": match.orphan_responses,
        "informational_skipped": match.informational_skipped,
    }


def status_class(code) -> str:
    """Group an HTTP status code into a readable class label for charts.

    Args:
        code: Integer status code, or None/NA when there was no response.

    Returns:
        ``"2xx Success"``, ``"3xx Redirect"``, ``"4xx Client error"``,
        ``"5xx Server error"``, ``"1xx Info"`` or ``"No response"``.
    """
    if code is None or pd.isna(code):
        return "No response"
    code = int(code)
    if code >= 500:
        return "5xx Server error"
    if code >= 400:
        return "4xx Client error"
    if code >= 300:
        return "3xx Redirect"
    if code >= 200:
        return "2xx Success"
    return "1xx Info"


def apply_quick_filter(df: pd.DataFrame, mode: str) -> pd.DataFrame:
    """Filter the transaction table according to the chosen quick filter.

    Args:
        df: Full transaction table.
        mode: One of the labels in ``QUICK_FILTERS``.

    Returns:
        The filtered table with a fresh 0..n-1 index (needed because the UI maps
        selected row positions back to rows).
    """
    if df.empty or mode == "All transactions":
        return df.reset_index(drop=True)
    status = df["Status"]
    if mode == "HTTP errors (status >= 400)":
        mask = status >= 400  # pd.NA compares as False, so unanswered rows drop out
    elif mode == "Client errors (4xx)":
        mask = (status >= 400) & (status < 500)
    elif mode == "Server errors (5xx)":
        mask = status >= 500
    else:  # "No response captured"
        mask = status.isna()
    return df[mask.fillna(False)].reset_index(drop=True)


QUICK_FILTERS = [
    "All transactions",
    "HTTP errors (status >= 400)",
    "Client errors (4xx)",
    "Server errors (5xx)",
    "No response captured",
]


# ---------------------------------------------------------------------------
# UI sections
# ---------------------------------------------------------------------------
def render_overview(overview: dict) -> None:
    """Show Q23-26: totals, time range, top IPs, top protocols and charts.

    Args:
        overview: ``asdict(CaptureOverview)`` from :func:`analyze_capture`.
    """
    c1, c2, c3, c4 = st.columns(4)
    c1.metric("Total packets", f'{overview["total_packets"]:,}')
    c2.metric("Duration", format_duration(overview["duration_s"]))
    c3.metric("Start (UTC)", format_ts(overview["start_ts"], with_tz=False))
    c4.metric("End (UTC)", format_ts(overview["end_ts"], with_tz=False))

    left, right = st.columns(2)
    with left:
        st.subheader("Top IP addresses")
        endpoints = combine_endpoint_counts(overview["src_counts"], overview["dst_counts"])
        st.caption("Packets sent + received per address (like Wireshark > Statistics > Endpoints).")
        st.dataframe(top_n_table(endpoints, 10, "IP Address"), hide_index=True)
        src_tab, dst_tab = st.tabs(["Top sources", "Top destinations"])
        src_tab.dataframe(top_n_table(overview["src_counts"], 5, "Source IP"), hide_index=True)
        dst_tab.dataframe(top_n_table(overview["dst_counts"], 5, "Destination IP"), hide_index=True)
    with right:
        st.subheader("Top protocols")
        proto_df = top_n_table(overview["protocol_counts"], 10, "Protocol")
        st.dataframe(proto_df, hide_index=True)
        fig = px.pie(proto_df, names="Protocol", values="Packets", hole=0.4, title="Protocol distribution")
        st.plotly_chart(fig, **stretch_kwargs(st.plotly_chart))

    # Traffic over time (Q26): packets per bucket.
    bucket = choose_bucket_seconds(overview["duration_s"])
    ts_df = build_traffic_timeseries(overview["timestamps"], bucket)
    fig = px.area(ts_df, x="Time", y="Packets", title=f"Traffic over time ({bucket}-second buckets, UTC)")
    st.plotly_chart(fig, **stretch_kwargs(st.plotly_chart))


def render_transactions(df: pd.DataFrame, transactions: List[dict], result: dict) -> None:
    """Show Q27-29: the transaction table, quick filters and a details view.

    Args:
        df: Full transaction table.
        transactions: Transactions as dicts (for the details panel).
        result: The cached analysis dict (for the orphan/1xx counters).
    """
    if df.empty:
        st.warning(
            "No plain-text HTTP transactions were found. HTTPS (TLS) traffic is encrypted and "
            "cannot be dissected as HTTP. Capture an http:// site (Assignment Part B)."
        )
        return

    notes = []
    if result["orphan_responses"]:
        notes.append(f'{result["orphan_responses"]} response(s) without a request in the capture')
    if result["informational_skipped"]:
        notes.append(f'{result["informational_skipped"]} interim 1xx response(s) skipped')
    if notes:
        st.caption("Note: " + "; ".join(notes) + ".")

    # BONUS quick filter lives right above the table.
    mode = st.radio("Quick filter", QUICK_FILTERS, horizontal=True)
    view = apply_quick_filter(df, mode)
    st.caption(f"{len(view)} of {len(df)} transactions shown. Click a row to see its details.")

    # on_select="rerun" makes row clicks return a selection object.
    event = st.dataframe(
        view,
        hide_index=True,
        on_select="rerun",
        selection_mode="single-row",
        key="tx_table",
        **stretch_kwargs(st.dataframe),
    )
    selected_rows = event.selection.rows
    if not selected_rows:
        return

    # The selection holds the *position* in `view`; the "#" column is the real id.
    tx_id = int(view.iloc[selected_rows[0]]["#"])
    tx = next(t for t in transactions if t["transaction_id"] == tx_id)
    render_transaction_details(tx)


def render_transaction_details(tx: dict) -> None:
    """Show request and response details for one selected transaction.

    Args:
        tx: One transaction dict.
    """
    st.subheader(f'Transaction #{tx["transaction_id"]}: {tx["method"]} {tx["full_url"]}')

    # A ready-made Wireshark filter lets the student verify our numbers.
    frames = [tx["request_frame"]] + ([tx["response_frame"]] if tx["response_frame"] else [])
    frame_filter = " || ".join(f"frame.number == {n}" for n in frames)
    st.code(f"{frame_filter}    # or:  tcp.stream == {tx['tcp_stream']}", language="text")

    req_col, resp_col = st.columns(2)
    with req_col:
        st.markdown(f'**Request** (frame {tx["request_frame"]})')
        st.json(
            {
                "time_utc": format_ts(tx["request_ts"]),
                "from": f'{tx["client_ip"]}:{tx["client_port"]}',
                "to": f'{tx["server_ip"]}:{tx["server_port"]}',
                "method": tx["method"],
                "uri": tx["uri"],
                "host": tx["host"],
                "http_version": tx["http_version"],
                "user_agent": tx["user_agent"],
                "body": tx["request_body"],
            }
        )
    with resp_col:
        if tx["response_frame"] is None:
            st.markdown("**Response**")
            st.info("No response was captured for this request.")
        else:
            st.markdown(f'**Response** (frame {tx["response_frame"]})')
            st.json(
                {
                    "time_utc": format_ts(tx["response_ts"]),
                    "from": f'{tx["server_ip"]}:{tx["server_port"]}',
                    "to": f'{tx["client_ip"]}:{tx["client_port"]}',
                    "status": f'{tx["status_code"]} {tx["status_phrase"] or ""}'.strip(),
                    "response_time_ms": tx["response_time_ms"],
                    "content_type": tx["content_type"],
                    "content_length": tx["content_length"],
                    "server": tx["server_header"],
                    "body": tx["response_body"],
                }
            )
    with st.expander("All raw Wireshark HTTP fields (request / response)"):
        st.json({"request": tx["request_fields"], "response": tx["response_fields"]})


def render_bonus(df: pd.DataFrame) -> None:
    """BONUS: response-time scatter plot and status-code breakdown.

    Args:
        df: Full transaction table.
    """
    if df.empty:
        st.info("No HTTP transactions to plot.")
        return
    plot_df = df.copy()
    plot_df["Status Class"] = plot_df["Status"].apply(status_class)

    counts = plot_df["Status Class"].value_counts().reset_index()
    counts.columns = ["Status Class", "Transactions"]
    st.plotly_chart(
        px.bar(counts, x="Status Class", y="Transactions", color="Status Class", title="Transactions by status class"),
        **stretch_kwargs(st.plotly_chart),
    )

    answered = plot_df.dropna(subset=["Response Time (ms)"]).copy()
    if answered.empty:
        st.info("No answered transactions, so there are no response times to plot.")
        return
    # Convert the display string back to datetime for a proper time axis.
    answered["Request Time"] = pd.to_datetime(answered["Request Time"])
    fig = px.scatter(
        answered,
        x="Request Time",
        y="Response Time (ms)",
        color="Status Class",
        hover_data=["Method", "Host", "URI", "Request Frame", "Response Frame"],
        title="Response time per transaction",
    )
    st.plotly_chart(fig, **stretch_kwargs(st.plotly_chart))
    st.markdown("**Five slowest responses**")
    st.dataframe(
        answered.nlargest(5, "Response Time (ms)")[
            ["#", "Method", "Host", "URI", "Status", "Response Time (ms)", "Request Frame", "Response Frame"]
        ],
        hide_index=True,
    )


def render_chat(overview: dict, transactions: List[dict], file_key: str, model: str, include_bodies: bool) -> None:
    """Show the AI chat (Q30-34) grounded in the parsed capture and HTTP data.

    Args:
        overview: Capture overview dict.
        transactions: All matched transactions (may be empty).
        file_key: Hash of the uploaded file; the chat resets when it changes.
        model: Gemini model name from the sidebar.
        include_bodies: Whether request bodies may be sent to the LLM.
    """
    client = ai_chat.load_gemini_client()
    if client is None:
        st.error("No API key found. Copy `.env.example` to `.env`, set `GEMINI_API_KEY` (free at aistudio.google.com/apikey), then restart the app.")
        return
    if not transactions:
        st.info(
            "No plain-text HTTP transactions were found in this capture. "
            "You can still ask about the capture overview (packet counts, duration, protocols, and IP addresses)."
        )

    # Build the system prompt: structured data is injected here, NOT the PCAP.
    context_json = ai_chat.build_llm_context(overview, transactions, include_bodies=include_bodies)
    system_prompt = ai_chat.build_system_prompt(context_json)

    # Start a fresh conversation whenever a different capture is loaded.
    if st.session_state.get("chat_file_key") != file_key:
        st.session_state["chat_file_key"] = file_key
        st.session_state["messages"] = []

    with st.expander("Show the system prompt sent to the model (for your documentation, Q34)"):
        st.code(system_prompt, language="text")

    if transactions:
        st.caption(
            "Example questions: Which request failed? How many requests went to each host? "
            "What was the slowest response and in which frames?"
        )
        chat_placeholder = "Ask about the capture or HTTP traffic..."
    else:
        st.caption(
            "Example questions: What protocols make up most of this capture? "
            "Which IP addresses exchanged the most packets? How long did the capture last?"
        )
        chat_placeholder = "Ask about the capture overview (packets, protocols, IPs, timing)..."

    for msg in st.session_state["messages"]:
        with st.chat_message(msg["role"]):
            st.markdown(msg["content"])

    question = st.chat_input(chat_placeholder)
    if question:
        st.session_state["messages"].append({"role": "user", "content": question})
        with st.chat_message("user"):
            st.markdown(question)
        with st.chat_message("assistant"):
            with st.spinner("Thinking..."):
                try:
                    answer = ai_chat.ask_llm(client, model, system_prompt, st.session_state["messages"])
                except Exception as exc:  # network / invalid key / free-tier rate limit (HTTP 429)
                    answer = f"LLM request failed: {exc}"
            st.markdown(answer)
        st.session_state["messages"].append({"role": "assistant", "content": answer})


# ---------------------------------------------------------------------------
# Dashboard V2: Flow & Feature Analysis (Tasks 11-13)
# ---------------------------------------------------------------------------
# Validated categorical slots 1-2 (blue / orange) plus a neutral gray for padding.
DIR_COLORS = {"Client -> Server": "#257de0", "Server -> Client": "#f47230", "padding": "#c8c8c8"}

FEATURE_GUIDE_MD = """
| Feature | What it measures | Why it helps ML traffic classification |
|---|---|---|
| **Direction changes** | How many times consecutive packets flip between `+1` (C->S) and `-1` (S->C). | Request/response protocols (EX2 calc menu, RPC) flip constantly; bulk downloads/uploads flip rarely. Separates *interactive* from *bulk* flows. |
| **Average burst length** | Mean number of consecutive packets sent in one direction before the other side answers (`packets / bursts`). | ~1-2 means ping-pong dialogue; large values mean streaming. Robust to flow length, unlike raw counts. |
| **Byte asymmetry** (`bytes_S2C / bytes_C2S`) | How much bigger the server's side of the conversation is than the client's (frame bytes; payload-only ratio shown too). | Compact queries with expanded responses give ratios > 1; uploads give < 1. EX2 responses carry `meta`, so they are slightly larger than requests. |
| **IAT mean / variance / std / min / max** | Statistics of gaps between consecutive packets of the flow (first-packet placeholder excluded). | Human-paced input (the `client.py` menu) produces seconds-long gaps and a huge variance; automated/cached traffic is sub-millisecond and regular. |
| **Turnaround min / mean / max** | Time from a client data packet to the next server data packet, per request. | Measures server-side processing. A **proxy cache hit answers in < 1 ms**, a forwarded (uncached) request is slower because the proxy waits for the upstream server. |
| **TCP RST / SYN / FIN counts** | Transport-level connection events. | An RST in reply to a SYN means *connection refused* (upstream down, scenario 3). Healthy flows end with FIN/FIN. |
| **App request / response count** | Number of `\\n`-delimited JSON messages per direction (EX2 NDJSON, plaintext on 5554/5555). | Number of logical operations, independent of TCP segmentation. |
| **Cache hit ratio** | Share of responses whose `meta.from_cache == true`. | Directly separates *cached* vs *uncached* workloads; pairs with low turnaround. |
| **Proxy vs server split** | Count of responses by `meta.served_by` (`proxy` / `server`). | Identifies *where* answers come from: proxy-cached vs end-to-end. |
| **Repeated identical requests** | Requests whose canonical JSON was already sent earlier in the same flow. | Repeats are what makes caching effective; a high repeat count predicts a high hit ratio. |
| **App error count** | Responses with `"ok": false` / an `error` field (e.g. `Upstream server unavailable`). | Together with RST, flags *degraded upstream* flows (scenario 3) vs healthy ones. |

When the payload is TLS, binary or absent, the application features show
`N/A (Encrypted or non-JSON traffic)`. Transport features are still computed, so the
same feature vector can classify encrypted traffic, only with fewer dimensions.
"""


@st.cache_data(show_spinner=False)
def analyze_capture_flows(file_bytes: bytes, suffix: str, tshark_path: str) -> List[dict]:
    """Parse the capture into flows + features ONCE and cache the result (V2).

    Returns:
        ``[{"summary": ..., "features": ...}, ...]`` from :func:`core.flow_features.analyze_flows`.
    """
    path = save_upload_to_temp(file_bytes, suffix)
    try:
        return ff.analyze_flows(path, tshark_path or None)
    finally:
        os.remove(path)


def default_flow_index(flows: List[dict]) -> int:
    """Pre-select the most interesting flow: the first with decodable app data, else the largest."""
    for i, flow in enumerate(flows):
        if flow["features"]["app"]["available"]:
            return i
    return max(range(len(flows)), key=lambda i: flows[i]["summary"]["packet_count"])


def render_v2(file_bytes: bytes, suffix: str, tshark_path: str, file_key: str, model: str) -> None:
    """V2 entry point: flow selector shared by all V2 tabs."""
    try:
        with st.spinner("Extracting flows and features with PyShark (this launches tshark)..."):
            flows = analyze_capture_flows(file_bytes, suffix, tshark_path)
    except Exception as exc:
        st.error(f"Could not parse the capture: {exc}")
        st.info(TSHARK_HELP)
        st.stop()
    if not flows:
        st.warning("No TCP or UDP flows were found in this capture.")
        return

    st.caption(
        f"{len(flows)} bidirectional flows found. A flow is the 5-tuple "
        "(src_ip, src_port, dst_ip, dst_port, protocol), normalised so both directions map to one flow."
    )
    only_app = st.toggle("Only show flows with decodable application data (EX2 NDJSON)", value=False)
    choices = [i for i, f in enumerate(flows) if f["features"]["app"]["available"] or not only_app]
    if not choices:
        st.info("No flow has decodable application data; showing all flows.")
        choices = list(range(len(flows)))
    default = default_flow_index(flows)
    labels = [flows[i]["summary"]["label"] for i in choices]  # unique: each starts with "#<flow_id>"
    chosen = st.selectbox(
        "Select a flow",
        labels,
        index=choices.index(default) if default in choices else 0,
        key=f"v2_flow_{file_key}_{only_app}",
    )
    selected = flows[choices[labels.index(chosen)]]

    t11, t12, t13, t_ai, t_all = st.tabs(
        [
            "Task 11: Flow & endpoints",
            "Task 12: Basic features",
            "Task 13: Custom features",
            "AI assistant (V2)",
            "All flows & export",
        ]
    )
    with t11:
        render_flow_summary(selected["summary"])
    with t12:
        render_basic_features(selected)
    with t13:
        render_custom_features(selected, flows)
    with t_ai:
        render_v2_chat(selected, flows, file_key, model)
    with t_all:
        render_all_flows(flows)


def render_flow_summary(s: dict) -> None:
    """Task 11: summary card of the selected flow and the client/server rule."""
    c1, c2, c3 = st.columns(3)
    c1.metric("Client (IP:port)", f'{s["client_ip"]}:{s["client_port"]}')
    c2.metric("Server (IP:port)", f'{s["server_ip"]}:{s["server_port"]}')
    c3.metric("Protocol", s["protocol"])
    c4, c5, c6 = st.columns(3)
    c4.metric("Start (UTC)", format_ts(s["start_ts"], with_tz=False))
    c5.metric("End (UTC)", format_ts(s["end_ts"], with_tz=False))
    c6.metric("Total packets", s["packet_count"])

    st.success(f'**Client/Server rule applied:** {s["role_rule_text"]}')
    with st.expander("How client and server are identified (priority order)"):
        st.markdown(
            "\n".join(
                f"{n}. {'**' if key == s['role_rule'] else ''}{text}{'** <- used here' if key == s['role_rule'] else ''}"
                for n, (key, text) in enumerate(ff.ROLE_RULES.items(), start=1)
            )
        )
        st.caption(
            "Known service ports: " + ", ".join(str(p) for p in sorted(ff.KNOWN_SERVICE_PORTS))
            + ". 5554 = EX2 proxy, 5555 = EX2 server."
        )

    proto = s["protocol"].lower()
    addr = "ipv6.addr" if ":" in s["client_ip"] else "ip.addr"
    st.markdown("**Verify in Wireshark** (display filter for this flow):")
    st.code(
        f'{addr} == {s["client_ip"]} && {addr} == {s["server_ip"]} && '
        f'{proto}.port == {s["client_port"]} && {proto}.port == {s["server_port"]}'
        f'    # frames {s["first_frame"]}..{s["last_frame"]}',
        language="text",
    )


def _direction_bar(df: pd.DataFrame, y: str, title: str, y_title: str, log_y: bool = False) -> go.Figure:
    """Bar chart over the 30 slots, one trace per direction label (legend = identity)."""
    fig = go.Figure()
    for label, color in DIR_COLORS.items():
        part = df[df["Direction label"] == label]
        if part.empty:
            continue
        fig.add_bar(
            x=part["Slot"],
            y=part[y],
            name=label,
            marker_color=color,
            customdata=part[["Frame", "Size (bytes)", "IAT (ms)"]].astype(str).values,
            hovertemplate="Slot %{x}<br>Frame %{customdata[0]}<br>Size %{customdata[1]} B"
            "<br>IAT %{customdata[2]} ms<extra>" + label + "</extra>",
        )
    n_real = int((~df["Padded"]).sum())
    if n_real < ff.SEQ_LEN:
        fig.add_vrect(
            x0=n_real + 0.5, x1=ff.SEQ_LEN + 0.5, fillcolor="#c8c8c8", opacity=0.18, line_width=0,
            annotation_text=f"zero padding (slots {n_real + 1}-{ff.SEQ_LEN})", annotation_position="top left",
        )
    fig.update_layout(
        title=title, xaxis_title="Packet slot (1-30)", yaxis_title=y_title, bargap=0.15,
        legend_title_text="Direction", xaxis=dict(range=[0.5, ff.SEQ_LEN + 0.5], dtick=1),
    )
    if log_y:
        fig.update_yaxes(type="log")
    return fig


def render_basic_features(selected: dict) -> None:
    """Task 12: 30-packet sequences and flow-level totals."""
    seq, tot = selected["features"]["sequence"], selected["features"]["totals"]
    n_real, n_pad = seq["n_real_packets"], seq["n_padded_slots"]
    total = selected["summary"]["packet_count"]

    if n_pad:
        st.info(
            f"This flow has **N = {n_real} packets (< 30)**. Slots {n_real + 1}-30 are **zero padding**: "
            "size = 0, direction = 0, IAT = 0.0, so every flow yields fixed-length vectors of 30. "
            "Use `n_real_packets` to tell real zeros from padding."
        )
    else:
        st.caption(f"The flow has {total} packets; the sequences use the first 30 (no padding).")

    st.subheader("Flow-level totals")
    m = st.columns(6)
    m[0].metric("Packets C->S", tot["packets_c2s"])
    m[1].metric("Packets S->C", tot["packets_s2c"])
    m[2].metric("Bytes C->S", f'{tot["bytes_c2s"]:,}')
    m[3].metric("Bytes S->C", f'{tot["bytes_s2c"]:,}')
    m[4].metric("Duration (s)", f'{tot["duration_s"]:.6f}')
    m[5].metric("Duration (ms)", f'{tot["duration_ms"]:,.3f}')
    st.caption(
        "Bytes = frame.len (Wireshark 'Length', includes link header; matches Statistics > Conversations). "
        f'Payload-only: C->S {tot["payload_bytes_c2s"]:,} B, S->C {tot["payload_bytes_s2c"]:,} B.'
    )
    left, right = st.columns(2)
    dirs = ["Client -> Server", "Server -> Client"]
    colors = [DIR_COLORS[d] for d in dirs]
    left.plotly_chart(
        go.Figure(go.Bar(x=dirs, y=[tot["packets_c2s"], tot["packets_s2c"]], marker_color=colors))
        .update_layout(title="Packets per direction", yaxis_title="Packets"),
        **stretch_kwargs(st.plotly_chart),
    )
    right.plotly_chart(
        go.Figure(go.Bar(x=dirs, y=[tot["bytes_c2s"], tot["bytes_s2c"]], marker_color=colors))
        .update_layout(title="Bytes per direction", yaxis_title="Bytes"),
        **stretch_kwargs(st.plotly_chart),
    )

    st.subheader("First 30 packets")
    df = ff.sequence_dataframe(selected["features"])
    st.plotly_chart(_direction_bar(df, "Size (bytes)", "Packet size per slot", "Bytes"), **stretch_kwargs(st.plotly_chart))
    st.plotly_chart(
        _direction_bar(df, "Direction", "Packet direction per slot (+1 = C->S, -1 = S->C, 0 = padding)", "Direction")
        .update_yaxes(range=[-1.3, 1.3], tickvals=[-1, 0, 1]),
        **stretch_kwargs(st.plotly_chart),
    )
    log_iat = st.checkbox("Log scale for IAT (gaps span microseconds to minutes)", value=True)
    st.plotly_chart(
        _direction_bar(df, "IAT (ms)", "Inter-arrival time per slot (slot 1 and padding = 0.0)", "IAT (ms)", log_y=log_iat),
        **stretch_kwargs(st.plotly_chart),
    )

    st.markdown("**Feature vectors (length 30)**")
    st.code(
        f'sizes      = {seq["sizes"]}\n'
        f'directions = {seq["directions"]}\n'
        f'iat_ms     = {seq["iat_ms"]}\n'
        f"n_real_packets = {n_real}, n_padded_slots = {n_pad}",
        language="python",
    )
    st.dataframe(df, hide_index=True, **stretch_kwargs(st.dataframe))


def render_custom_features(selected: dict, flows: List[dict]) -> None:
    """Task 13: transport + EX2 application-layer engineered features."""
    custom, app = selected["features"]["custom"], selected["features"]["app"]

    def fmt(v, suffix=""):
        return "N/A" if v is None else f"{v:,.4g}{suffix}" if isinstance(v, float) else f"{v}{suffix}"

    st.subheader("Transport-level behaviour")
    r1 = st.columns(4)
    r1[0].metric("Direction changes", custom["direction_changes"])
    r1[1].metric("Avg burst length", fmt(custom["avg_burst_length"], " pkts"))
    r1[2].metric("Byte asymmetry S2C/C2S", fmt(custom["byte_asymmetry_s2c_over_c2s"]))
    r1[3].metric("Payload asymmetry S2C/C2S", fmt(custom["payload_asymmetry_s2c_over_c2s"]))
    r2 = st.columns(5)
    r2[0].metric("IAT mean", fmt(custom["iat_mean_ms"], " ms"))
    r2[1].metric("IAT std dev", fmt(custom["iat_std_ms"], " ms"))
    r2[2].metric("IAT variance", fmt(custom["iat_var_ms2"], " ms²"))
    r2[3].metric("IAT min", fmt(custom["iat_min_ms"], " ms"))
    r2[4].metric("IAT max", fmt(custom["iat_max_ms"], " ms"))
    r3 = st.columns(5)
    r3[0].metric("Turnaround min", fmt(custom["turnaround_min_ms"], " ms"))
    r3[1].metric("Turnaround mean", fmt(custom["turnaround_mean_ms"], " ms"))
    r3[2].metric("Turnaround max", fmt(custom["turnaround_max_ms"], " ms"))
    r3[3].metric("TCP RST", custom["tcp_rst_count"])
    r3[4].metric("TCP SYN / FIN", f'{custom["tcp_syn_count"]} / {custom["tcp_fin_count"]}')

    st.subheader("Application layer (EX2 NDJSON)")
    if not app["available"]:
        st.warning(f'{ff.APP_NA}. Reason: {app["unavailable_reason"]}.')
    else:
        a = st.columns(4)
        a[0].metric("App requests", app["app_request_count"])
        a[1].metric("App responses", app["app_response_count"])
        a[2].metric("Cache hit ratio", "N/A" if app["cache_hit_ratio"] is None else f'{app["cache_hit_ratio"]:.0%}')
        a[3].metric("Repeated identical requests", app["repeated_identical_requests"])
        b = st.columns(4)
        b[0].metric("Served by proxy", app["served_by_proxy"])
        b[1].metric("Served by server", app["served_by_server"])
        b[2].metric("App errors (ok=false)", app["app_error_count"])
        b[3].metric("TCP RST", custom["tcp_rst_count"])
        if app["app_error_messages"]:
            st.error("Error messages: " + "; ".join(app["app_error_messages"]))

    with st.expander("Feature Guide & Classification Rationale", expanded=False):
        st.markdown(FEATURE_GUIDE_MD)

    st.subheader("Compare this flow with the others")
    numeric = [k for k, v in custom.items() if isinstance(v, (int, float)) or v is None]
    feature = st.selectbox("Feature", numeric, index=numeric.index("turnaround_mean_ms"))
    comp = pd.DataFrame(
        {
            "Flow": [f'#{f["summary"]["flow_id"]} :{f["summary"]["server_port"]}' for f in flows],
            feature: [f["features"]["custom"][feature] for f in flows],
            "Selected": [
                "Selected flow" if f["summary"]["flow_id"] == selected["summary"]["flow_id"] else "Other flows"
                for f in flows
            ],
        }
    ).dropna()
    if comp.empty:
        st.info("No flow has a value for this feature.")
        return
    fig = px.bar(
        comp, x="Flow", y=feature, color="Selected",
        color_discrete_map={"Selected flow": "#257de0", "Other flows": "#c8c8c8"},
        title=f"{feature} per flow (flows without a value are omitted)",
    )
    st.plotly_chart(fig, **stretch_kwargs(st.plotly_chart))


def render_all_flows(flows: List[dict]) -> None:
    """Every flow's feature vector as one ML-ready table, with CSV/JSON download."""
    rows = [ff.flatten_features(f["summary"], f["features"]) for f in flows]
    table = pd.DataFrame(rows)
    st.caption(
        "One row per flow: identifiers, Task 12 totals, Task 13 features and the 30-slot vectors "
        "expanded as size_1..30, dir_1..30, iat_ms_1..30 (ready for a classifier)."
    )
    st.dataframe(table, hide_index=True, **stretch_kwargs(st.dataframe))
    c1, c2 = st.columns(2)
    c1.download_button("Download features (CSV)", table.to_csv(index=False), "flow_features.csv", "text/csv")
    c2.download_button(
        "Download features (JSON)",
        json.dumps(flows, default=str, indent=2),
        "flow_features.json",
        "application/json",
    )


def render_v2_chat(selected: dict, flows: List[dict], file_key: str, model: str) -> None:
    """Gemini Q&A grounded in the selected flow and its feature vector (V2)."""
    client = ai_chat.load_gemini_client()
    if client is None:
        st.error("No API key found. Set `GEMINI_API_KEY` in `.env` (free at aistudio.google.com/apikey), then restart the app.")
        return
    system_prompt = ai_chat.build_v2_system_prompt(ai_chat.build_v2_context(selected, flows))

    # Separate history from the V1 chat; reset when the capture or selected flow changes.
    chat_key = f'{file_key}:{selected["summary"]["flow_id"]}'
    if st.session_state.get("v2_chat_key") != chat_key:
        st.session_state["v2_chat_key"] = chat_key
        st.session_state["v2_messages"] = []

    st.caption(
        f'Asking about flow {selected["summary"]["label"]}. Example questions: Is this flow interactive or automated? '
        "Which response came from the proxy cache and how fast was it? Why are slots 13-30 zero? "
        "Does this flow show signs of a degraded upstream?"
    )
    with st.expander("Show the V2 system prompt sent to the model"):
        st.code(system_prompt, language="text")

    for msg in st.session_state["v2_messages"]:
        with st.chat_message(msg["role"]):
            st.markdown(msg["content"])

    question = st.chat_input("Ask about the selected flow and its features...")
    if question:
        st.session_state["v2_messages"].append({"role": "user", "content": question})
        with st.chat_message("user"):
            st.markdown(question)
        with st.chat_message("assistant"):
            with st.spinner("Thinking..."):
                try:
                    answer = ai_chat.ask_llm(client, model, system_prompt, st.session_state["v2_messages"])
                except Exception as exc:  # network / invalid key / free-tier rate limit (HTTP 429)
                    answer = f"LLM request failed: {exc}"
            st.markdown(answer)
        st.session_state["v2_messages"].append({"role": "assistant", "content": answer})


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------
MODE_V1 = "V1: Capture & HTTP Analysis"
MODE_V2 = "V2: Flow & Feature Analysis"


def main() -> None:
    """Assemble the sidebar, then show the V1 tabs or the V2 flow views."""
    with st.sidebar:
        st.header("Dashboard mode")
        mode = st.radio(
            "Dashboard mode",
            [MODE_V1, MODE_V2],
            label_visibility="collapsed",
            help="V1 = original overview / HTTP / AI / bonus tabs. "
            "V2 = 5-tuple flows, client/server roles and ML feature extraction.",
        )
        st.header("Capture")
        uploaded = st.file_uploader("Upload a .pcap or .pcapng file", type=["pcap", "pcapng"])
        tshark_path = st.text_input(
            "tshark path (optional)",
            value=os.getenv("TSHARK_PATH", ""),
            help="Leave empty if tshark is on your PATH. macOS example: /Applications/Wireshark.app/Contents/MacOS/tshark",
        )
        st.header("AI assistant")
        model = st.text_input("Gemini model", value=ai_chat.get_default_model())
        include_bodies = st.checkbox(
            "Send request bodies to the LLM",
            value=True,
            help="Form data may contain personal data. Untick to keep bodies out of the prompt.",
        )

    st.title("PCAP / HTTP Analysis Dashboard" if mode == MODE_V1 else "Dashboard V2: Flow & Feature Analysis")

    if uploaded is None:
        st.info("Upload a capture in the sidebar to begin.")
        st.stop()

    file_bytes = uploaded.getvalue()
    file_key = hashlib.md5(file_bytes).hexdigest()
    suffix = os.path.splitext(uploaded.name)[1] or ".pcapng"

    if mode == MODE_V2:
        render_v2(file_bytes, suffix, tshark_path.strip(), file_key, model)
        install_dataframe_scroll_fix()
        return

    try:
        with st.spinner("Parsing capture with PyShark (this launches tshark)..."):
            result = analyze_capture(file_bytes, suffix, tshark_path.strip())
    except Exception as exc:
        st.error(f"Could not parse the capture: {exc}")
        st.info(TSHARK_HELP)
        st.stop()

    overview: dict = result["overview"]
    transactions: List[dict] = result["transactions"]
    df = transactions_to_dataframe(transactions)

    tab_overview, tab_http, tab_chat, tab_bonus = st.tabs(
        ["Overview", "HTTP transactions", "AI assistant", "Bonus: errors and response times"]
    )
    with tab_overview:
        render_overview(overview)
    with tab_http:
        render_transactions(df, transactions, result)
    with tab_chat:
        render_chat(overview, transactions, file_key, model, include_bodies)
    with tab_bonus:
        render_bonus(df)

    install_dataframe_scroll_fix()


main()
