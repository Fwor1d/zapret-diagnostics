"""Passive statistics for Finnish Discord UDP endpoints; no packet payloads are saved."""

import argparse
import ctypes
import datetime as dt
import json
import socket
import struct
import threading
import time
from pathlib import Path


def timestamp():
    return dt.datetime.now().astimezone().isoformat(timespec="milliseconds")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--run-dir", type=Path, required=True)
    parser.add_argument("--bin-dir", type=Path, required=True)
    parser.add_argument("--hours", type=float, default=12)
    parser.add_argument("--stage", choices=("normal", "before"), default="normal")
    args = parser.parse_args()
    status = args.run_dir / ("discord-flow-before-status.log" if args.stage == "before" else "discord-flow-status.log")
    output = args.run_dir / ("discord-flows-before.jsonl" if args.stage == "before" else "discord-flows.jsonl")
    monitor = args.run_dir.parent / "current.json"

    def write_status(message):
        with status.open("a", encoding="utf-8") as file:
            file.write(f"{timestamp()} {message}\n")

    dll = ctypes.WinDLL(str(args.bin_dir / "WinDivert.dll"), use_last_error=True)
    dll.WinDivertOpen.argtypes = [ctypes.c_char_p, ctypes.c_int, ctypes.c_int16, ctypes.c_uint64]
    dll.WinDivertOpen.restype = ctypes.c_void_p
    dll.WinDivertRecv.argtypes = [ctypes.c_void_p, ctypes.c_void_p, ctypes.c_uint32,
                                 ctypes.POINTER(ctypes.c_uint32), ctypes.c_void_p]
    dll.WinDivertRecv.restype = ctypes.c_int
    dll.WinDivertClose.argtypes = [ctypes.c_void_p]
    dll.WinDivertClose.restype = ctypes.c_int

    packet_filter = (
        "ip and udp and "
        "((ip.SrcAddr >= 35.217.0.0 and ip.SrcAddr <= 35.217.255.255 "
        "and udp.SrcPort >= 50000 and udp.SrcPort <= 50100) or "
        "(ip.DstAddr >= 35.217.0.0 and ip.DstAddr <= 35.217.255.255 "
        "and udp.DstPort >= 50000 and udp.DstPort <= 50100))"
    )
    # SNIFF | RECV_ONLY | NO_INSTALL: copy packets, never inject or install a driver.
    priority = 1000 if args.stage == "before" else -1000
    handle = dll.WinDivertOpen(packet_filter.encode("ascii"), 0, priority, 0x0015)
    if handle is None or handle == ctypes.c_void_p(-1).value:
        write_status(f"WinDivertOpen error: {ctypes.get_last_error()}")
        return

    lock = threading.Lock()
    flows = {}
    stopped = threading.Event()

    def receive():
        packet = ctypes.create_string_buffer(65535)
        address = ctypes.create_string_buffer(128)
        size = ctypes.c_uint32()
        while not stopped.is_set():
            if not dll.WinDivertRecv(handle, packet, len(packet), ctypes.byref(size), address):
                if not stopped.is_set():
                    write_status(f"WinDivertRecv error: {ctypes.get_last_error()}")
                    stopped.set()
                return
            header = ctypes.string_at(packet, min(size.value, 80))
            if len(header) < 28 or header[0] >> 4 != 4 or header[9] != 17:
                continue
            udp_offset = (header[0] & 15) * 4
            if len(header) < udp_offset + 8 or struct.unpack_from("!H", header, 6)[0] & 0x1FFF:
                continue
            src = socket.inet_ntoa(header[12:16])
            dst = socket.inet_ntoa(header[16:20])
            src_port, dst_port = struct.unpack_from("!HH", header, udp_offset)
            if dst.startswith("35.217.") and 50000 <= dst_port <= 50100:
                key = (src, src_port, dst, dst_port)
                direction = "out"
            elif src.startswith("35.217.") and 50000 <= src_port <= 50100:
                key = (dst, dst_port, src, src_port)
                direction = "in"
            else:
                continue
            udp_length = struct.unpack_from("!H", header, udp_offset + 4)[0]
            payload_offset = udp_offset + 8
            payload_header = header[payload_offset:payload_offset + 8]
            packet_type = "other"
            if len(payload_header) >= 8:
                if udp_length == 82 and payload_header[:4] in (b"\x00\x01\x00\x46", b"\x00\x02\x00\x46"):
                    packet_type = "discovery"
                elif payload_header[4:8] == b"\x21\x12\xa4\x42":
                    packet_type = "stun"
                elif payload_header[0] & 0xC0 == 0x80:
                    packet_type = "rtp_or_rtcp"
            now = time.monotonic()
            with lock:
                flow = flows.setdefault(key, {"last": now, "in_last": None, "out_last": None,
                                              "in_packets": 0, "out_packets": 0,
                                              "in_bytes": 0, "out_bytes": 0,
                                              "in_max_gap_ms": 0, "out_max_gap_ms": 0,
                                              "in_types": {}, "out_types": {},
                                              "in_ttl": set(), "out_ttl": set()})
                previous = flow[f"{direction}_last"]
                if previous is not None:
                    flow[f"{direction}_max_gap_ms"] = max(flow[f"{direction}_max_gap_ms"],
                                                           round((now - previous) * 1000, 1))
                flow[f"{direction}_last"] = now
                flow[f"{direction}_packets"] += 1
                flow[f"{direction}_bytes"] += size.value
                types = flow[f"{direction}_types"]
                types[packet_type] = types.get(packet_type, 0) + 1
                flow[f"{direction}_ttl"].add(header[8])
                flow["last"] = now

    write_status(f"running: passive receive-only UDP metadata, 1-second intervals, stage={args.stage}")
    worker = threading.Thread(target=receive, daemon=True)
    worker.start()
    deadline = time.monotonic() + args.hours * 3600
    try:
        with output.open("a", encoding="utf-8", buffering=1) as file:
            while not stopped.wait(1) and time.monotonic() < deadline:
                if (args.run_dir / "stop.flag").exists():
                    break
                try:
                    monitor_state = json.loads(monitor.read_text(encoding="utf-8-sig"))
                    if monitor_state.get("state") == "stopped" or Path(monitor_state["run"]) != args.run_dir:
                        break
                except (OSError, ValueError, KeyError):
                    pass
                now = time.monotonic()
                records = []
                with lock:
                    for key, flow in list(flows.items()):
                        if now - flow["last"] > 120:
                            del flows[key]
                            continue
                        record = {"local_ip": key[0], "local_port": key[1],
                                  "remote_ip": key[2], "remote_port": key[3]}
                        for direction in ("in", "out"):
                            for metric in ("packets", "bytes", "max_gap_ms"):
                                field = f"{direction}_{metric}"
                                record[field] = flow[field]
                                flow[field] = 0
                            last_packet = flow[f"{direction}_last"]
                            record[f"{direction}_idle_ms"] = round((now - last_packet) * 1000) if last_packet else None
                            record[f"{direction}_types"] = flow[f"{direction}_types"]
                            record[f"{direction}_ttl"] = sorted(flow[f"{direction}_ttl"])
                            flow[f"{direction}_types"] = {}
                            flow[f"{direction}_ttl"] = set()
                        records.append(record)
                file.write(json.dumps({"time": timestamp(), "flows": records}, separators=(",", ":")) + "\n")
    finally:
        stopped.set()
        dll.WinDivertClose(handle)
        write_status("stopped")


if __name__ == "__main__":
    main()
