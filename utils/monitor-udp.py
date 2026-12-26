"""Passive statistics for configured IPv4 UDP endpoints; no packet payloads are saved."""

import argparse
import ctypes
import datetime as dt
import ipaddress
import json
import socket
import struct
import threading
import time
from pathlib import Path


def timestamp():
    return dt.datetime.now().astimezone().isoformat(timespec="milliseconds")


def build_filters(config_path):
    config = json.loads(config_path.read_text(encoding="utf-8-sig"))
    filters = []
    for entry in config["udp_filters"]:
        name = entry["name"]
        network = ipaddress.IPv4Network(entry["network"], strict=False)
        ranges = []
        for item in entry["ports"]:
            values = str(item).split("-", 1)
            first, last = int(values[0]), int(values[-1])
            if not 1 <= first <= last <= 65535:
                raise ValueError(f"Invalid port or range: {item}")
            ranges.append((first, last))
        if not name or not ranges:
            raise ValueError("Every UDP filter requires a name and at least one port")
        filters.append((name, network, ranges))

    conditions = []
    for _, network, ranges in filters:
        for side in ("Src", "Dst"):
            port_conditions = " or ".join(
                f"(udp.{side}Port >= {first} and udp.{side}Port <= {last})"
                for first, last in ranges
            )
            conditions.append(
                f"(ip.{side}Addr >= {network.network_address} and "
                f"ip.{side}Addr <= {network.broadcast_address} and ({port_conditions}))"
            )
    return filters, ("ip and udp and (" + " or ".join(conditions) + ")") if conditions else None


def matching_filters(filters, address, port):
    ip = ipaddress.IPv4Address(address)
    return [name for name, network, ranges in filters if ip in network
            and any(first <= port <= last for first, last in ranges)]


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--run-dir", type=Path)
    parser.add_argument("--bin-dir", type=Path)
    parser.add_argument("--config", type=Path, default=Path(__file__).with_name("monitor-config.json"))
    parser.add_argument("--validate-config", action="store_true")
    parser.add_argument("--hours", type=float, default=12)
    parser.add_argument("--stage", choices=("after", "before"), default="after")
    args = parser.parse_args()
    filters, packet_filter = build_filters(args.config)
    if args.validate_config:
        if packet_filter and args.bin_dir:
            dll = ctypes.WinDLL(str(args.bin_dir / "WinDivert.dll"), use_last_error=True)
            compile_filter = dll.WinDivertHelperCompileFilter
            compile_filter.argtypes = [ctypes.c_char_p, ctypes.c_int, ctypes.c_char_p, ctypes.c_uint32,
                                       ctypes.POINTER(ctypes.c_char_p), ctypes.POINTER(ctypes.c_uint32)]
            compile_filter.restype = ctypes.c_int
            error = ctypes.c_char_p()
            position = ctypes.c_uint32()
            if not compile_filter(packet_filter.encode("ascii"), 0, None, 0, ctypes.byref(error), ctypes.byref(position)):
                detail = error.value.decode("ascii", "replace") if error.value else "unknown error"
                raise ValueError(f"WinDivert filter error at {position.value}: {detail}")
        print(f"UDP configuration valid: {len(filters)} filter(s)")
        return
    if not args.run_dir or not args.bin_dir:
        parser.error("--run-dir and --bin-dir are required for monitoring")
    status = args.run_dir / f"udp-{args.stage}-status.log"
    output = args.run_dir / f"udp-{args.stage}.jsonl"
    monitor = args.run_dir.parent / "current.json"

    def write_status(message):
        with status.open("a", encoding="utf-8") as file:
            file.write(f"{timestamp()} {message}\n")

    if not packet_filter:
        write_status("UDP disabled: no filters configured")
        return

    dll = ctypes.WinDLL(str(args.bin_dir / "WinDivert.dll"), use_last_error=True)
    dll.WinDivertOpen.argtypes = [ctypes.c_char_p, ctypes.c_int, ctypes.c_int16, ctypes.c_uint64]
    dll.WinDivertOpen.restype = ctypes.c_void_p
    dll.WinDivertRecv.argtypes = [ctypes.c_void_p, ctypes.c_void_p, ctypes.c_uint32,
                                 ctypes.POINTER(ctypes.c_uint32), ctypes.c_void_p]
    dll.WinDivertRecv.restype = ctypes.c_int
    dll.WinDivertClose.argtypes = [ctypes.c_void_p]
    dll.WinDivertClose.restype = ctypes.c_int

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
            destinations = matching_filters(filters, dst, dst_port)
            sources = matching_filters(filters, src, src_port)
            if destinations:
                key = (src, src_port, dst, dst_port)
                direction = "out"
                labels = destinations
            elif sources:
                key = (dst, dst_port, src, src_port)
                direction = "in"
                labels = sources
            else:
                continue
            udp_length = struct.unpack_from("!H", header, udp_offset + 4)[0]
            fragmented = bool(struct.unpack_from("!H", header, 6)[0] & 0x2000)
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
                flow = flows.setdefault(key, {"filters": labels, "last": now, "in_last": None, "out_last": None,
                                              "in_packets": 0, "out_packets": 0,
                                              "in_bytes": 0, "out_bytes": 0,
                                              "in_max_gap_ms": 0, "out_max_gap_ms": 0,
                                              "in_types": {}, "out_types": {},
                                              "in_ttl": set(), "out_ttl": set(),
                                              "in_udp_lengths": {}, "out_udp_lengths": {},
                                              "in_fragmented_packets": 0, "out_fragmented_packets": 0})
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
                lengths = flow[f"{direction}_udp_lengths"]
                length_key = str(max(0, udp_length - 8))
                if length_key not in lengths and len(lengths) >= 32:
                    length_key = "other"
                lengths[length_key] = lengths.get(length_key, 0) + 1
                flow[f"{direction}_fragmented_packets"] += int(fragmented)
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
                        record = {"filters": flow["filters"], "local_ip": key[0], "local_port": key[1],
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
                            record[f"{direction}_udp_lengths"] = flow[f"{direction}_udp_lengths"]
                            record[f"{direction}_fragmented_packets"] = flow[f"{direction}_fragmented_packets"]
                            flow[f"{direction}_types"] = {}
                            flow[f"{direction}_ttl"] = set()
                            flow[f"{direction}_udp_lengths"] = {}
                            flow[f"{direction}_fragmented_packets"] = 0
                        records.append(record)
                file.write(json.dumps({"time": timestamp(), "flows": records}, separators=(",", ":")) + "\n")
    finally:
        stopped.set()
        dll.WinDivertClose(handle)
        write_status("stopped")


if __name__ == "__main__":
    main()
