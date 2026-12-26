"""Bounded, unauthenticated STUN and Discord discovery checks on selected routes."""

import argparse
import datetime as dt
import json
import secrets
import socket
import struct
import time


def parse_target(value):
    host, separator, port = value.rpartition(":")
    if not separator or not host or not port.isdigit() or not 1 <= int(port) <= 65535:
        raise argparse.ArgumentTypeError("Use an IPv4 address or hostname followed by :port")
    return host, int(port)


def parse_stun(data, transaction):
    if len(data) < 20 or data[4:8] != bytes.fromhex("2112a442") or data[8:20] != transaction:
        return "unrecognized_response", None
    message_type = struct.unpack_from("!H", data)[0]
    if message_type != 0x0101:
        return "stun_error" if message_type == 0x0111 else "unrecognized_response", None

    offset = 20
    while offset + 4 <= len(data):
        attribute, length = struct.unpack_from("!HH", data, offset)
        value = data[offset + 4:offset + 4 + length]
        if attribute in (0x0020, 0x0001) and len(value) >= 8 and value[1] == 1:
            address = value[4:8]
            if attribute == 0x0020:
                address = bytes(a ^ b for a, b in zip(address, bytes.fromhex("2112a442")))
            return "stun_success", socket.inet_ntoa(address)
        offset += 4 + (length + 3) // 4 * 4
    return "stun_success", None


def probe(target, protocol, interface, timeout, local_port=0, padding=0, observe=0):
    host, port = target
    record = {"time": dt.datetime.now().astimezone().isoformat(timespec="milliseconds"),
              "target": f"{host}:{port}", "protocol": protocol, "interface": interface, "padding": padding}
    transaction = secrets.token_bytes(12)
    if protocol == "stun":
        request = struct.pack("!HHI", 1, 0, 0x2112A442) + transaction
    else:
        # SSRC 0 is a liveness probe, and may be ignored without a real voice session.
        request = struct.pack("!HHI", 1, 70, 0) + bytes(66 + padding)
    started = time.perf_counter()
    mapped = None
    try:
        ip = socket.getaddrinfo(host, port, socket.AF_INET, socket.SOCK_DGRAM)[0][4][0]
        record["remote_ip"] = ip
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.settimeout(timeout)
            if interface:
                # Windows IP_UNICAST_IF expects a network-byte-order interface index.
                sock.setsockopt(socket.IPPROTO_IP, 31, struct.pack("!I", interface))
            if local_port:
                sock.bind(("0.0.0.0", local_port))
            sock.connect((ip, port))
            record["local_ip"], record["local_port"] = sock.getsockname()
            sock.send(request)
            response = sock.recv(1024)
            if protocol == "stun":
                record["status"], mapped = parse_stun(response, transaction)
            else:
                valid = len(response) >= 8 and struct.unpack_from("!HHI", response) == (2, 70, 0)
                record["status"] = "discovery_response" if valid else "unrecognized_response"
            record["response_bytes"] = len(response)
            record["reply_ms"] = round((time.perf_counter() - started) * 1000, 1)
            if observe:
                extra_lengths = {}
                deadline = time.perf_counter() + observe
                for _ in range(128):
                    remaining = deadline - time.perf_counter()
                    if remaining <= 0:
                        break
                    sock.settimeout(remaining)
                    try:
                        extra = sock.recv(2048)
                    except (TimeoutError, OSError):
                        break
                    key = str(len(extra))
                    extra_lengths[key] = extra_lengths.get(key, 0) + 1
                record["extra_response_lengths"] = extra_lengths
    except TimeoutError:
        record["status"] = "timeout"
    except OSError as error:
        record["status"] = "socket_error"
        record["error"] = str(error)
    record["elapsed_ms"] = round((time.perf_counter() - started) * 1000, 1)
    return record, mapped


def persistent_discord_probe(target, interface, timeout, attempts, interval, local_port=0):
    """Repeat discovery on one UDP tuple to test a strategy's flow cutoff."""
    host, port = target
    address = socket.getaddrinfo(host, port, socket.AF_INET, socket.SOCK_DGRAM)[0][4][0]
    request = struct.pack("!HHI", 1, 70, 0) + bytes(66)
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        if interface:
            sock.setsockopt(socket.IPPROTO_IP, 31, struct.pack("!I", interface))
        if local_port:
            sock.bind(("0.0.0.0", local_port))
        sock.connect((address, port))
        local_ip, local_port = sock.getsockname()
        for attempt in range(1, attempts + 1):
            started = time.perf_counter()
            record = {"time": dt.datetime.now().astimezone().isoformat(timespec="milliseconds"),
                      "target": f"{host}:{port}", "remote_ip": address, "interface": interface,
                      "protocol": "discord", "local_ip": local_ip, "local_port": local_port,
                      "attempt": attempt, "status": "timeout", "extra_response_lengths": {}}
            try:
                sock.send(request)
                for _ in range(128):
                    remaining = timeout - (time.perf_counter() - started)
                    if remaining <= 0:
                        break
                    sock.settimeout(remaining)
                    data = sock.recv(2048)
                    if len(data) >= 8 and struct.unpack_from("!HHI", data) == (2, 70, 0):
                        record["status"] = "discovery_response"
                        break
                    key = str(len(data))
                    record["extra_response_lengths"][key] = record["extra_response_lengths"].get(key, 0) + 1
            except TimeoutError:
                pass
            except OSError as error:
                record["status"] = "socket_error"
                record["error"] = str(error)
            record["elapsed_ms"] = round((time.perf_counter() - started) * 1000, 1)
            yield record
            if attempt < attempts:
                time.sleep(max(0, interval - (time.perf_counter() - started)))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--target", action="append", type=parse_target, required=True)
    parser.add_argument("--protocol", choices=("stun", "discord", "both"), default="stun")
    parser.add_argument("--interface", action="append", type=int, help="IPv4 interface index, or 0 for OS routing")
    parser.add_argument("--attempts", type=int, default=1)
    parser.add_argument("--local-port", type=int, default=0, help="Use a specific local UDP port for a single probe")
    parser.add_argument("--padding", type=int, default=0, help="Append up to 32 bytes to a Discord discovery probe")
    parser.add_argument("--observe", type=float, default=0, help="Observe additional UDP responses for up to 5 seconds")
    parser.add_argument("--same-socket", action="store_true", help="Repeat Discord discovery on one UDP connection")
    parser.add_argument("--interval", type=float, default=5, help="Seconds between same-socket probes")
    parser.add_argument("--timeout", type=float, default=2.5)
    args = parser.parse_args()
    if not 0.5 <= args.timeout <= 10 or any(i < 0 for i in args.interface or []):
        parser.error("Timeout must be 0.5–10 seconds and interface indices must be nonnegative")
    interfaces = args.interface or [0]
    protocols = ("stun", "discord") if args.protocol == "both" else (args.protocol,)
    if not 0 <= args.padding <= 32 or (args.padding and args.protocol != "discord"):
        parser.error("Padding is supported only for Discord probes and must be 0–32 bytes")
    if not 0 <= args.observe <= 5:
        parser.error("Additional response observation must be 0–5 seconds")
    if not 1 <= args.attempts <= (30 if args.same_socket else 5):
        parser.error("Use 1–5 attempts, or up to 30 for --same-socket")
    if not 0 <= args.local_port <= 65535 or (args.local_port and not args.same_socket and (len(args.target) * len(interfaces) * len(protocols) * args.attempts != 1)):
        parser.error("A fixed local port can only be used for one probe")
    if args.same_socket:
        if len(args.target) != 1 or len(interfaces) != 1 or args.protocol != "discord" or args.padding or args.observe or not 2 <= args.interval <= 10:
            parser.error("Same-socket mode requires one Discord target and interface, and an interval of 2–10 seconds")
        for record in persistent_discord_probe(args.target[0], interfaces[0], args.timeout, args.attempts, args.interval, args.local_port):
            print(json.dumps(record, ensure_ascii=False), flush=True)
        return
    mapped_addresses = {}
    for target in args.target:
        for interface in interfaces:
            for protocol in protocols:
                for _ in range(args.attempts):
                    record, mapped = probe(target, protocol, interface, args.timeout, args.local_port, args.padding, args.observe)
                    if mapped:
                        # Compare routes without retaining the externally observed address.
                        record["mapped_address_group"] = mapped_addresses.setdefault(mapped, len(mapped_addresses) + 1)
                    print(json.dumps(record, ensure_ascii=False), flush=True)


if __name__ == "__main__":
    main()
