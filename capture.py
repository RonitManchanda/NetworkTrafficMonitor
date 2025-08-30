import ipaddress
import queue
import threading
import time
from typing import Optional

from scapy.all import sniff, PcapWriter, Packet
from scapy.layers.inet import IP, TCP, UDP, ICMP
from scapy.layers.inet6 import IPv6


class PacketProducer(threading.Thread):
    """Utilizes threading to have a background Scapy sniffer to queue parsed packets and write PCAP"""

    def __init__(self, out_queue: queue.Queue, stop_event: threading.Event,
                 iface: Optional[str] = None, bpf_filter: Optional[str] = None,
                 sampling: int = 1, pcap_path: Optional[str] = None):
        super().__init__(daemon=True)
        self.out_queue = out_queue
        self.stop_event = stop_event
        self.iface = iface
        self.bpf_filter = bpf_filter
        self.sampling = max(1, int(sampling))
        self.pcap_path = pcap_path
        self._pcap_writer = None
        self._counter = 0

    def _open_pcap(self):
        if self.pcap_path:
            self._pcap_writer = PcapWriter(self.pcap_path, append=True, sync=True)

    def _close_pcap(self):
        if self._pcap_writer:
            self._pcap_writer.close()
            self._pcap_writer = None

    def run(self):
        self._open_pcap()
        try:
            sniff(
                iface=self.iface,
                prn=self._handle_packet,
                store=False,
                filter=self.bpf_filter,
                stop_filter=lambda _: self.stop_event.is_set()
            )
        finally:
            self._close_pcap()

    def _handle_packet(self, pkt: Packet):
        self._counter += 1
        if (self._counter % self.sampling) != 0:
            return

        ts = time.time()
        ip_src, ip_dst, proto, sport, dport, length = None, None, "OTHER", None, None, len(pkt)

        if IP in pkt:
            ip = pkt[IP]
            ip_src, ip_dst = ip.src, ip.dst
            if TCP in pkt:
                proto, sport, dport = "TCP", pkt[TCP].sport, pkt[TCP].dport
            elif UDP in pkt:
                proto, sport, dport = "UDP", pkt[UDP].sport, pkt[UDP].dport
            elif ICMP in pkt:
                proto = "ICMP"
            else:
                proto = str(ip.proto)
        elif IPv6 in pkt:
            ip6 = pkt[IPv6]
            ip_src, ip_dst = ip6.src, ip6.dst
            if TCP in pkt:
                proto, sport, dport = "TCP6", pkt[TCP].sport, pkt[TCP].dport
            elif UDP in pkt:
                proto, sport, dport = "UDP6", pkt[UDP].sport, pkt[UDP].dport
            else:
                proto = f"IPv6({ip6.nh})"

        self.out_queue.put((ts, ip_src, ip_dst, proto, sport, dport, length))

        if self._pcap_writer is not None:
            try:
                self._pcap_writer.write(pkt)
            except Exception:
                pass


def load_blacklist(path: Optional[str]):
    nets = []
    if not path:
        return nets
    try:
        with open(path, "r") as f:
            for line in f:
                line = line.strip()
                if not line or line.startswith("#"):
                    continue
                try:
                    if "/" in line:
                        nets.append(ipaddress.ip_network(line, strict=False))
                    else:
                        nets.append(ipaddress.ip_network(line + "/32"))
                except Exception:
                    continue
    except FileNotFoundError:
        pass
    return nets


def is_blacklisted(ip: Optional[str], nets) -> bool:
    if not ip:
        return False
    try:
        ip_obj = ipaddress.ip_address(ip)
    except Exception:
        return False
    for net in nets:
        if ip_obj in net:
            return True
    return False
