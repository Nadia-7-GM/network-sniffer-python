from scapy.all import sniff, IP, TCP, UDP, ICMP
from datetime import datetime

# Common ports → services
services = {
    80: "HTTP",
    443: "HTTPS",
    53: "DNS",
    21: "FTP",
    22: "SSH",
    25: "SMTP"
}

def  get_service(port):
    return services.get(port, "Unknown")

def process_packet(packet):
    print("\n" + "="*50)
    print("📦 Packet Captured")
    print("⏰ Time:", datetime.now().strftime("%H:%M:%S"))

    if packet.haslayer(IP):
        ip = packet[IP]
        print(f"\n🌐 Source IP      : {ip.src}")
        print(f"🌐 Destination IP : {ip.dst}")

        # Protocol
        if ip.proto == 6:
            protocol = "TCP"
        elif ip.proto == 17:
            protocol = "UDP"
        elif ip.proto == 1:
            protocol = "ICMP"
        else:
            protocol = f"Other ({ip.proto})"

        print(f"📡 Protocol       : {protocol}")

    # TCP
    if packet.haslayer(TCP):
        tcp = packet[TCP]
        print(f"\n🔌 Source Port    : {tcp.sport}")
        print(f"🔌 Destination Port: {tcp.dport}")
        print(f"🌍 Service        : {get_service(tcp.dport)}")

    # UDP
    elif packet.haslayer(UDP):
        udp = packet[UDP]
        print(f"\n🔌 Source Port    : {udp.sport}")
        print(f"🔌 Destination Port: {udp.dport}")
        print(f"🌍 Service        : {get_service(udp.dport)}")

    # ICMP
    elif packet.haslayer(ICMP):
        print("\n📶 ICMP Packet (Ping Request/Reply)")

    # Save log
    with open("log.txt", "a") as f:
        f.write(f"{datetime.now()} - {packet.summary()}\n")

print("🚀 Advanced Sniffer Started... Press CTRL+C to stop\n")

# Filter important traffic
sniff(filter="ip", prn=process_packet, store=False)