from scapy.all import sniff
from scapy.layers.inet import IP, TCP, UDP

packet_count = 0

def process_packet(packet):
    global packet_count

    if packet.haslayer(IP):
        packet_count += 1

        print(f"\nPacket #{packet_count}")
        print("-" * 40)
        print("Source IP:", packet[IP].src)
        print("Destination IP:", packet[IP].dst)

        if packet.haslayer(TCP):
            print("Protocol: TCP")
        elif packet.haslayer(UDP):
            print("Protocol: UDP")
        else:
            print("Protocol: Other")

        payload = bytes(packet.payload)

        if payload:
            print("Payload Preview:")
            print(payload[:50])

print("Starting Packet Sniffer...")
print("Capturing 20 packets...\n")

sniff(prn=process_packet, store=False, count=20)

print("\nCapture Completed!")