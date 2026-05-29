from scapy.all import *

# Function to process packets
def packet_callback(packet):

    print("\n=== New Packet Captured ===")

    # Check IP layer
    if packet.haslayer(IP):

        src_ip = packet[IP].src
        dst_ip = packet[IP].dst
        protocol = packet[IP].proto

        print(f"Source IP      : {src_ip}")
        print(f"Destination IP : {dst_ip}")
        print(f"Protocol       : {protocol}")

    # Show TCP info
    if packet.haslayer(TCP):
        print("Protocol Name  : TCP")
        print(f"Source Port    : {packet[TCP].sport}")
        print(f"Destination Port: {packet[TCP].dport}")

    # Show UDP info
    elif packet.haslayer(UDP):
        print("Protocol Name  : UDP")

    # Show ICMP info
    elif packet.haslayer(ICMP):
        print("Protocol Name  : ICMP")

    # Display payload if available
    if packet.haslayer(Raw):
        print("Payload:")
        print(packet[Raw].load)

# Capture packets
sniff(prn=packet_callback, store=False)
 