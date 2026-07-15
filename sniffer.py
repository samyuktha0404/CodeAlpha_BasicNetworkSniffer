from scapy.all import sniff
from scapy.layers.inet import IP, TCP, UDP

def process_packet(packet):

    print("=" * 60)

    # Check if packet has IP layer
    if packet.haslayer(IP):

        ip_layer = packet[IP]

        print("Source IP      :", ip_layer.src)
        print("Destination IP :", ip_layer.dst)

        # Check Protocol
        if packet.haslayer(TCP):
            print("Protocol       : TCP")
            print("Source Port    :", packet[TCP].sport)
            print("Destination Port:", packet[TCP].dport)

        elif packet.haslayer(UDP):
            print("Protocol       : UDP")
            print("Source Port    :", packet[UDP].sport)
            print("Destination Port:", packet[UDP].dport)

        else:
            print("Protocol       :", ip_layer.proto)

        # Print Payload
        if packet.payload:
            print("Payload:")
            print(bytes(packet.payload))

print("Starting Packet Sniffer...")
print("Press CTRL + C to stop.\n")

sniff(prn=process_packet, store=False)