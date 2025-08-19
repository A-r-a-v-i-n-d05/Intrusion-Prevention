from scapy.all import sniff, IP, TCP, UDP, Raw, ICMP
import sqlite3
import subprocess

conn = sqlite3.connect('network_traffic.db')
conn2 = sqlite3.connect('blocklist.db')
cursor = conn.cursor()
cursor2 = conn2.cursor()
cursor.execute('''
    CREATE TABLE IF NOT EXISTS packets (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        service TEXT,
        src_ip TEXT,
        dst_ip TEXT,
        src_port INTEGER,
        dst_port INTEGER
    )
''')
cursor2.execute('''
    CREATE TABLE IF NOT EXISTS blocklists (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        ip TEXT,
        reason TEXT
    )
''')
conn.commit()
conn2.commit()
block = set()
ping_count = {}  

def process_packet(packet):
    if packet.haslayer(IP):
        src_ip = packet[IP].src
        dst_ip = packet[IP].dst

        if packet.haslayer(TCP) and packet.haslayer(Raw):
            payload = packet[Raw].load
            if b"HTTP" in payload:
                protocol = "HTTP"
                src_port = packet[TCP].sport
                dst_port = packet[TCP].dport
                cursor.execute('''
                    INSERT INTO packets (service, src_ip, dst_ip, src_port, dst_port)
                    VALUES (?, ?, ?, ?, ?)
                ''', (protocol, src_ip, dst_ip, src_port, dst_port))

        if packet.haslayer(TCP):
            protocol = "TCP"
            src_port = packet[TCP].sport
            dst_port = packet[TCP].dport
            cursor.execute('''
                INSERT INTO packets (service, src_ip, dst_ip, src_port, dst_port)
                VALUES (?, ?, ?, ?, ?)
            ''', (protocol, src_ip, dst_ip, src_port, dst_port))

        elif packet.haslayer(UDP):
            protocol = "UDP"
            src_port = packet[UDP].sport
            dst_port = packet[UDP].dport
            cursor.execute('''
                INSERT INTO packets (service, src_ip, dst_ip, src_port, dst_port)
                VALUES (?, ?, ?, ?, ?)
            ''', (protocol, src_ip, dst_ip, src_port, dst_port))

        elif packet.haslayer(ICMP):
            protocol = "ICMP"
            src_port = dst_port = None
            cursor.execute('''
                INSERT INTO packets (service, src_ip, dst_ip, src_port, dst_port)
                VALUES (?, ?, ?, ?, ?)
            ''', (protocol, src_ip, dst_ip, src_port, dst_port))

            ping_count[src_ip] = ping_count.get(src_ip, 0) + 1

            if ping_count[src_ip] > 6 and src_ip not in block:
                reason = "PING SCAN"
                block.add(src_ip)
                cursor2.execute('''
                    INSERT INTO blocklists (ip, reason) VALUES (?, ?)
                ''', (src_ip, reason))
                conn2.commit()

                command = ["sudo", "iptables", "-A", "INPUT", "-s", src_ip, "-j", "DROP"]
                try:
                    subprocess.run(command, check=True)
                    print(f"Blocked IP {src_ip} successfully.")
                except subprocess.CalledProcessError as e:
                    print(f"Failed to block IP {src_ip}. Error: {e}")

        conn.commit()

try:
    sniff(filter="ip", prn=process_packet, store=0)
except KeyboardInterrupt:
    print("\nStopping packet capture...")
    conn.close()
    conn2.close()
    print("Database connections closed.")
