from scapy.all import Ether, IP, TCP, UDP, DNS, DNSQR, wrpcap
p=[]
def add(pkt,t): pkt=Ether()/pkt; pkt.time=1700000000+t; p.append(pkt)
for i in range(1,41): add(IP(src="192.168.1.66",dst="192.168.1.10")/TCP(sport=40000,dport=i,flags="S"),i*.05)
for i in range(12): add(IP(src="192.168.1.20",dst="8.8.4.4")/TCP(sport=50000+i,dport=443,flags="S"),10+i*30)
for i in range(30): add(IP(src="192.168.1.20",dst="192.168.1.1")/UDP(sport=5353,dport=53)/DNS(qd=DNSQR(qname="example.com")),i)
wrpcap("samples/demo.pcap",sorted(p,key=lambda x:x.time))
