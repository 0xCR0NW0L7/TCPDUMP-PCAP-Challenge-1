---
Date: 2025-12-19T23:23
Labs/Projects: true
S.no: 47
tags:
  - Network-Security
  - PCAP-Analysis
  - Tools
Instructors: TCM Security
Status:
  - Completed
---
## Instructions:

The SOC received an alert that an endpoint was exhibiting abnormal behavior as it triggered several detections, pointing to a potential info-stealer malware variant. As a SOC Analyst at Astley Financial, review the tcpdump_challenge.pcap packet capture and analyze its contents to complete the report below.

- **Challenge File:** 
```sh
02_Network_Security/01_tcpdump/Challenges/tcpdump_challenge.pcap
```
- Challenge URL: [https://challenges.malwarecube.com/#/c/bb2d4b38-3f4f-4639-8b09-ef17bb229b33](https://challenges.malwarecube.com/#/c/bb2d4b38-3f4f-4639-8b09-ef17bb229b33)

### Q1 How many total packets are in the tcpdump_challenge.pcap packet capture?

```Bash
tcpdump -r tcpdump_challenge.pcap --count
reading from file tcpdump_challenge.pcap, link-type EN10MB (Ethernet), snapshot length 262144
1344 packets
```
> 1344
### Q2 How many ICMP packets are in the challenge.pcap packet capture?

```Bash
tcpdump -r tcpdump_challenge.pcap --count icmp
reading from file tcpdump_challenge.pcap, link-type EN10MB (Ethernet), snapshot length 262144
132 packets
```
> 132

### Q3 What is the ASN of the destination IP address that the endpoint was pinging?

```Bash
# Looking for Top ICMP SRC IP Address
$ tcpdump -tt -r tcpdump_challenge.pcap -n icmp | cut -d " " -f 3 | cut -d "." -f 1-4 | sort | uniq -c | sort -nr

     66 172.67.72.15
     66 10.0.2.10


```

```bash
# Looking for Top ICMP DST IP Address
$ tcpdump -tt -r tcpdump_challenge.pcap -n icmp | cut -d " " -f 5 | cut -d "." -f 1-4 | sort | uniq -c | sort -nr

     66 172.67.72.15:
     66 10.0.2.10:


```

![IP ASN Number AS13335](https://github.com/0xCR0NW0L7/TCPDUMP-PCAP-Challenge-1/blob/main/img/IP%20ASN%20Number%20AS13335.png?raw=true)

> AS13335

### Q4 How many HTTP POST requests were made in the packet capture?

```Bash
$ tcpdump -tt -r tcpdump_challenge.pcap -n tcp | grep -E "POST" --countreading from file tcpdump_challenge.pcap, link-type EN10MB (Ethernet), snapshot length 262144

1
```
> 1

### Q5 Look for any credentials within the payloads of any HTTP packets, what is the password you uncover?
```Bash
# tcpdump -tt -r tcpdump_challenge.pcap host 10.0.2.10 -A | grep -i 'user\|pass\|login'  | grep -v "User-Agent"

$ tcpdump -tt -r tcpdump_challenge.pcap host 10.0.2.10 -A | grep -i 'password'  | grep -v "User-Agent"
reading from file tcpdump_challenge.pcap, link-type EN10MB (Ethernet), snapshot length 262144
1716994436.504430 IP 194.108.117.16.ftp > 10.0.2.10.60032: Flags [P.], seq 172:208, ack 13, win 32756, length 36: FTP: 331 Password required for 'admin'.
.....   .@9D..P...A|..331 Password required for 'admin'.
1716994440.825871 IP 194.108.117.16.ftp > 10.0.2.10.47578: Flags [P.], seq 172:207, ack 12, win 32757, length 35: FTP: 331 Password required for 'root'.
.....    .....P...m...331 Password required for 'root'.
1716994446.571114 IP 194.108.117.16.ftp > 10.0.2.10.47582: Flags [P.], seq 172:216, ack 21, win 32748, length 44: FTP: 331 Password required for 'administrator'.
.....   ,..^AQP...7...331 Password required for 'administrator'.
1716994447.940494 IP 10.0.2.10.47582 > 194.108.117.16.ftp: Flags [P.], seq 21:36, ack 216, win 65320, length 15: FTP: PASS password
.lu......^AQ.   ,ZP..(C...PASS password
1716994452.300641 IP 194.108.117.16.ftp > 10.0.2.10.40122: Flags [P.], seq 172:208, ack 13, win 32756, length 36: FTP: 331 Password required for 'admin'.
.....   7.3.v.P....H..331 Password required for 'admin'.
1716994453.997473 IP 10.0.2.10.40122 > 194.108.117.16.ftp: Flags [P.], seq 13:31, ack 208, win 65328, length 18: FTP: PASS password123
.lu.....3.v..   7.P..0C...PASS password123
1716994456.920705 IP 194.108.117.16.ftp > 10.0.2.10.40124: Flags [P.], seq 172:248, ack 12, win 32757, length 76: FTP: 331 Anonymous login OK, send your complete email address as your password.
.....   CH._..P...3b..331 Anonymous login OK, send your complete email address as your password.
1716994458.640134 IP 10.0.2.10.40124 > 194.108.117.16.ftp: Flags [P.], seq 12:27, ack 248, win 65288, length 15: FTP: PASS password
.lu......_...   C.P...C...PASS password
username=bsmith&password=ilovecats9102

```
> ilovecats9102

### Q6 Aside from HTTP on port 80, what is the other most frequent well-known destination port number?
```bash
$ tcpdump -tt -r tcpdump_challenge.pcap -n tcp | cut -d " " -f 3 | cut -d "." -f 5 | sort | uniq -c | sort -nr
reading from file tcpdump_challenge.pcap, link-type EN10MB (Ethernet), snapshot length 262144
    356 80
    114 44174
     56 21
     23 40124

```
> 21
### Q7 What set of valid credentials did the endpoint use to access the file sharing server? (Format username:password)
```bash
 $ tcpdump -tt -r tcpdump_challenge.pcap -n host 10.0.2.10 and port 21 -A | grep -i 'user\|pass' | grep -i 'ftp'

1716994456.920705 IP 194.108.117.16.21 > 10.0.2.10.40124: Flags [P.], seq 172:248, ack 12, win 32757, length 76: FTP: 331 Anonymous login OK, send your complete email address as your password.
1716994458.640134 IP 10.0.2.10.40124 > 194.108.117.16.21: Flags [P.], seq 12:27, ack 248, win 65288, length 15: FTP: PASS password
1716994458.772901 IP 194.108.117.16.21 > 10.0.2.10.40124: Flags [P.], seq 248:276, ack 27, win 32742, length 28: FTP: 230 User 'demo' logged in.
1716994461.574964 IP 194.108.117.16.21 > 10.0.2.10.40124: Flags [P.], seq 513:560, ack 62, win 32707, length 47: FTP: 229 Entering Extended Passive Mode (|||1045|)

```
> demo:password
### Q8 What is the name of the file that was retrieved from the file sharing server?
```bash
$ tcpdump -tt -r tcpdump_challenge.pcap -n port 21 and host 10.0.2.10 

1716994461.574964 IP 194.108.117.16.21 > 10.0.2.10.40124: Flags [P.], seq 513:560, ack 62, win 32707, length 47: FTP: 229 Entering Extended Passive Mode (|||1045|)
1716994461.627510 IP 10.0.2.10.40124 > 194.108.117.16.21: Flags [.], ack 560, win 65032, length 0
1716994461.713932 IP 10.0.2.10.40124 > 194.108.117.16.21: Flags [P.], seq 62:79, ack 560, win 65032, length 17: FTP: RETR readme.txt
1716994461.865134 IP 194.108.117.16.21 > 10.0.2.10.40124: Flags [P.], seq 560:599, ack 79, win 32690, length 39: FTP: 150 Opening 'BINARY' data connection.
1716994461.865165 IP 10.0.2.10.40124 > 194.108.117.16.21: Flags [.], ack 599, win 65032, length 0
1716994462.014278 IP 194.108.117.16.21 > 10.0.2.10.40124: Flags [P.], seq 599:623, ack 79, win 32690, length 24: FTP: 226 Transfer complete.
1716994462.014307 IP 10.0.2.10.40124 > 194.108.117.16.21: Flags [.], ack 623, win 65032, length 0
1716994462.025509 IP 10.0.2.10.40124 > 194.108.117.16.21: Flags [P.], seq 79:96, ack 623, win 65032, length 17: FTP: MDTM ==readme.txt==
1716994462.146885 IP 194.108.117.16.21 > 10.0.2.10.40124: Flags [.], ack 96, win 32673, length 0
1716994462.163585 IP 194.108.117.16.21 > 10.0.2.10.40124: Flags [P.], seq 623:643, ack 96, win 32673, length 20: FTP: 213 20230919111203
1716994462.207239 IP 10.0.2.10.40124 > 194.108.117.16.21: Flags [.], ack 643, win 65032, length 0
1716994463.255810 IP 10.0.2.10.40124 > 194.108.117.16.21: Flags [P.], seq 96:102, ack 643, win 65032, length 6: FTP: QUIT
1716994463.387037 IP 194.108.117.16.21 > 10.0.2.10.40124: Flags [P.], seq 643:665, ack 102, win 32667, length 22: FTP: 221 Closing session.
1716994463.38706
```
> readme.txt
### Q9 Based on the unique User-Agent string found within the HTTP requests, what is the name of the related malware the endpoint might be infected with?
```bash
 tcpdump -tt -r tcpdump_challenge.pcap -n host 10.0.2.10 and port 80 -A | less | grep "User-Agent"
 
reading from file tcpdump_challenge.pcap, link-type EN10MB (Ethernet), snapshot length 262144
User-Agent: Mozilla/5.0 (X11; Linux i686) AppleWebKit/535.1 (KHTML, like Gecko) Ubuntu/11.04 Chromium/14.0.825.0 Chrome/14.0.825.0 Safari/535.1
User-Agent: Mozilla/5.0 (X11; Linux i686) AppleWebKit/535.1 (KHTML, like Gecko) Ubuntu/11.04 Chromium/14.0.825.0 Chrome/14.0.825.0 Safari/535.1
User-Agent: Mozilla/5.0 (X11; Linux i686) AppleWebKit/535.1 (KHTML, like Gecko) Ubuntu/11.04 Chromium/14.0.825.0 Chrome/14.0.825.0 Safari/535.1
User-Agent: Mozilla/5.0 (X11; Linux i686) AppleWebKit/535.1 (KHTML, like Gecko) Ubuntu/11.04 Chromium/14.0.825.0 Chrome/14.0.825.0 Safari/535.1
User-Agent: Mozilla/5.0 (X11; Linux i686) AppleWebKit/535.1 (KHTML, like Gecko) Ubuntu/11.04 Chromium/14.0.825.0 Chrome/14.0.825.0 Safari/535.1
==User-Agent: TeslaBrowser/5.5==
User-Agent: Mozilla/5.0 (X11; Linux i686) AppleWebKit/535.1 (KHTML, like Gecko) Ubuntu/11.04 Chromium/14.0.825.0 Chrome/14.0.825.0 Safari/535.1
User-Agent: Mozilla/5.0 (X11; Linux i686) AppleWebKit/535.1 (KHTML, like Gecko) Ubuntu/11.04 Chromium/14.0.825.0 Chrome/14.0.825.0 Safari/535.1

```
![Luma Info Stealer](https://github.com/0xCR0NW0L7/TCPDUMP-PCAP-Challenge-1/blob/main/img/Luma_Info_Stealer.png?raw=true)

> Lumma Info Stealer

### Q10 In defanged format, what was the full URL that the endpoint tried to connect to using the user agent identified above?
```bash
$ tcpdump -tt -r tcpdump_challenge.pcap -A | grep -i "TeslaBrowser/5.5" -A 500 
```
![PCAP Challenge 1 Q10 URL](https://github.com/0xCR0NW0L7/TCPDUMP-PCAP-Challenge-1/blob/main/img/PCAP%20Challenge%201_Q10_URL.png?raw=true)

> hxxps[://]t[.]me/+zz0192lskaaa

### Q11 [Bonus] - What is the full title of the YouTube video that the user requested?
> https://www.youtube.com/watch?v=dQw4w9WgXcQ

> Rick Astley - Never Gonna Give You Up (Official Video) (4K Remaster)
