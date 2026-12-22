# TryHackMe-Data-Exfiltration-Detection
My TryHackMe Data Exfiltration Detection lab documentation covering network traffic analysis, data exfiltration indicators, security monitoring and investigation findings.
# TryHackMe - Data Exfiltration Detection

## Lab Information

- **Platform:** TryHackMe
- **Lab Name:** Data Exfiltration Detection
- **Original Author:** Furkanctiner
- **Category:** Security Monitoring and Network Analysis

## Introduction

This repository documents my practical learning experience with Data Exfiltration Detection, focusing on identifying suspicious data transfers and investigating potential data exfiltration activities.

## Learning Objectives

- Understand data exfiltration techniques.
- Identify suspicious network traffic.
- Recognize unusual data transfer patterns.
- Investigate potential security incidents.
- Understand network security monitoring.

## Lab Introduction

Hey, fellow digital detectives and blue teamers! 👋

An attacker getting in is bad. But an attacker getting out with your company’s crown jewels? That’s a full-blown catastrophe. Data Exfiltration is the “smash and grab” phase of an attack, where the adversary steals what they came for — customer lists, financial records, source code, you name it.

But here’s the catch: they can’t just email it to themselves. They have to use covert channels to sneak the data past our defenses. They might hide it in plain sight, using common protocols in ways you’d never expect.

Today, we’re diving into the “Data Exfiltration” room on TryHackMe. We’ll put on our SOC analyst hats and use Splunk and Wireshark to hunt for attackers trying to smuggle data out using four different methods: DNS, FTP, HTTP, and ICMP. Let’s learn how to follow the data trail!

<img width="1888" height="387" alt="image" src="https://github.com/user-attachments/assets/02a36140-44aa-4049-abeb-cd698a0447b2" />
Part 1: The Sneaky Query (Data Exfil via DNS)
This is one of the craftiest techniques. Attackers hide stolen data inside DNS queries. Since nearly every network allows DNS traffic to go out, it’s a perfect covert channel.

The Hunt in Splunk (Task 4): We start by looking for anomalies in our DNS_logs. A normal user makes queries to common domains like google.com or microsoft.com. An attacker makes hundreds of queries to a weird, random-looking domain, with the stolen data often encoded in the subdomains.

Finding the Suspicious Domain: By looking at the query field in our logs, we can spot a domain that doesn't belong: tunnelcorp.net.
Counting the Logs: A simple Splunk query index="data_exfil" sourcetype="DNS_logs" "tunnelcorp.net" shows a massive number of hits (315 logs), confirming this isn't normal traffic.
Pinpointing the Source: By looking at the src_ip field associated with these queries, we can find the internal machine that is "leaking" data: 192.168.1.103.
Room Questions (Task 3 & 4) 📌

Exfiltrating the data through HTTP comes under which technique?

Answer: Network-based
<img width="436" height="247" alt="image" src="https://github.com/user-attachments/assets/c9eb07f4-d3f8-445f-b6d2-7e95e286ca18" />
What is the suspicious domain receiving the DNS traffic?

Answer: tunnelcorp.net

<img width="1257" height="592" alt="image" src="https://github.com/user-attachments/assets/dadf341b-dbcf-4fd8-9da3-c73b9e67be75" />

How many suspicious traffic/logs related to dns tunneling were observed?

Answer: 315
<img width="1256" height="607" alt="image" src="https://github.com/user-attachments/assets/1176592b-53d2-4e41-ab49-c3a07f6bcd40" />
Which local IP sent the maximum number of suspicious requests?

Answer: 192.168.1.103

<img width="1227" height="578" alt="image" src="https://github.com/user-attachments/assets/66e498a9-082d-4bd2-8dca-860d99363a91" />

Part 2: The Old-School Heist (Data Exfil via FTP)
FTP (File Transfer Protocol) is an old-school protocol for transferring files. It’s often insecure and sends data in plain text, making it a perfect target for attackers.

The Hunt in Wireshark (Task 5): We open the ftp_lab.pcap file.

Guest Logins: Attackers often use anonymous or “guest” accounts. A simple Wireshark filter ftp.request.arg contains "guest" shows us 5 connection attempts with this username.
Finding the Stolen File: The FTP command to upload a file is STOR. We can filter for ftp contains "STOR". This shows us a user (root) uploading a very suspicious file: customer_data.xlsx.
Spotting the Leaky Host: We want to find which internal IP is sending the most data. A filter like ftp && frame.len > 90 shows all FTP packets with a significant payload. By sorting by the Source IP, we can see that 192.168.1.105 is sending the bulkiest files.
Finding the Flag: We can search the entire packet capture for our flag’s format. A filter ftp contains "THM" leads us to a packet. By right-clicking and selecting Follow > TCP Stream, we can read the entire conversation in plain text and find the flag.
Room Questions (Task 5) 📌

How many connections were observed from the guest account?

Answer: 5
<img width="1202" height="620" alt="image" src="https://github.com/user-attachments/assets/8fc62500-69bb-4bca-9a24-17a1ea2a4b94" />
What is the name of the customer-related file exfiltrated from the root account?

Answer: customer_data.xlsx
<img width="1100" height="381" alt="image" src="https://github.com/user-attachments/assets/ab26cf61-a414-41ef-8fb4-7f4803817302" />
Which internal IP was found to be sending the largest payload to an external IP?

Answer: 192.168.1.105
<img width="1052" height="290" alt="image" src="https://github.com/user-attachments/assets/6aecab77-7716-4e2c-a402-a5086c9f4bf4" />

What is the flag hidden inside the ftp stream…?

Answer: THM{ftp_exfil_hidden_flag}

<img width="1210" height="732" alt="image" src="https://github.com/user-attachments/assets/cf315d40-b185-414b-928c-ea0d8b4c8bf5" />
<h1>Part 3: Hiding in Plain Sight (Data Exfil via HTTP)</h1>
This is the most common method. Attackers hide stolen data inside what looks like normal web traffic, usually as an HTTP POST request.
<b>The Hunt in Splunk & Wireshark (Task 6):</b>
<b>Finding the Attacker (Splunk):</b> We hunt for large outbound POST requests. A query like index="data_exfil" sourcetype="http_logs" method=POST bytes_sent > 600 immediately flags a large upload from 192.168.1.103.
Finding the Flag (Wireshark): We open http_lab.pcap to see the content of that upload. We filter for http.request.method == "POST" and look for a packet with a large frame length (frame.len > 600). By selecting this packet and Follow > TCP Stream, we can see the raw data of the POST request, which contains credentials, notes, and our hidden flag.
What’s the flag hidden inside the exfiltrated data?

Answer: THM{http_raw_3xf1ltr4t10n_succ3ss}
<img width="1261" height="805" alt="image" src="https://github.com/user-attachments/assets/39ee7f37-5393-49a4-ae06-d3e5cfac19f2" />
Part 4: The Secret Knock (Data Exfil via ICMP)
This is the sneakiest one. ICMP (Internet Control Message Protocol) is the protocol that ping uses. It’s meant for simple echo requests, not file transfers. But attackers can stuff small chunks of data into these ping packets, which most firewalls are configured to allow.

The Hunt in Wireshark (Task 7): We open icmp_lab.pcap. A normal ping packet is very small. We're looking for an anomaly: ping packets that are unusually large.

Finding the Anomaly: We use the filter icmp.type == 8 and frame.len > 100. This filters for ICMP "echo requests" (pings) that are larger than 100 bytes.
Finding the Flag: This filter immediately reveals a stream of large pings. By clicking on one of these packets and looking at the packet data pane at the bottom of Wireshark, we can see the raw data being carried inside the packet. Tucked away inside this data is our final flag.
Room Question (Task 7) 📌

What is the flag found in the exfiltrated data through ICMP?

Answer: THM{1cmp_3ch0_3xf1ltr4t10n_succ3ss}
<img width="1222" height="662" alt="image" src="https://github.com/user-attachments/assets/6c67ee09-f5e9-49c9-aafe-7a6c35f6aacf" />
<h3>Conclusion ✨</h3>
What a hunt! We’ve successfully uncovered four different data exfiltration techniques, each one sneakier than the last. This room is a perfect example of why as defenders, we can’t just watch the front door. We have to monitor all traffic, including protocols we normally trust, like DNS and ICMP.

By knowing what “normal” looks like (small pings, normal DNS queries), we can instantly spot the “abnormal” (giant pings, weird DNS subdomains) and catch attackers in the act of smuggling out our data.
## Key Learnings

Summarize the techniques and skills learned during this exercise.

## Original Source and Attribution

- **Original Author:** Furkanctiner
- **Original Documentation:** [Add the verified source URL here.
](https://systemweakness.com/following-the-data-trail-a-guide-to-detecting-data-exfiltration-%EF%B8%8F-%EF%B8%8F-de3deb47bcfa)
## Attribution

A huge credit to Furkanctiner for creating the original documentation featured in this repository!

I have completed this learning path myself and am sharing these materials here as evidence of my course completion and to track my personal learning journey.

Thanks for reading.
