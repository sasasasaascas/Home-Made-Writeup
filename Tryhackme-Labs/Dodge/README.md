# Nmap
```bash

┌─[gerryhtb@parrot]─[~/Desktop/lab]
└──_ $nmap -sC -sV 10.48.152.88
Starting Nmap 7.95 ( https://nmap.org ) at 2026-12-25 23:59 +07
Nmap scan report for 10.48.152.88
Host is up (0.15s latency).
Not shown: 997 filtered tcp ports (no-response)
PORT    STATE SERVICE  VERSION
22/tcp  open  ssh      OpenSSH 8.2p1 Ubuntu 4ubuntu0.3 (Ubuntu Linux; protocol 2.0)
| ssh-hostkey:
|   3072 64:50:45:1c:7b:a2:47:14:06:48:ef:fd:44:2c:2f:ad (RSA)
|   256 c4:fc:7c:f3:0a:d9:f1:ad:7d:df:a2:6a:a1:a8:e4:8f (ECDSA)
|_  256 2a:8b:35:ce:8c:89:d7:d4:06:7a:9f:98:53:13:d2:96 (ED25519)
80/tcp  open  http     Apache httpd 2.4.41
|_http-server-header: Apache/2.4.41 (Ubuntu)
|_http-title: 403 Forbidden
443/tcp open  ssl/http Apache httpd 2.4.41
|_ssl-date: TLS randomness does not represent time
| ssl-cert: Subject: commonName=dodge.thm/organizationName=Dodge Company, Inc./stateOrProvinceName=Tokyo/countryName=JP
| Subject Alternative Name: DNS:dodge.thm, DNS:www.dodge.thm, DNS:blog.dodge.thm, DNS:dev.dodge.thm, DNS:touch-me-not.dodge.thm, DNS:netops-dev.dodge.thm, DNS:ball.dodge.thm
| Not valid before: 2023-06-29T11:46:51
|_Not valid after:  2123-06-05T11:46:51
| tls-alpn:
|_  http/1.1
|_http-server-header: Apache/2.4.41 (Ubuntu)
|_http-title: 403 Forbidden
```


