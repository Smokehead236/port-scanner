# Legal Port Scanner

A small Python program that checks which TCP ports are open on **this computer** or on a **private home-network address**.

This project was built while I was learning Python, **with help from Grok**.

---

## What it does

The program tries a normal TCP connection to each chosen port (the same kind of connection a browser uses). It then shows a table:

- the port number
- a friendly service name when it is a common port (for example 22 SSH, 80 HTTP, 443 HTTPS)
- whether the port is **open** or **closed**

At the end, it explains in simple words what an open port means, and why closing unused services is a good habit.

It does **not** use stealth scans, exploit code, or operating-system fingerprinting.

## Why it is limited on purpose

Scanning a computer or a network that you do not own, and that you do not have permission to test, can be illegal.

So this tool:

- uses **127.0.0.1** (this computer) by default
- allows only:
  - this computer (loopback: `127.0.0.0/8` and `::1`)
  - private home-network addresses (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, and private IPv6 `fc00::/7`)
- **refuses** public Internet addresses, and names that point to them
- shows a reminder at the start: only scan devices you own or have written permission to test

## Default ports

If you do not choose ports, the program checks this small list:

| Port | Name |
|---|---|
| 21 | FTP |
| 22 | SSH |
| 23 | Telnet |
| 25 | SMTP |
| 53 | DNS |
| 80 | HTTP |
| 110 | POP3 |
| 143 | IMAP |
| 443 | HTTPS |
| 445 | SMB |
| 3306 | MySQL |
| 3389 | RDP |
| 5432 | PostgreSQL |
| 8080 | HTTP-alt |

You can also give one port (`80`), a list (`22,80,443`), or a range (`1-1024`). A range can contain at most **1024** ports.

## How to run it (Windows 11)

1. Install Python 3.10 or newer if needed: https://www.python.org/downloads/  
   During setup, tick **Add python.exe to PATH**.
2. Download this folder (or clone this repository).
3. Open a terminal in the project folder (PowerShell or Command Prompt).
4. Run the default scan (this computer, common ports):

```bash
python port_scanner.py
```

If `python` does not work, try:

```bash
py port_scanner.py
```

Other examples:

```bash
python port_scanner.py --target 127.0.0.1 --ports 22,80,443
python port_scanner.py --ports 1-1024
python port_scanner.py --target 192.168.1.10
```

No extra library is required: the program uses only Python (`socket`, `ipaddress`, `argparse`).

## Example output

Default scan on this computer (all common ports closed in this example):

```text
Legal Port Scanner (this computer and private networks only)
Reminder: only scan devices you own or have written permission to test.

Target allowed: 127.0.0.1 (this computer or a private network).
Scanning 14 port(s) on 127.0.0.1 ...

PORT    SERVICE       STATUS
------  ------------  ------
21      FTP           closed
22      SSH           closed
23      Telnet        closed
25      SMTP          closed
53      DNS           closed
80      HTTP          closed
110     POP3          closed
143     IMAP          closed
443     HTTPS         closed
445     SMB           closed
3306    MySQL         closed
3389    RDP           closed
5432    PostgreSQL    closed
8080    HTTP-alt      closed

Open ports: 0 / 14 checked

What this means
---------------
An open port means a program on that device is waiting for connections.
That can be useful (a website, a remote login), but every open port
is also a door. If you do not use a service, close it or turn it off.
This reduces what someone else on the network could try to reach.
No open port was found in the list you checked.

Legal reminder: only scan devices you own or have written permission to test.
```

If a public address is given, the scan stops:

```text
Refused: 8.8.8.8 points to an address that is not this computer or a private home network (8.8.8.8).
This tool only scans this computer (127.0.0.1) and private home-network addresses (for example 192.168.x.x).
Only scan devices you own or have written permission to test.
```

## How to run the tests

The tests use Python's built-in `unittest`. No extra package is needed.

From the project folder:

```bash
python -m unittest discover -s tests -v
```

They check:

- that loopback and private addresses are allowed, and public addresses are refused
- that port lists and ranges are read correctly, and that a range bigger than 1024 ports is refused
- that a temporary listening socket on this computer is detected as open

## License

This project is licensed under the **MIT License**. See the `LICENSE` file.

Copyright (c) 2026 Mathis BABOULENE

---

## En français

Petit programme Python qui vérifie quels ports TCP sont ouverts sur **cet ordinateur** ou sur une **adresse privée du réseau de la maison**.

Pour rester légal, la cible par défaut est `127.0.0.1`. Les adresses publiques sur Internet sont refusées, ainsi que les noms qui pointent vers elles. Un rappel s'affiche au début : ne scanner que les appareils qui t'appartiennent, ou pour lesquels tu as une autorisation écrite.

Sur Windows 11 :

```bash
python port_scanner.py
```

Si `python` ne fonctionne pas, essaie `py port_scanner.py`.

Les tests se lancent avec :

```bash
python -m unittest discover -s tests -v
```

Ce projet a été réalisé pendant que j'apprenais le Python, **avec l'aide de Grok**.
