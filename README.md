# Analyseur de Paquets Réseau en C

![Langage](https://img.shields.io/badge/Langage-C11-00599C?style=flat-square&logo=c&logoColor=white)
![Librairie](https://img.shields.io/badge/Capture-libpcap-2E8B57?style=flat-square)
![Build](https://img.shields.io/badge/Build-Makefile-427819?style=flat-square)
![Protocoles](https://img.shields.io/badge/Protocoles-18%20supportés-orange?style=flat-square)

Un **analyseur de trames réseau en ligne de commande** inspiré de `tcpdump` / Wireshark, développé *from scratch* en **C11** avec **libpcap**.  
Il capture le trafic en temps réel sur une interface réseau ou analyse des fichiers `.pcap` hors-ligne, applique des filtres **BPF** et décode de manière modulaire **4 couches de la pile TCP/IP (Liaison, Réseau, Transport, Application)** selon **3 niveaux de verbosité**.

> *Projet initialement réalisé dans le cadre universitaire (module Services Réseaux), conçu comme une implémentation bas niveau de l'analyse protocolaire et de la programmation système en C.*

---

## Points forts techniques

- **Parsing binaire bas niveau en C11** : décodage direct des en-têtes réseau sans bibliothèque de dissection externe (gestion de l'endianness `ntohs`/`ntohl`, masques binaires, arithmétique de pointeurs, alignement).
- **Capture temps réel & analyse offline** : support d'une interface réseau en mode promiscuous (`pcap_open_live`) et de fichiers de capture `.pcap` (`pcap_open_offline`).
- **Filtrage noyau BPF (Berkeley Packet Filter)** : compilation et application dynamique d'expressions de filtrage (`pcap_compile` / `pcap_setfilter`).
- **Dissection conforme aux RFC** :
  - Décompression des noms de domaine **DNS** avec gestion des pointeurs de compression (`0xC0`, RFC 1035).
  - Parsing **TLV (Type-Length-Value)** des options **DHCP** après détection du *magic cookie* (`99.130.83.99`).
  - Interprétation des séquences de contrôle **Telnet** (`IAC`, négociations `WILL`/`WONT`/`DO`/`DONT`, sous-négociations `SB`...`SE`).
- **Architecture modulaire** : séparation nette par protocole (un fichier `.c` dédié par dissecteur) facilitant la maintenance et l'ajout de nouveaux protocoles.
- **3 niveaux de verbosité configurables** : de la vue synthétique en une ligne au décodage complet champ par champ.

---

## Architecture du pipeline de décodage

Chaque trame interceptée par `libpcap` traverse un pipeline hiérarchique d'encapsulation :

```mermaid
flowchart TD
    SRC["Capture libpcap (-i live / -o .pcap) + Filtre BPF (-f)"] --> ETH["Ethernet II (L2)"]

    ETH -->|0x0800| IPV4["IPv4 (L3)"]
    ETH -->|0x86DD| IPV6["IPv6 (L3)"]
    ETH -->|0x0806| ARP["ARP (L3)"]
    ETH -->|0x8035| RARP["RARP (L3)"]

    IPV4 --> ICMP["ICMP"]
    IPV6 --> ICMP6["ICMPv6"]
    IPV4 --> TCP["TCP (L4)"]
    IPV6 --> TCP
    IPV4 --> UDP["UDP (L4)"]
    IPV6 --> UDP

    UDP -->|Port 53| DNS["DNS"]
    UDP -->|Ports 67/68| DHCP["BOOTP / DHCP"]

    TCP -->|Port 80| HTTP["HTTP"]
    TCP -->|Port 53| DNS
    TCP -->|Port 25| SMTP["SMTP"]
    TCP -->|Port 143| IMAP["IMAP"]
    TCP -->|Port 110| POP3["POP3"]
    TCP -->|Ports 20/21| FTP["FTP"]
    TCP -->|Port 23| TELNET["Telnet"]
```

---

## Protocoles supportés

| Couche | Protocole | Identifiant / Port | Éléments analysés |
| :--- | :--- | :--- | :--- |
| **Liaison (L2)** | **Ethernet II** | — | Adresses MAC source/destination, EtherType (`IPv4`, `IPv6`, `ARP`, `RARP`) |
| **Réseau (L3)** | **IPv4** | `0x0800` | Version, IHL, ToS, longueur totale, ID, flags (`DF`/`MF`), fragment offset, TTL, checksum, IP src/dst, dump hexadécimal des options |
| **Réseau (L3)** | **IPv6** | `0x86DD` | Version, Traffic Class, Flow Label, Payload Length, Next Header, Hop Limit, adresses 128 bits |
| **Réseau (L3)** | **ARP / RARP** | `0x0806` / `0x8035` | Type matériel/protocole, opération (`request`/`reply`), adresses MAC & IP source/cible |
| **Réseau (L3)** | **ICMP / ICMPv6** | Proto `1` / `58` | Type décodé (Echo, Unreachable, Time Exceeded, Neighbor Discovery, etc.), code, checksum, ID & séquence |
| **Transport (L4)** | **TCP** | Proto `6` | Ports src/dst, SEQ/ACK, Data Offset, flags (`U A P R S F`), Window, Urgent Pointer, checksum |
| **Transport (L4)** | **UDP** | Proto `17` | Ports src/dst, longueur, checksum |
| **Application (L7)** | **DNS** | UDP / TCP `53` | En-tête complet (ID, QR, Opcode, RCODE, flags `AA/TC/RD/RA`), décompression de noms, types (`A`, `AAAA`, `CNAME`, `NS`, `MX`, `PTR`, `TXT`, `SOA`, `SRV`), TTL, données |
| **Application (L7)** | **BOOTP / DHCP** | UDP `67` / `68` | Champs BOOTP (`xid`, `ciaddr`/`yiaddr`/`siaddr`/`giaddr`, `chaddr`, `sname`, `file`), type DHCP (`Discover`, `Offer`, `Request`, `Ack`, `Nak`, `Release`), bail, masque, passerelle, DNS |
| **Application (L7)** | **HTTP** | TCP `80` | Ligne de requête/statut (niveau 2) et en-têtes HTTP complets jusqu'à `\r\n\r\n` (niveau 3) |
| **Application (L7)** | **SMTP** | TCP `25` | Détection des commandes (`HELO`, `EHLO`, `MAIL`, `RCPT`, `DATA`, `QUIT`, etc.) et codes de réponse serveur (`1xx`–`5xx`) |
| **Application (L7)** | **IMAP** | TCP `143` | Extraction du tag, de la commande client, du statut serveur et de la ligne complète |
| **Application (L7)** | **POP3** | TCP `110` | Analyse des commandes (`USER`, `PASS`, `STAT`, `LIST`, `RETR`, `DELE`, `QUIT`, etc.) et réponses (`+OK`, `-ERR`) |
| **Application (L7)** | **FTP** | TCP `20` / `21` | Commandes client et réponses serveur |
| **Application (L7)** | **Telnet** | TCP `23` | Séquences `IAC`, négociation d'options (`WILL`/`WONT`/`DO`/`DONT`, `Echo`, `Terminal Type`, `Window Size`...) et données texte |

---

## Installation et compilation

### Prérequis

- Compilateur **GCC** (ou Clang compatible C11)
- **Make**
- **libpcap** :
  - **macOS** : inclus nativement avec les Xcode Command Line Tools (`xcode-select --install`).
  - **Linux (Debian / Ubuntu)** :
    ```bash
    sudo apt-get update && sudo apt-get install -y build-essential libpcap-dev
    ```

### Compilation

```bash
git clone https://github.com/C4Gerges/Projet_Service_Reseaux.git
cd Projet_Service_Reseaux
make
```

Pour nettoyer les fichiers compilés :

```bash
make clean
```

---

## Utilisation

```bash
./analyseur (-i <interface> | -o <fichier.pcap>) -v <1|2|3> [-f "<filtre BPF>"]
```

### Options CLI

| Option | Obligatoire | Description |
| :--- | :---: | :--- |
| `-i <interface>` | Oui *(ou `-o`)* | Capture en direct sur l'interface réseau (ex. `en0`, `eth0`, `wlan0`). Nécessite souvent `sudo`. |
| `-o <fichier>` | Oui *(ou `-i`)* | Lecture et analyse hors-ligne d'un fichier `.pcap`. |
| `-v <1\|2\|3>` | Recommandée | Niveau de verbosité : `1` (synthétique), `2` (intermédiaire), `3` (détaillé). |
| `-f "<filtre>"` | Non | Filtre au format BPF (ex. `"tcp port 80"`, `"udp port 53"`, `"icmp or arp"`). |

### Exemples de commandes

```bash
# Analyse hors-ligne en mode détaillé (niveau 3)
./analyseur -o capture.pcap -v 3

# Capture en direct sur l'interface en0 en mode synthétique (niveau 1)
sudo ./analyseur -i en0 -v 1

# Capture filtrée uniquement sur le trafic DNS (niveau 2)
sudo ./analyseur -i en0 -v 2 -f "port 53"

# Analyse ciblée du trafic HTTP dans un fichier de capture
./analyseur -o trafic_web.pcap -v 3 -f "tcp port 80"
```

---

## Aperçu des niveaux de verbosité

### Niveau 1 — Synthétique (`-v 1`)
Vue rapide de chaque paquet sur une seule ligne :
```text
(IPv4) 192.168.1.15 > 8.8.8.8 (UDP)  (DNS)
-------------------
(IPv4) 192.168.1.15 > 93.184.216.34 (TCP)  (HTTP)
-------------------
```

### Niveau 2 — Intermédiaire (`-v 2`)
Résumé structuré couche par couche :
```text
[ETH] : a4:83:e7:12:34:56 > 00:1a:2b:3c:4d:5e
[IPv4] : 192.168.1.15 > 8.8.8.8 Protocol : UDP
[UDP] : 54321 > 53
[DNS] : Question example.com A
-------------------
```

### Niveau 3 — Complet (`-v 3`)
Décodage intégral de tous les champs de chaque en-tête :
```text
===== ETHERNET =====
ADRESSE MAC DE DESTINATION: 00:1a:2b:3c:4d:5e
ADRESSE MAC SOURCE: a4:83:e7:12:34:56
EtherType: 0x0800(IPv4)

===== IPv4 =====

Version: 4
IHL: 5 (20 octets)
Type de service: 0x00
Longueur totale: 57 octets
Identification: 0x4b21
Flags: 0x2 (DF:1, MF:0)
Offset fragment: 0
TTL: 64
Checksum: 0x9a1c
 Protocol : UDP
192.168.1.15
8.8.8.8

===== UDP =====
Port source: 54321
Port destination: 53
Longueur: 37 octets
Checksum: 0x7e42

===== DNS =====
ID: 0x1a2b
Type: Question
Opcode: 0, RCODE: 0
Flags: AA=0 TC=0 RD=1 RA=0
Questions: 1, Réponses: 0, Authority: 0, Additionals: 0
Question: example.com, Type A, Classe IN
-------------------
```

---

## Structure du projet

```text
Projet_Service_Reseaux/
├── Makefile         # Compilation GCC (C11, -Wall -Wextra) avec liaison libpcap
├── analyseur.h      # Déclarations globales, constantes protocolaires et headers réseau
├── main.c           # Point d'entrée, parsing CLI (getopt), initialisation libpcap & BPF
├── ethernet.c       # Couche L2 : dissection des trames Ethernet II
├── ip.c             # Couche L3 : analyseurs IPv4 (avec options) et IPv6
├── arp.c            # Couche L3 : analyseurs ARP et RARP
├── icmp.c           # Couche L3 : analyseurs ICMP et ICMPv6 (dont Neighbor Discovery)
├── tcp.c            # Couche L4 : analyseur TCP et aiguillage vers les protocoles L7
├── udp.c            # Couche L4 : analyseur UDP et aiguillage vers DNS / BOOTP-DHCP
├── dns.c            # Couche L7 : analyseur DNS + décompression de noms (RFC 1035)
├── bootp.c          # Couche L7 : analyseur BOOTP et parser TLV des options DHCP
├── bootp.h          # Structures et constantes BOOTP / DHCP (RFC 951 / 1048)
├── http.c           # Couche L7 : analyseur de requêtes et réponses HTTP
├── smtp.c           # Couche L7 : analyseur de commandes et réponses SMTP
├── imap.c           # Couche L7 : analyseur de requêtes/réponses IMAP (tags & statuts)
├── pop.c            # Couche L7 : analyseur POP3
├── ftp.c            # Couche L7 : analyseur FTP
└── telnet.c         # Couche L7 : analyseur Telnet (séquences IAC et options)
```

---

## Compétences mises en œuvre

- **Langage C & programmation système** : gestion mémoire manuelle, manipulation de buffers binaires, structures réseau POSIX, compilation avec `Makefile`.
- **Réseaux & protocoles** : maîtrise pratique du modèle TCP/IP, encapsulation multi-couches, lecture de RFC, capture réseau (`libpcap`) et filtrage BPF.
- **Conception logicielle** : découpage modulaire extensible et gestion des arguments CLI (`getopt`).

---

## Pistes d'amélioration envisagées

- **Réassemblage de flux TCP** et gestion de la fragmentation IP pour les charges utiles multi-paquets.
- **Inspection des handshakes TLS** (extraction du SNI sur le port 443).
- **Portabilité Linux/macOS unifiée** (abstraction des différences de structures `ether_header` / `tcphdr` entre BSD/macOS et glibc).
- **Export structuré** (JSON / CSV) et statistiques de session en fin de capture (`SIGINT`).
- **Suite de tests automatisés** sur un jeu de fichiers `.pcap` de référence avec vérification mémoire (`Valgrind` / `AddressSanitizer`).
