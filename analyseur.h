#include <pcap.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <ctype.h>
#include <arpa/inet.h>
#include <net/ethernet.h>
#include <netinet/if_ether.h>
#include <netinet/ip.h>
#include <netinet/ip6.h>
#include <net/if_arp.h>
#include <netinet/tcp.h>
#include <netinet/udp.h>
#include <netinet/ip_icmp.h>
#include <netinet/icmp6.h>
#define SUPPORT_DHCP
#include "bootp.h"


#define PROTO_TCP 06
#define PROTO_UDP 17
#define PROTO_ICMP 01
#define PROTO_ICMPV6 58

#define CHK(op)                                                                \
    do {                                                                       \
        if ((op) == -1) {                                                      \
            perror(#op);                                                       \
            exit(1);                                                           \
        }                                                                      \
    } while (0)

struct param
{
    int v; // Pour le niveau de verbosité
};

//main.c
void print_mac(u_char*);


//ethernet.c
void analyse_ethernet(u_char *,const struct pcap_pkthdr *, const u_char *);

//ip.c
void ipV4(const u_char*, int);
void ipV6(const u_char*, int);

//arp.c
void arp(const u_char*, int);
void rarp(const u_char*, int);

//udp.c
void udp(const u_char*, int);
void bootp(const u_char*, int, int);

//dns.c
void dns(const u_char*, int, int);

//icmp.c
void icmp_msg(const u_char*, int);
void icmpv6_msg(const u_char*, int);

//tcp.c
void tcp(const u_char*, int, int);

//ftp.c
void ftp(const u_char*, int, int);

//http.c
void http_request(const u_char*, int, int);
void http_rep(const u_char*, int, int); 

//smtp.c
void smtp_cmd(const u_char*, int, int);
void smtp_rep(const u_char*, int, int);

//imap.c
void imap_request(const u_char*, int, int);
void imap_rep(const u_char*, int, int); 

//pop.c
void pop_request(const u_char*, int, int);
void pop_rep(const u_char*, int, int);

//telnet.c
void telnet(const u_char*, int, int);
