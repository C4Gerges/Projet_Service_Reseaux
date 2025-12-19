#include "analyseur.h"

/***
 * Ne pas oublier de mettre plus de détails sur les parties des header
 *  */ 
void ipV4(const u_char* paquet, int verbosite)
{
    struct ip * paquet_ip = (struct ip*) paquet;
    unsigned int taille = paquet_ip->ip_hl*4;
    int data = ntohs(paquet_ip->ip_len) - taille;

    //affichage d'adresse
    char dst[INET_ADDRSTRLEN];
    char src[INET_ADDRSTRLEN];
    inet_ntop(AF_INET, &(paquet_ip->ip_src) ,src, sizeof(src));
    inet_ntop(AF_INET, &(paquet_ip->ip_dst) ,dst, sizeof(dst));
    
    //Pour les flags
    unsigned short flags_offset = (paquet[6] << 8) | paquet[7];
    unsigned short flags = flags_offset >> 13;


    switch (verbosite)
    {
        case 1:
            printf("(IPv4) ");
            printf("%s", src);
            printf (" > ");
            printf("%s", dst);
            break;
        case 2:
            printf("[IPv4] : ");
            printf("%s", src);
            printf (" > ");
            printf("%s", dst);
            if(paquet_ip->ip_p == PROTO_TCP) printf(" Protocol : TCP");
            else if(paquet_ip->ip_p == PROTO_UDP) printf(" Protocol : UDP");
            else if(paquet_ip->ip_p == PROTO_ICMP) printf(" Protocol : ICMP");
            else printf("Portocol : %hu", paquet_ip->ip_p);
            printf("\n");
            break;

        case 3:
            printf("\n");
            printf("===== IPv4 =====\n");
            
            printf("\nVersion: %u\n", paquet_ip->ip_v);
            printf("IHL: %u (%hu octets)\n", paquet_ip->ip_hl,taille);
            printf("Type de service: 0x%02x\n", paquet_ip->ip_tos);
            printf("Longueur totale: %hu octets\n", ntohs(paquet_ip->ip_len));
            printf("Identification: 0x%04x \n", ntohs(paquet_ip->ip_id));
            printf("Flags: 0x%01x (DF:%u, MF:%u)\n", flags, (flags & 0x2) != 0, (flags & 0x1) != 0);
            printf("Offset fragment: %hu\n", paquet_ip->ip_off); //ERR
            printf("TTL: %hu\n", paquet_ip->ip_ttl);
            printf("Checksum: 0x%04x\n", ntohs(paquet_ip->ip_sum));
            
            if(paquet_ip->ip_p == PROTO_TCP) printf(" Protocol : TCP");
            else if(paquet_ip->ip_p == PROTO_UDP) printf(" Protocol : UDP");
            else if(paquet_ip->ip_p == PROTO_ICMP) printf(" Protocol : ICMP");
            else printf("Portocol : %hu", paquet_ip->ip_p);
            printf("\n");

            printf("%s\n", src);
            printf("%s", dst);

            //Options 
            if (taille > 20) {
                printf("Options (%hu octets):\n",taille - 20);
                for (unsigned short i = 20; i < taille; i++) {
                    printf("%02x ", paquet[i]);
                    if (((i - 19) % 16) == 0) {
                        printf("\n");
                    }
                }
                printf("\n");
            }
            printf("\n");
            break;
    }
    switch (paquet_ip->ip_p) {
        case PROTO_TCP:
            tcp(paquet + taille,  data, verbosite);
            break;
        case PROTO_UDP:
            udp(paquet + taille, verbosite);
            break;
        case PROTO_ICMP:
            icmp_msg(paquet + taille, verbosite);
            break;
        default:
            break;
    }
}

void ipV6(const u_char* paquet, int verbosite)
{
    struct ip6_hdr * ip6 = (struct ip6_hdr *) paquet;
    unsigned int traffic_class = ((paquet[0] & 0x0F) << 4) | (paquet[1] >> 4);
    //affichage adresse
    char dst[INET6_ADDRSTRLEN];
    char src[INET6_ADDRSTRLEN];
    inet_ntop(AF_INET6, &(ip6->ip6_src) ,src, sizeof(src));
    inet_ntop(AF_INET6, &(ip6->ip6_dst) ,dst, sizeof(dst));
    int data = ntohs(ip6->ip6_ctlun.ip6_un1.ip6_un1_plen);

    switch (verbosite)
    {
        case 1:
            printf("(IPv6) ");
            printf("%s", src);
            printf(" > ");
            printf("%s", dst);
            break;

        case 2:
            printf("[IPv6] : ");
            printf("%s", src);
            printf(" > ");
            printf("%s", dst);

            if (ip6->ip6_ctlun.ip6_un1.ip6_un1_nxt == PROTO_TCP) printf(" Protocol : TCP");
            else if (ip6->ip6_ctlun.ip6_un1.ip6_un1_nxt == PROTO_UDP) printf(" Protocol : UDP");
            else if (ip6->ip6_ctlun.ip6_un1.ip6_un1_nxt == PROTO_ICMPV6) printf(" Protocol : ICMPv6");
            else printf("Next header : %hu", ip6->ip6_ctlun.ip6_un1.ip6_un1_nxt);
            break;

        case 3:
            printf("\n");
            printf("===== IPv6 =====\n\n");

            printf("Version: %u\n", 6);
            printf("Classe de trafic: 0x%02x\n", traffic_class);
            printf("Flow label: 0x%05x\n", ntohl(ip6->ip6_ctlun.ip6_un1.ip6_un1_flow)); //ERR
            printf("Longueur payload: %hu octets\n", ntohs(ip6->ip6_ctlun.ip6_un1.ip6_un1_plen));
            
            if (ip6->ip6_ctlun.ip6_un1.ip6_un1_nxt == PROTO_TCP) printf("Protocol : TCP");
            else if (ip6->ip6_ctlun.ip6_un1.ip6_un1_nxt == PROTO_UDP) printf("Protocol : UDP");
            else if (ip6->ip6_ctlun.ip6_un1.ip6_un1_nxt == PROTO_ICMPV6) printf("Protocol : ICMPv6");
            else printf("Next header : %hu", ip6->ip6_ctlun.ip6_un1.ip6_un1_nxt);
            printf("\n");

            printf("Hop limit: %hu\n", ip6->ip6_ctlun.ip6_un1.ip6_un1_hlim);

            printf("Adresse source: ");
            printf("%s", src);
            printf("\nAdresse destination: ");
            printf("%s", dst);
            printf("\n");
            break;
    }
    switch (ip6->ip6_ctlun.ip6_un1.ip6_un1_nxt) {
        case PROTO_TCP:
            tcp(paquet + sizeof(struct ip6_hdr), data, verbosite);
            break;
        case PROTO_UDP:
            udp(paquet + sizeof(struct ip6_hdr), verbosite);
            break;
        case PROTO_ICMPV6:
            icmpv6_msg(paquet + sizeof(struct ip6_hdr), verbosite);
            break;
        default:
            break;
    }
}
