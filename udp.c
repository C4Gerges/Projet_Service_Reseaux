#include "analyseur.h"

void udp (const u_char* paquet, int verbosite)
{
    struct udphdr* tete_udp = (struct udphdr* ) paquet;
    uint16_t port_src = ntohs(tete_udp->uh_sport);
    uint16_t port_dst = ntohs(tete_udp->uh_dport);



    switch (verbosite) {
        case 1:
            printf(" (UDP) ");
            break;
        case 2:
            printf("[UDP] : %hu > %hu \n", port_src, port_dst);
            break;
        case 3:
            printf("\n===== UDP =====\n");
            printf("Port source: %hu\n", port_src);
            printf("Port destination: %hu\n", port_dst);
            printf("Longueur: %hu octets\n", ntohs (tete_udp->uh_ulen));
            printf("Checksum: 0x%04x\n", ntohs(tete_udp->uh_sum));
            break;
    }
}
