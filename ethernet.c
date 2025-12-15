#include "analyseur.h"
#define TAILLE_HEADER 14

void analyse_ethernet(u_char *args, const struct pcap_pkthdr * header, const u_char * paquet)
{
    (void) header;
    struct param* p = (struct param *)args;
    // affichage trame complète
    /*
    printf("===== TRAME =====\n");
    for(unsigned int i = 0; i < header->len; i++) {
        printf("%02x ", paquet[i]);
        if ((i + 1)% 16 == 0) {
            printf("\n");
        }
    }
    */
    ether_header_t eth;
    memcpy(eth.ether_dhost, paquet, ETHER_ADDR_LEN);
    memcpy(eth.ether_shost, paquet+ETHER_ADDR_LEN, ETHER_ADDR_LEN);
    eth.ether_type = (paquet[12] << 8) | paquet[13];

    switch (p->v)
    {
        case 2:
            printf("[ETH] : ");
            print_mac(eth.ether_shost);

            printf(" > ") ;
            print_mac(eth.ether_dhost);
            printf("\n");
            break;
        case 3:
            printf("\n===== ETHERNET =====\n");
            printf("ADRESSE MAC DE DESTINATION: ") ;
            print_mac(eth.ether_dhost);
            printf("\nADRESSE MAC SOURCE: ") ;
            print_mac(eth.ether_shost);
            printf("\nEtherType: 0x%04x", eth.ether_type);
            break;

    }
    
    switch (eth.ether_type)
    {
        case ETHERTYPE_IP :
            if (p->v == 3) printf("(IPv4)\n");
            ipV4(paquet+TAILLE_HEADER, p->v);
            break;    
        case ETHERTYPE_IPV6 :
            if (p->v == 3) printf("(IPv6)\n");
            ipV6(paquet+TAILLE_HEADER, p->v);
            break;
        case ETHERTYPE_ARP :    
            if (p->v == 3) printf("(ARP)\n");
            arp(paquet+TAILLE_HEADER, p->v);
            break;
        case ETHERTYPE_REVARP:
            if (p->v == 3) printf("(RARP)\n");
            rarp(paquet+TAILLE_HEADER, p->v);
            break;
    }
    printf("\n-------------------\n");
}
