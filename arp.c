#include "analyseur.h"

void arp(const u_char* paquet, int verbosite)
{
    struct arphdr* arp = (struct arphdr*) paquet; 
    // Adresse hardware et protocol si ethernet
    if(ntohs(arp->ar_hrd) == ARPHRD_ETHER)
    {
        
        struct ether_arp * addr_arp = (struct ether_arp *) paquet;

        char src_proto[INET_ADDRSTRLEN];
        char tar_proto[INET_ADDRSTRLEN];
        inet_ntop(AF_INET, &(addr_arp->arp_spa) ,src_proto, sizeof(src_proto));
        inet_ntop(AF_INET, &(addr_arp->arp_tpa) ,tar_proto, sizeof(tar_proto));    
        
        u_char *src_hard = addr_arp->arp_sha;
        u_char *tar_hard = addr_arp->arp_tha;
    

    switch (verbosite)
    {
        case 1:
                printf("(ARP) ");
                printf("%s", src_proto);
                printf(" > ");
                printf("%s", tar_hard);
                
            break;

        case 2:
                printf("[ARP] : ");
                printf("%s", src_proto);
                printf(" > ");
                printf("%s", tar_hard);
                

                if (arp->ar_op == ARPOP_REQUEST)
                    printf(" op : request");
                else if (arp->ar_op == ARPOP_REPLY)
                    printf(" op : reply");
                else
                    printf(" op : %hu", arp->ar_op);

                break;

            case 3:
                printf("\n===== ARP =====\n\n");

                printf("Hardware type: 0x%04x", arp->ar_hrd);
                if (ntohs(arp->ar_hrd) == ARPHRD_ETHER) printf(" (Ethernet)");
                printf("\n");

                printf("Protocol type: 0x%04x", ntohs(arp->ar_pro));
                if (ntohs(arp->ar_pro) == ETHERTYPE_IP) printf(" (IPv4)");
                printf("\n");

                printf("Hardware len: %u\n", arp->ar_hln);
                printf("Protocol len: %u\n", arp->ar_pln);

                printf("operation: %hu", ntohs(arp->ar_op));
                if ( ntohs(arp->ar_op) == ARPOP_REQUEST)      printf(" (request)");
                else if ( ntohs(arp->ar_op) == ARPOP_REQUEST) printf(" (reply)");

                printf("\nAdresse MAC source: ");
                print_mac(src_hard);
                printf("\nAdresse IP source: %s", src_proto);
            

                printf("\nAdresse MAC cible: ");
                print_mac(tar_hard);
                printf("\nAdresse IP cible: %s", tar_proto);
                printf("\n");
                break;
        }
        }
}

void rarp(const u_char* paquet, int verbosite)
{
    struct arphdr* arp = (struct arphdr*) paquet; 

    if(ntohs(arp->ar_hrd) == ARPHRD_ETHER)
    {
        struct ether_arp * addr_arp = (struct ether_arp*) paquet;

        char src_proto[INET_ADDRSTRLEN];
        char tar_proto[INET_ADDRSTRLEN];
        inet_ntop(AF_INET, &(addr_arp->arp_spa) ,src_proto, sizeof(src_proto));
        inet_ntop(AF_INET, &(addr_arp->arp_tpa) ,tar_proto, sizeof(tar_proto));    
        
        u_char *src_hard = addr_arp->arp_sha;
        u_char *tar_hard = addr_arp->arp_tha;
    
        switch (verbosite)
        {
            case 1:
                printf("(RARP) ");
                printf("%s", src_proto);
                printf(" > ");
                printf("%s", tar_hard);
                
                break;

            case 2:
                printf("[RARP] : ");
                printf("%s", src_proto);
                printf(" > ");
                printf("%s", tar_hard);
                

                if (arp->ar_op == ARPOP_REVREQUEST)
                printf(" op : request");
                else if (arp->ar_op == ARPOP_REVREPLY)
                printf(" op : reply");
            else
                    printf(" op : %hu", arp->ar_op);

            break;

        case 3:
                printf("\n===== RARP =====\n\n");

                printf("Hardware type: 0x%04x", ntohs(arp->ar_hrd));
                if (ntohs(arp->ar_hrd) == ARPHRD_ETHER) printf(" (Ethernet)");
            printf("\n");

                printf("Protocol type: 0x%04x", ntohs(arp->ar_pro));
                if (ntohs(arp->ar_pro) == ETHERTYPE_IP) printf(" (IPv4)");
            printf("\n");

                printf("Hardware len: %u\n", arp->ar_hln);
                printf("Protocol len: %u\n", arp->ar_pln);

                printf("operation: %hu", ntohs(arp->ar_op));
                if (ntohs(arp->ar_op) == ARPOP_REVREQUEST) printf(" (request)");
                else if (ntohs(arp->ar_op) == ARPOP_REVREPLY) printf(" (reply)");

            printf("\nAdresse MAC source: ");
            print_mac(src_hard);
                printf("\nAdresse IP source: %s", src_proto);
            

            printf("\nAdresse MAC cible: ");
            print_mac(tar_hard);
                printf("\nAdresse IP cible: %s", tar_proto);
            printf("\n");
            break;
    }
}
}
