#include "analyseur.h"

char* icmp_type(int type)
{
    switch (type) {
        case ICMP_ECHOREPLY: return "Echo Reply";
        case ICMP_SOURCEQUENCH: return "Source Quench";
        case ICMP_REDIRECT: return "Redirect";
        case ICMP_ECHO: return "Echo Request";
        case ICMP_ROUTERADVERT: return "Router Advertisement";
        case ICMP_ROUTERSOLICIT: return "Router Solicitation";
        case ICMP_TIMXCEED: return "Time Exceeded";
        case ICMP_PARAMPROB: return "Parameter Problem";
        case ICMP_TSTAMP: return "Timestamp Request";
        case ICMP_TSTAMPREPLY: return "Timestamp Reply";
        case ICMP_IREQ: return "Information Request";
        case ICMP_IREQREPLY: return "Information Reply";
        case ICMP_MASKREQ: return "Address Mask Request";
        case ICMP_MASKREPLY: return "Address Mask Reply";
        default: return "Inconnu";
    }
}

char* icmpv6_type(int type)
{
    switch (type) {
        case ICMP6_ECHO_REQUEST: return "Echo Request";
        case ICMP6_ECHO_REPLY: return "Echo Reply";
        case ICMP6_DST_UNREACH: return "Destination Unreachable";
        case ICMP6_PACKET_TOO_BIG: return "Packet Too Big";
        case ICMP6_TIME_EXCEEDED: return "Time Exceeded";
        case ICMP6_PARAM_PROB: return "Parameter Problem";
        case ND_ROUTER_SOLICIT: return "Router Solicitation";
        case ND_ROUTER_ADVERT: return "Router Advertisement";
        case ND_NEIGHBOR_SOLICIT: return "Neighbor Solicitation";
        case ND_NEIGHBOR_ADVERT: return "Neighbor Advertisement";
        case ND_REDIRECT: return "Redirect";
        default: return "Inconnu";
    }
}

void icmp_msg(const u_char* paquet, int verbosite)
{
    struct icmp* icmp = (struct icmp*) paquet;
    const char* type_label = icmp_type(icmp->icmp_type);

    switch (verbosite) {
        case 1:
            printf(" (ICMP) %s", type_label);
            break;

        case 2:
            printf("[ICMP] : type:%u (%s) code:%u \n",
                   icmp->icmp_type, type_label, icmp->icmp_code);
            break;

        case 3:
            printf("\n===== ICMP =====\n");
            printf("Type: %u (%s)\n", icmp->icmp_type, type_label);
            printf("Code: %u\n", icmp->icmp_code);
            printf("Checksum: 0x%04x\n", ntohs(icmp->icmp_cksum));

            if (icmp->icmp_type == ICMP_ECHO || icmp->icmp_type == ICMP_ECHOREPLY) {
                printf("Identifiant: %hu\n", ntohs(icmp->icmp_id));
                printf("Sequence: %hu\n", ntohs(icmp->icmp_seq));
            }
            break;
    }
}

void icmpv6_msg(const u_char* paquet, int verbosite)
{
    struct icmp6_hdr* icmp6 = (struct icmp6_hdr*) paquet;
    const char* type_label = icmpv6_type(icmp6->icmp6_type);

    switch (verbosite) {
        case 1:
            printf(" (ICMPv6) %s", type_label);
            break;

        case 2:
            printf("[ICMPv6] : type:%u (%s) code:%u \n",
                   icmp6->icmp6_type, type_label, icmp6->icmp6_code);
            break;

        case 3:
            printf("\n===== ICMPv6 =====\n");
            printf("Type: %u (%s)\n", icmp6->icmp6_type, type_label);
            printf("Code: %u\n", icmp6->icmp6_code);
            printf("Checksum: 0x%04x\n", ntohs(icmp6->icmp6_cksum));

            if (icmp6->icmp6_type == ICMP6_ECHO_REQUEST ||
                icmp6->icmp6_type == ICMP6_ECHO_REPLY) {
                printf("Identifiant: %hu\n", ntohs(icmp6->icmp6_id));
                printf("Sequence: %hu\n", ntohs(icmp6->icmp6_seq));
            }
            break;
    }
}
