#include "analyseur.h"

static void flags_to_str(u_char flags, char *buf, size_t len)
{
    size_t i = 0;
    if (flags & TH_URG && i + 1 < len) buf[i++] = 'U';
    if (flags & TH_ACK && i + 1 < len) buf[i++] = 'A';
    if (flags & TH_PUSH && i + 1 < len) buf[i++] = 'P';
    if (flags & TH_RST && i + 1 < len) buf[i++] = 'R';
    if (flags & TH_SYN && i + 1 < len) buf[i++] = 'S';
    if (flags & TH_FIN && i + 1 < len) buf[i++] = 'F';
    buf[i] = '\0';
}

int is_push(char* buff)
{
    for(int i = 0; buff[i] !=0 ; i++)
    {
        if(buff[i]=='P')
            return 1;
    }

    return 0;
}

void tcp(const u_char* paquet, int taille, int verbosite)
{
    struct tcphdr* tete_tcp = (struct tcphdr*) paquet;
    unsigned short data_offset = tete_tcp->th_off * 4;
   
    unsigned short src_port = ntohs(tete_tcp->th_sport);
    unsigned short dst_port = ntohs(tete_tcp->th_dport);

    char flags[7] = "------";
    flags_to_str(tete_tcp->th_flags, flags, sizeof(flags));

    int data = taille - data_offset;

    switch (verbosite)
    {
        case 1:
            printf(" (TCP) ");
            break;
        case 2:
            printf("[TCP] : %hu > %hu \n", src_port, dst_port);
            break;
        case 3:
            printf("\n===== TCP =====\n");
            printf("Port source: %hu\n", src_port);
            printf("Port destination: %hu\n", dst_port);
            printf("Sequence: %u\n", ntohl(tete_tcp->th_seq));
            printf("Acknowledgement: %u\n", ntohl(tete_tcp->th_ack));
            printf("Data offset: %hu octets\n", data_offset);
            printf("Flags: %s\n", flags);
            printf("Window: %hu\n", ntohs(tete_tcp->th_win));
            printf("Urgent pointer: %hu\n", ntohs(tete_tcp->th_urp));
            printf("Checksum: 0x%04x\n", ntohs(tete_tcp->th_sum));
            break;
    }

    if ((src_port == 23 || dst_port == 23 )&& is_push(flags))
    {
        telnet(paquet + data_offset, data, verbosite);
    }
    else if((dst_port == 20 || dst_port == 21) && is_push(flags))
    {
        ftp_cmd(paquet + data_offset, data, verbosite);
    }
    else if ((src_port == 20 || src_port == 21) && is_push(flags))
    {
        ftp_rep(paquet + data_offset, data, verbosite);
    }
    else if(dst_port == 80 && is_push(flags))
    {
        http_request(paquet+data_offset, data, verbosite);
    }
    else if(src_port == 80)
    {
        http_rep(paquet+data_offset, data, verbosite);
    }
    else if((dst_port == 25) && is_push(flags))
    {
        smtp_cmd(paquet + data_offset, data, verbosite);
    }
    else if((src_port == 25) && is_push(flags))
    {
        smtp_rep(paquet + data_offset, data, verbosite);
    }
    else if(dst_port == 143 && is_push(flags))
    {
        imap_request(paquet + data_offset, data, verbosite);
    }
    else if(src_port == 143 && is_push(flags))
    {
        imap_rep(paquet + data_offset, data, verbosite);
    }
    else if(dst_port == 110 && is_push(flags))
    {
        pop_request(paquet + data_offset, data, verbosite);
    }
    else if(src_port == 110 && is_push(flags))
    {
        pop_rep(paquet + data_offset, data, verbosite);
    }
    else if((src_port == 53 || dst_port == 53 )&& is_push(flags) )
    {
        dns(paquet + data_offset + 2, data + 2, verbosite);
    }
    
}
