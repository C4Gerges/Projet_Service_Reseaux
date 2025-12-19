#include "analyseur.h"

struct dns_header
{
    uint16_t id;
    uint16_t flags;
    uint16_t qdcount;
    uint16_t ancount;
    uint16_t nscount;
    uint16_t arcount;
};

const char* dns_type(uint16_t type)
{
    switch (type) 
    {
        case 1:   return "A";
        case 2:   return "NS";
        case 5:   return "CNAME";
        case 6:   return "SOA";
        case 12:  return "PTR";
        case 15:  return "MX";
        case 16:  return "TXT";
        case 28:  return "AAAA";
        case 33:  return "SRV";
        default:  return "TYPE";
    }
}

const char* dns_class(uint16_t classe)
{
    switch (classe)
    {
        case 1:   return "IN";
        case 3:   return "CH";
        case 4:   return "HS";
        default:  return "CLASS";
    }
}

int dns_decode(const u_char *buf, int len, int offset, char *out, size_t out_len)
{
    if(buf == NULL || out_len == 0 || len <= 0 || offset < 0 || offset >= len) 
    {
        return -1;
    }

    size_t o = 0;
    int i = offset;
    int jump = 0;
    int taille_jump = -1;
    int safety = 0;

    while (i < len && safety < len) 
    {
        u_char label_len = buf[i];

        if(label_len == 0) 
        {
            if(!jump)
            {
                i++;
            }
            break;
        }

        if((label_len & 0xC0) == 0xC0) 
        {
            if(i + 1 >= len) return -1;
            int ptr = ((label_len & 0x3F) << 8) | buf[i + 1];
            if(ptr >= len) return -1;
            if(!jump) 
            {
                taille_jump = i + 2;
            }
            i = ptr;
            jump = 1;
            safety++;
            continue;
        }

        i++;
        if(i + label_len > len) return -1;
        if(o + label_len + 1 >= out_len) return -1;

        memcpy(out + o, buf + i, label_len);
        o += label_len;
        out[o++] = '.';

        i += label_len;
        safety++;
    }

    if(o == 0) 
    {
        out[0] = '\0';
    } 
    else 
    {
        out[o - 1] = '\0';
    }

    return jump ? taille_jump : i;
}

void dns_data(uint16_t type, const u_char *data, uint16_t length, char *out, size_t out_len, const u_char *base, int total_len)
{
    if(out_len == 0) return;

    out[0] = '\0';

    if(type == 1 && length == 4) 
    {
        inet_ntop(AF_INET, data, out, out_len);
    } 
    else if(type == 28 && length == 16) 
    {
        inet_ntop(AF_INET6, data, out, out_len);
    } 
    else if(type == 5 || type == 2 || type == 12) 
    {
        dns_decode(base, total_len, (int)(data - base), out, out_len);
    }
    else 
    {
        size_t pos = 0;
        for(uint16_t i = 0; i < length && pos + 3 < out_len; i++) 
        {
            int written = snprintf(out + pos, out_len - pos, "%02x", data[i]);
            if(written <= 0) break;
            pos += (size_t)written;
            if(i + 1 < length && pos + 1 < out_len) 
            {
                out[pos++] = ' ';
            }
        }
        if(pos < out_len) 
        {
            out[pos] = '\0';
        } 
        else 
        {
            out[out_len - 1] = '\0';
        }
    }
}

void dns(const u_char *paquet, int data, int verbosite)
{
    struct dns_header *dns = (struct dns_header *)paquet;

    uint16_t id = ntohs(dns->id);
    uint16_t flags = ntohs(dns->flags);
    uint16_t qdcount = ntohs(dns->qdcount);
    uint16_t ancount = ntohs(dns->ancount);
    uint16_t nscount = ntohs(dns->nscount);
    uint16_t arcount = ntohs(dns->arcount);

    int qr = (flags >> 15) & 0x1;
    int opcode = (flags >> 11) & 0xF;
    int aa = (flags >> 10) & 0x1;
    int tc = (flags >> 9) & 0x1;
    int rd = (flags >> 8) & 0x1;
    int ra = (flags >> 7) & 0x1;
    int rcode = flags & 0xF;

    char qname[256] = {0};
    uint16_t qtype = 0;
    uint16_t qclass = 0;
    int offset = (int)sizeof(struct dns_header);

    if(qdcount > 0)
    {
        int pos = dns_decode(paquet, data, offset, qname, sizeof(qname));
        if(pos > 0 && pos + 4 <= data) 
        {
            memcpy(&qtype, paquet + pos, sizeof(qtype));
            memcpy(&qclass, paquet + pos + 2, sizeof(qclass));
            qtype = ntohs(qtype);
            qclass = ntohs(qclass);
            offset = pos + 4;
        }
    }

    char ans_name[256] = {0};
    char ans_data[256] = {0};
    uint16_t ans_type = 0;
    uint16_t ans_class = 0;
    uint32_t ans_ttl = 0;

    if(qr && ancount > 0 && offset < data)
    {
        int pos = dns_decode(paquet, data, offset, ans_name, sizeof(ans_name));
        if(pos > 0 && pos + 10 <= data) 
        {
            memcpy(&ans_type, paquet + pos, sizeof(ans_type));
            memcpy(&ans_class, paquet + pos + 2, sizeof(ans_class));
            memcpy(&ans_ttl, paquet + pos + 4, sizeof(ans_ttl));
            ans_type = ntohs(ans_type);
            ans_class = ntohs(ans_class);
            ans_ttl = ntohl(ans_ttl);

            uint16_t length = 0;
            memcpy(&length, paquet + pos + 8, sizeof(length));
            length = ntohs(length);

            int data_start = pos + 10;
            if(data_start + length <= data) 
            {
                dns_data(ans_type, paquet + data_start, length, ans_data, sizeof(ans_data), paquet, data);
            }
        }
    }

    switch (verbosite) 
    {
        case 1:
            printf(" (DNS) ");
            break;

        case 2:
            printf("[DNS] : %s", qr ? "Réponse" : "Question");
            if(qname[0] != '\0')
            {
                printf(" %s", qname);
            }
            if(qtype != 0)
            {
                printf(" %s", dns_type(qtype));
            }
            if(ans_data[0] != '\0') 
            {
                printf(" -> %s", ans_data);
            }
            printf("\n");
            break;

        case 3:
            printf("\n===== DNS =====\n");
            printf("ID: 0x%04x\n", id);
            printf("Type: %s\n", qr ? "Réponse" : "Question");
            printf("Opcode: %d, RCODE: %d\n", opcode, rcode);
            printf("Flags: AA=%d TC=%d RD=%d RA=%d\n", aa, tc, rd, ra);
            printf("Questions: %u, Réponses: %u, Authority: %u, Additionals: %u\n", qdcount, ancount, nscount, arcount);

            if(qname[0] != '\0')
            {
                printf("Question: %s, Type %s, Classe %s\n", qname, dns_type(qtype), dns_class(qclass));
            }

            if(ans_name[0] != '\0') 
            {
                printf("Réponse: %s, Type %s, Classe %s, TTL %us", ans_name, dns_type(ans_type), dns_class(ans_class), ans_ttl);
                if(ans_data[0] != '\0')
                {
                    printf(", Données %s", ans_data);
                }
                printf("\n");
            }
            break;
    }
}
