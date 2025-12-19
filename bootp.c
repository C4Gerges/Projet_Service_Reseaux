#include "analyseur.h"
#include <stdint.h>
#include <stddef.h>

char *d_type(int type)
{
    switch(type)
    {
        case DHCPDISCOVER: return "Discover";
        case DHCPOFFER:    return "Offer";
        case DHCPREQUEST:  return "Request";
        case DHCPDECLINE:  return "Decline";
        case DHCPACK:      return "Ack";
        case DHCPNAK:      return "Nak";
        case DHCPRELEASE:  return "Release";
        default:           return "DHCP";
    }
}

void champ_bootp(char *dst, size_t dst_len, const unsigned char *src, size_t src_len)
{
    size_t len = 0;
    while(len < src_len && src[len] != '\0') 
    {
        len++;
    }
    if(len >= dst_len) 
    {
        len = dst_len - 1;
    }
    memcpy(dst, src, len);
    dst[len] = '\0';
}

void hard_print(const unsigned char *addr, u_char len)
{
    if(addr == NULL || len == 0) 
    {
        return;
    }
    u_char limite = len > 16 ? 16 : len;
    for(u_char i = 0; i < limite; i++) 
    {
        printf("%02x", addr[i]);
        if(i + 1 < limite)
        {
            printf(":");
        }
    }
}

void bootp(const u_char *paquet, int data, int verbosite)
{
    const size_t fixed_len = offsetof(struct bootp, bp_vend);

    const struct bootp *bp = (const struct bootp *)paquet;

    char ciaddr[INET_ADDRSTRLEN];
    char yiaddr[INET_ADDRSTRLEN];
    char siaddr[INET_ADDRSTRLEN];
    char giaddr[INET_ADDRSTRLEN];
    inet_ntop(AF_INET, &bp->bp_ciaddr, ciaddr, sizeof(ciaddr));
    inet_ntop(AF_INET, &bp->bp_yiaddr, yiaddr, sizeof(yiaddr));
    inet_ntop(AF_INET, &bp->bp_siaddr, siaddr, sizeof(siaddr));
    inet_ntop(AF_INET, &bp->bp_giaddr, giaddr, sizeof(giaddr));

    int vend_offset = (int)fixed_len;
    int vend_len = data - vend_offset;
    const u_char *vend = paquet + vend_offset;

    int is_dhcp = 0;
    int dhcp_type = -1;
    struct in_addr requested_ip = {0};
    struct in_addr server_id = {0};
    struct in_addr subnet_mask = {0};
    struct in_addr router = {0};
    struct in_addr dns = {0};
    uint32_t lease_time = 0;

    if(vend_len >= 4 && vend[0] == 99 && vend[1] == 130 && vend[2] == 83 && vend[3] == 99) 
    {
        is_dhcp = 1;
        int i = 4;
        while(i < vend_len) 
        {
            uint8_t tag = vend[i];
            if(tag == TAG_PAD)
            {
                i++;
                continue;
            }
            if(tag == TAG_END) 
            {
                break;
            }
            if(i + 1 >= vend_len)
            {
                break;
            }
            uint8_t opt_len = vend[i + 1];
            if(i + 2 + opt_len > vend_len)
            {
                break;
            }

            const u_char *val = vend + i + 2;
            switch(tag) 
            {
                case TAG_DHCP_MSGTYPE:
                    if(opt_len >= 1) 
                    {
                        dhcp_type = val[0];
                    }
                    break;
                case TAG_REQ_ADDR:
                    if(opt_len >= 4) 
                    {
                        memcpy(&requested_ip, val, 4);
                    }
                    break;
                case TAG_SERVERID:
                    if(opt_len >= 4) 
                    {
                        memcpy(&server_id, val, 4);
                    }
                    break;
                case TAG_LEASETIME:
                    if(opt_len >= 4) 
                    {
                        uint32_t tmp = 0;
                        memcpy(&tmp, val, sizeof(tmp));
                        lease_time = ntohl(tmp);
                    }
                    break;
                case TAG_SUBNET_MASK:
                    if(opt_len >= 4) 
                    {
                        memcpy(&subnet_mask, val, 4);
                    }
                    break;
                case TAG_GATEWAY:
                    if(opt_len >= 4) 
                    {
                        memcpy(&router, val, 4);
                    }
                    break;
                case TAG_DOMAIN_SERVER:
                    if(opt_len >= 4) 
                    {
                        memcpy(&dns, val, 4);
                    }
                    break;
                default:
                    break;
            }
            i += 2 + opt_len;
        }
    }

    switch(verbosite) 
    {
        case 1:
            printf(" (%s) ", is_dhcp ? "DHCP" : "BOOTP");
            break;

        case 2:
            if(is_dhcp)
            {
                printf("[DHCP] : ");
                if(dhcp_type != -1)
                {
                    printf("%s", d_type(dhcp_type));
                } 
                else 
                {
                    printf("Message");
                }
            } 
            else
            {
                printf("[BOOTP] : xid 0x%08x", ntohl(bp->bp_xid));
            }

            if(requested_ip.s_addr != 0) 
            {
                char ip[INET_ADDRSTRLEN];
                inet_ntop(AF_INET, &requested_ip, ip, sizeof(ip));
                printf(" %s", ip);
            } 
            else if(bp->bp_yiaddr.s_addr != 0)
            {
                printf(" %s", yiaddr);
            }
            printf("\n");
            break;

        case 3:
            printf("\n===== %s =====\n", is_dhcp ? "DHCP" : "BOOTP");
            printf("Op: %s (%u)\n", bp->bp_op == BOOTREQUEST ? "Request" : bp->bp_op == BOOTREPLY ? "Reply" : "Inconnu", bp->bp_op);
            printf("Htype: %u  Hlen: %u  Hops: %u\n", bp->bp_htype, bp->bp_hlen, bp->bp_hops);
            printf("Xid: 0x%08x\n", ntohl(bp->bp_xid));
            printf("Seconds: %u  Flags: 0x%04x (Broadcast:%u)\n", ntohs(bp->bp_secs), ntohs(bp->bp_flags), (ntohs(bp->bp_flags) & 0x8000) != 0);
            printf("Client IP: %s\n", ciaddr);
            printf("Votre IP: %s\n", yiaddr);
            printf("Serveur IP: %s\n", siaddr);
            printf("Gateway: %s\n", giaddr);
            printf("Adresse client: ");
            hard_print(bp->bp_chaddr, bp->bp_hlen);
            printf("\n");

            char host[65];
            char file[129];
            champ_bootp(host, sizeof(host), bp->bp_sname, sizeof(bp->bp_sname));
            champ_bootp(file, sizeof(file), bp->bp_file, sizeof(bp->bp_file));
            if(host[0] != '\0')
            {
                printf("Nom serveur: %s\n", host);
            }
            if(file[0] != '\0') 
            {
                printf("Fichier boot: %s\n", file);
            }

            if(is_dhcp)
            {
                if(dhcp_type != -1)
                {
                    printf("DHCP: %s\n", d_type(dhcp_type));
                }
                if(lease_time != 0)
                {
                    printf("Lease: %us\n", lease_time);
                }

                char opt_ip[INET_ADDRSTRLEN];
                if(requested_ip.s_addr != 0) 
                {
                    inet_ntop(AF_INET, &requested_ip, opt_ip, sizeof(opt_ip));
                    printf("Requested IP: %s\n", opt_ip);
                }
                if(server_id.s_addr != 0) 
                {
                    inet_ntop(AF_INET, &server_id, opt_ip, sizeof(opt_ip));
                    printf("Server ID: %s\n", opt_ip);
                }
                if(subnet_mask.s_addr != 0) 
                {
                    inet_ntop(AF_INET, &subnet_mask, opt_ip, sizeof(opt_ip));
                    printf("Mask: %s\n", opt_ip);
                }
                if(router.s_addr != 0) 
                {
                    inet_ntop(AF_INET, &router, opt_ip, sizeof(opt_ip));
                    printf("Gateway opt: %s\n", opt_ip);
                }
                if(dns.s_addr != 0) 
                {
                    inet_ntop(AF_INET, &dns, opt_ip, sizeof(opt_ip));
                    printf("DNS: %s\n", opt_ip);
                }
            }
            break;
    }
}
