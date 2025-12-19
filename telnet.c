#include "analyseur.h"

#define TELNET_SE    240
#define TELNET_NOP   241
#define TELNET_DM    242
#define TELNET_BRK   243
#define TELNET_IP    244
#define TELNET_AO    245
#define TELNET_AYT   246
#define TELNET_EC    247
#define TELNET_EL    248
#define TELNET_GA    249
#define TELNET_SB    250
#define TELNET_WILL  251
#define TELNET_WONT  252
#define TELNET_DO    253
#define TELNET_DONT  254
#define TELNET_IAC   255

const char* telnet_cmd(u_char cmd)
{
    switch (cmd) 
    {
        case TELNET_SE:   return "SE";
        case TELNET_NOP:  return "NOP";
        case TELNET_DM:   return "Data Mark";
        case TELNET_BRK:  return "Break";
        case TELNET_IP:   return "Interrupt Process";
        case TELNET_AO:   return "Abort Output";
        case TELNET_AYT:  return "Are You There";
        case TELNET_EC:   return "Erase Character";
        case TELNET_EL:   return "Erase Line";
        case TELNET_GA:   return "Go Ahead";
        case TELNET_SB:   return "SB";
        case TELNET_WILL: return "WILL";
        case TELNET_WONT: return "WONT";
        case TELNET_DO:   return "DO";
        case TELNET_DONT: return "DONT";
        case TELNET_IAC:  return "IAC";
        default:          return "Inconnu";
    }
}

const char* telnet_option(u_char opt)
{
    switch (opt) 
    {
        case 0:  return "Binary";
        case 1:  return "Echo";
        case 3:  return "Suppress Go Ahead";
        case 5:  return "Status";
        case 6:  return "Timing Mark";
        case 24: return "Terminal Type";
        case 31: return "Window Size";
        case 32: return "Terminal Speed";
        case 33: return "Remote Flow Control";
        case 34: return "Linemode";
        case 36: return "Environment";
        default: return "Option";
    }
}

int is_commande(const u_char p)
{
    return p == TELNET_IAC;
}

int traite_commande(const u_char* paquet, int data)
{
    if (paquet == NULL || data <= 0) 
    {
        return 0;
    }

    if (data < 2) 
    {
        return 1;
    }

    u_char cmd = paquet[1];

    if (cmd == TELNET_WILL || cmd == TELNET_WONT || cmd == TELNET_DO   || cmd == TELNET_DONT) 
    {
        if (data >= 3) 
        {
            u_char opt = paquet[2];
            printf(" [%s %s]", telnet_cmd(cmd), telnet_option(opt));
            return 3;
        }
        return data;
    }

    if (cmd == TELNET_SB) 
    {
        if (data < 3)
        {
            return data;
        }
        u_char opt = paquet[2];
        int i = 3;
        while (i + 1 < data) 
        {
            if (paquet[i] == TELNET_IAC && paquet[i + 1] == TELNET_SE) 
            {
                i += 2;
                break;
            }
            i++;
        }
        int len = i >= 3 ? i - 3 : 0;
        printf(" [SB %s (%d octets)]", telnet_option(opt), len);
        return i <= data ? i : data;
    }

    printf(" [%s]", telnet_cmd(cmd));
    return 2;
}

void telnet_analyse(const u_char* paquet, int data )
{
    int i = 0;
    char *requete = malloc((sizeof(char))*data + 1);
    if (requete == NULL) 
    {
        printf("erreur malloc telnet ligne 65");
        exit(EXIT_FAILURE);
    }
        
    memcpy(requete, paquet, (sizeof(char))*data);
    requete[data] = '\0';
        
    while(i<data)
    {
        if(is_commande(paquet[i]))
        {
            int avance = traite_commande(paquet + i, data - i);
            if (avance <= 0) 
            {
                avance = 1;
            }
            i += avance;
        }
        else
        {
            if(requete[i]=='\n')
                printf("\\n");
            else if (requete[i]=='\r')
                printf("\\r");
            else
                printf("%c", requete[i]);
            i++;
        }   
    }
    free(requete);
}

void telnet(const u_char* paquet, int data, int verbosite)
{
    switch (verbosite)
    {
        case 1:
            printf(" (Telnet) ");
            break;
        
        case 2:
            printf("[Telnet] :");
            telnet_analyse(paquet, data);
            break;

        case 3:
            printf("\n===== telnet =====\n"); 
            telnet_analyse(paquet, data);
            break;
    }

    
}
