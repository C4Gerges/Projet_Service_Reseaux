#include "analyseur.h"

struct smtp
{
    int msg;
    int position;
};

int smtp_ligne_taille(const u_char *paquet, int taille)
{
    if (paquet == NULL) return -1;

    const u_char CRLF[] = {0x0D, 0x0A};
    const u_char *tmp = memmem(paquet, taille, CRLF, sizeof(CRLF));

    if (tmp == NULL) return -1;

    return (int)(tmp - paquet);
}

struct smtp* cmd_extract(const u_char* paquet, int taille)
{
    struct smtp* res = malloc(sizeof(struct smtp));
    res->msg = -1;
    res->position = -1;
    const char *cmd [] = {
        "HELO",
        "EHLO",
        "MAIL",
        "RCPT",
        "DATA",
        "QUIT"
    };
    
    const u_char *tmp = NULL;
    for(int i = 0; i<6 ;i++)
    {
        if (tmp == NULL)
        {
            tmp = memmem(paquet, taille, cmd[i], strlen(cmd[i]));
            if(tmp != NULL) res->msg = i;
        }
        
    }
    if(tmp !=NULL) res->position = (int)(tmp - paquet);

    return res;
}

void affiche_cmd(char * cmd, int id)
{
    switch (id)
    {
    case 0:
        printf("HELO");
        break;
    case 1:
        printf("EHLO");
        break;
    case 2:
        for(int i=0; cmd[i-1]!= '>'; i++)
        {
            printf("%c",cmd[i]);
        }
        break;
    case 3:
        for(int i=0; cmd[i-1]!= '>'; i++)
        {
            printf("%c",cmd[i]);
        }
        break;
    case 4:
        printf("DATA");
        break;
    case 5:
        printf("QUIT");
        break;
    default:
        printf("Commande Inconnu");
        break;
    }
}


// static int smtp_code_reponse(const char *ligne, int taille)
// {
//     if (ligne == NULL || taille < 3) return -1;
//     if (!isdigit((unsigned char)ligne[0]) ||
//         !isdigit((unsigned char)ligne[1]) ||
//         !isdigit((unsigned char)ligne[2])) {
//         return -1;
//     }

//     return (ligne[0] - '0') * 100 + (ligne[1] - '0') * 10 + (ligne[2] - '0');
// }

void smtp_cmd(const u_char* paquet, int data, int verbosite)
{
    struct smtp* head = cmd_extract(paquet, data);
    if(head->position >= 0)
    {
        int ligne = smtp_ligne_taille(paquet, data);
        if (ligne < 0) {
            printf("\n===== SMTP =====\n");
            printf("header illisible\n");
            return;
        }
        
        char *cmd = malloc((sizeof(char)) * ligne + 1);
        if (cmd == NULL) {
            printf("erreur malloc smtp\n");
            exit(EXIT_FAILURE);
        }
        memcpy(cmd, paquet, (sizeof(char)) * ligne);
        cmd[ligne] = '\0';
        
        switch (verbosite)
        {
            case 1:
                printf(" (SMTP) ");
                break;
            case 2:
                printf("[SMTP]: ");
                affiche_cmd(cmd, head->msg);
                printf("\n");
                break;
                    
                break;
            case 3:
                printf("\n===== SMTP =====\n");
                break;
        }
        free(cmd);
    }
}

void smtp_rep(const u_char* paquet, int data, int verbosite)
{
     struct smtp* head = cmd_extract(paquet, data);
    if(head->position >= 0)
    {
        int ligne = smtp_ligne_taille(paquet, data);
        if (ligne < 0) {
            printf("\n===== SMTP =====\n");
            printf("header illisible\n");
            return;
        }
        
        char *cmd = malloc((sizeof(char)) * ligne + 1);
        if (cmd == NULL) {
            printf("erreur malloc smtp\n");
            exit(EXIT_FAILURE);
        }
        memcpy(cmd, paquet, (sizeof(char)) * ligne);
        cmd[ligne] = '\0';
        
        switch (verbosite)
        {
            case 1:
                printf(" (SMTP) ");
                break;
            case 2:
                printf("[SMTP]: ");
                affiche_cmd(cmd, head->msg);
                printf("\n");
                break;
                    
                break;
            case 3:
                printf("\n===== SMTP =====\n");
                break;
        }
        free(cmd);
    }
}