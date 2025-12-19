#include "analyseur.h"

static int pop_ligne_taille(const u_char *paquet, int taille)
{
    if (paquet == NULL || taille <= 0) return -1;

    const u_char CRLF[] = {0x0D, 0x0A};
    const u_char *tmp = memmem(paquet, taille, CRLF, sizeof(CRLF));
    if (tmp != NULL) {
        return (int)(tmp - paquet);
    }

    const u_char *lf = memchr(paquet, '\n', (size_t)taille);
    if (lf != NULL) {
        return (int)(lf - paquet);
    }

    return -1;
}

void pop_extract(const char *ligne, int len, char *token, size_t token_len)
{
    size_t i = 0;
    while (i < (size_t)len && (ligne[i] == ' ' || ligne[i] == '\t')) 
    {
        i++;
    }

    size_t t = 0;
    while (i < (size_t)len && ligne[i] != ' ' && ligne[i] != '\t' && t + 1 < token_len) 
    {
        char ch = ligne[i];
        if (ch >= 'a' && ch <= 'z') 
        {
            ch = (char)(ch - 32);
        }
        token[t++] = ch;
        i++;
    }
    token[t] = '\0';
}

void affichage_pop(const char *buf, int len)
{
    for (int i = 0; i < len; i++) 
    {
        if ((buf[i] != '\r') && (buf[i+1] != '\n'))
        {
            printf("%c", buf[i]);
        }
    }
}

int is_command(const u_char* req, int data)
{
    int res = 0;

    const char *cmd[] = 
    {
        "USER",
        "PASS",
        "STAT",
        "LIST",
        "RETR",
        "DELE",
        "NOOP",
        "RSET",
        "QUIT",
        "TOP",
        "UIDL",
        "CAPA",
        "STLS",
        "APOP",
        "OK",
        "ERR"
    };
    const size_t taille = sizeof(cmd) / sizeof(cmd[0]);
    const u_char *tmp = NULL;
    for(size_t i = 0; i < taille; i++)
    {
        tmp = memmem(req, data, cmd[i], strlen(cmd[i]));
        if(tmp != NULL)
        {
            res = 1;
            break;
        }
    }
    return res;
}

void pop_request(const u_char *paquet, int data, int verbosite)
{
    int ligne = pop_ligne_taille(paquet, data);
    if (ligne >= 0) 
    {
        if(is_command(paquet, data))
        {
            char *requete = malloc((size_t)ligne + 1);
            if (requete == NULL) 
            {
                printf("erreur malloc pop\n");
                exit(EXIT_FAILURE);
            }
            memcpy(requete, paquet, (size_t)ligne);
            requete[ligne] = '\0';
            
            char cmd[32] = {0};
            pop_extract(requete, ligne, cmd, sizeof(cmd));
            
            
            switch (verbosite) {
                case 1:
                    printf(" (POP3) ");
                    break;
                
                case 2:
                    printf("[POP3]: ");
                    affichage_pop(requete, ligne);
                    printf("\n");
                    break;
                
                case 3:
                printf("\n===== POP3 =====\n");
                if (cmd[0] != '\0') 
                {
                    printf("Commande: %s\n", cmd);
                }
                printf("Ligne: ");
                affichage_pop(requete, ligne);
                printf("\n");
                break;
            }
            
            free(requete);
        }
    }
}

void pop_rep(const u_char *paquet, int data, int verbosite)
{
    int ligne = pop_ligne_taille(paquet, data);
    if (ligne >= 0) {
        
        if(is_command(paquet, data))
        {
        char *requete = malloc((size_t)ligne + 1);
            if (requete == NULL) {
                printf("erreur malloc pop\n");
                exit(EXIT_FAILURE);
            }
            memcpy(requete, paquet, (size_t)ligne);
            requete[ligne] = '\0';
            
            char status[32] = {0};
            pop_extract(requete, ligne, status, sizeof(status));
            
            
            switch (verbosite) {
                case 1:
                    printf(" (POP3) ");
                    break;
                
                case 2:
                    printf("[POP3]: ");
                    affichage_pop(requete, ligne);
                    printf("\n");
                    break;
                
                case 3:
                    printf("\n===== POP3 =====\n");
                    if (status[0] != '\0') 
                    {
                        printf("Statut: %s\n", status);
                    }
                    printf("Ligne: ");
                    affichage_pop(requete, ligne);
                    printf("\n");
                    break;
            }
            free(requete);
        }
    }
}
