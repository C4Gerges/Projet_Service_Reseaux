#include "analyseur.h"

static int imap_ligne_taille(const u_char *paquet, int taille)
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


void tag_cmd_extract(const char *ligne, int len, char *tag, size_t tag_len, char *cmd, size_t cmd_len)
{
    size_t i = 0;
    size_t t = 0;
    if (tag_len > 0) {
        while (i < (size_t)len && ligne[i] != ' ' && ligne[i] != '\t' && t + 1 < tag_len) {
            tag[t++] = ligne[i];
            i++;
        }
        tag[t] = '\0';
    }

    while (i < (size_t)len && (ligne[i] == ' ' || ligne[i] == '\t')) {
        i++;
    }

    size_t c = 0;
    if (cmd_len > 0) {
        while (i < (size_t)len && ligne[i] != ' ' && ligne[i] != '\t' && c + 1 < cmd_len) {
            char ch = ligne[i];
            if (ch >= 'a' && ch <= 'z') {
                ch = (char)(ch - 32);
            }
            cmd[c++] = ch;
            i++;
        }
        cmd[c] = '\0';
    }
}

void affichage_imap(const char *buf, int len)
{
    for (int i = 0; i < len; i++) {
        if ((buf[i] != '\r') && (buf[i+1] != '\n'))
        {
            printf("%c", buf[i]);
        }
    }
}

void imap_request(const u_char *paquet, int data, int verbosite)
{
    int ligne = imap_ligne_taille(paquet, data);
    if (ligne >= 0) {
    
        
        char *requete = malloc((size_t)ligne + 1);
        if (requete == NULL) {
            printf("erreur malloc imap\n");
            exit(EXIT_FAILURE);
        }
        memcpy(requete, paquet, (size_t)ligne);
        requete[ligne] = '\0';
        
        char tag[32] = {0};
        char cmd[32] = {0};
        tag_cmd_extract(requete, ligne, tag, sizeof(tag), cmd, sizeof(cmd));
        
        switch (verbosite) {
            case 1:
            if (cmd[0] != '\0') {
                printf(" (IMAP) %s", cmd);
            } else {
                printf(" (IMAP) ");
            }
            break;
            
            case 2:
            printf("[IMAP]: ");
            affichage_imap(requete, ligne);
            printf("\n");
            break;
            
            case 3:
            printf("\n===== IMAP =====\n");
            if (tag[0] != '\0') {
                printf("Tag: %s\n", tag);
            }
            if (cmd[0] != '\0') {
                printf("Commande: %s\n", cmd);
            }
            printf("Ligne: ");
            affichage_imap(requete, ligne);
            printf("\n");
            
            break;
        }
        
        free(requete);
    }
}

void imap_rep(const u_char *paquet, int data, int verbosite)
{
    int ligne = imap_ligne_taille(paquet, data);
    if (ligne >= 0) {
       
        
        char *requete = malloc((size_t)ligne + 1);
        if (requete == NULL) {
            printf("erreur malloc imap\n");
            exit(EXIT_FAILURE);
        }
        memcpy(requete, paquet, (size_t)ligne);
        requete[ligne] = '\0';
        
        char tag[32] = {0};
        char status[32] = {0};
        tag_cmd_extract(requete, ligne, tag, sizeof(tag), status, sizeof(status));
        
        switch (verbosite) {
            case 1:
            if (status[0] != '\0') {
                printf(" (IMAP) %s", status);
            } else {
                printf(" (IMAP) ");
            }
            break;
            
            case 2:
            printf("[IMAP] ");
            affichage_imap(requete, ligne);
            printf("\n");
            break;
            
            case 3:
            printf("\n===== IMAP =====\n");
            if (tag[0] != '\0') {
                printf("Tag: %s\n", tag);
            }
            if (status[0] != '\0') {
                printf("Statut: %s\n", status);
            }
            printf("Ligne: ");
            affichage_imap(requete, ligne);
            printf("\n");
            break;
        }
        
        free(requete);
    }
}
