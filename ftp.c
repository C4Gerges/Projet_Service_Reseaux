#include "analyseur.h"

void ftp_cmd(const u_char *paquet, int data, int verbosite)
{
    char *contenu = malloc((size_t)data + 1);
    if (contenu == NULL) {
        printf("erreur malloc ftp\n");
        exit(EXIT_FAILURE);
    }
    memcpy(contenu, paquet, (size_t)data);
    contenu[data] = '\0';


    switch (verbosite) {
        case 1:
            printf(" (FTP) ");
            break;
        case 2:
            printf("[FTP]: ");
            for (int i = 0; 
                (contenu[i] != '\r') || (contenu[i] != '\n') || (contenu[i] != ' '); 
                i++)
                {
                    printf("%c", contenu[i]);
                }
            printf("\n");
            break;
        case 3:
            printf("\n===== FTP =====\n");
            printf("%s", contenu);
            printf("\n");
            break;
    }

    free(contenu);
}

void ftp_rep(const u_char *paquet, int data, int verbosite)
{
    char *contenu = malloc((size_t)data + 1);
    if (contenu == NULL) {
        printf("erreur malloc ftp\n");
        exit(EXIT_FAILURE);
    }
    memcpy(contenu, paquet, (size_t)data);
    contenu[data] = '\0';


    switch (verbosite) {
        case 1:
            printf(" (FTP) ");
            break;
        case 2:
            printf("[FTP]: ");
            for (int i = 0; (contenu[i] != '\r'); i++)
            {
                printf("%c", contenu[i]);
            }
            printf("\n");
            break;
        case 3:
            printf("\n===== FTP =====\n");
            printf("%s", contenu);
            printf("\n");
            break;
    }

    free(contenu);
}
