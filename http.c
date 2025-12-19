#include "analyseur.h"

int requet_taille(const u_char *paquet, int taille)
{
    if (paquet == NULL) return -1;

    const u_char CRLF[] = {0x0D, 0x0A, 0x0D, 0x0A};
    const u_char *tmp = memmem(paquet, taille, CRLF, sizeof(CRLF));

    if (tmp == NULL) return -1;

    return (int)(tmp - paquet);
}

int rep_header(const u_char *paquet, int taille)
{
    if (paquet == NULL) return -1;
    const char *signature = "HTTP/";
    const u_char *tmp = memmem(paquet, taille, signature, strlen(signature));

    if (tmp == NULL) return -1;

    return (int)(tmp - paquet);
}

void http_request(const u_char *paquet, int data, int verbosite)
{
    int taille = requet_taille(paquet, data);
    if (taille < 0) {
        printf("\n===== HTTP =====\n");
        printf("header illisible\n");
    }
    else
    { 
        char *requete = malloc((sizeof(char))*taille + 1);
        if (requete == NULL) {
            printf("erreur malloc http ligne 29");
            exit(EXIT_FAILURE);
        }
        
        memcpy(requete, paquet, (sizeof(char))*taille);
        requete[taille] = '\0';
        
        switch (verbosite) {
            case 1:
                printf(" (HTTP) ");
                break;
            case 2:
                printf("[HTTP] : ");
                for (int i = 0; 
                    (requete[i] != '\r') && (requete[i+1] != '\n'); 
                    i++)
                {
                    printf("%c", requete[i]);
                }
                printf("\n");
                break;
            
            case 3:
                printf("\n===== HTTP =====\n");
                printf("%s\n", requete);
                break;
        }
        
        
        free(requete);
    }
}


void http_rep(const u_char* paquet, int data, int verbosite)
{
    int position = rep_header(paquet, data);
    if (position >= 0) 
    {  
        const u_char* header = paquet + position;
        int taille = requet_taille(header, data);
        
        if (taille < 0) 
        {
            printf("\n===== HTTP =====\n");
            printf("header illisible\n");
        }
        else
        { 
            char *requete = malloc((sizeof(char))*taille + 1);
            if (requete == NULL) {
                printf("erreur malloc http ligne 29");
                exit(EXIT_FAILURE);
            }
            
            memcpy(requete, paquet, (sizeof(char))*taille);
            requete[taille] = '\0';
            switch (verbosite) {
                case 1:
                printf(" (HTTP) ");
                break;
                case 2:
                printf("[HTTP] : ");
                for (int i = 0; 
                    (requete[i] != '\r') && (requete[i+1] != '\n'); 
                    i++)
                    {
                        printf("%c", requete[i]);
                    }
                    printf("\n");
                    break;
                    
                case 3:
                printf("\n===== HTTP =====\n");
                printf("%s\n", requete);
                break;
            }
                
                
            free(requete);
        }
    } 
}
