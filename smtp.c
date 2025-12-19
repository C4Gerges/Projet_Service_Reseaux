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
        "QUIT",
        "RSET",
        "VRFY",
        "NOOP",
        "TURN",
        "EXPN",
        "HELP",
        "SEND",
        "SOML",
        "SAML",
        "AUTH",
        "USER",
        "LOGIN",
        "PASS",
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

struct smtp* rep_extract(const u_char* paquet, int data)
{
    struct smtp* res = malloc(sizeof(struct smtp));
    res->msg = -1;
    res->position = -1;
    const char *cmd [] = {
        "101",
        "111",
        "211",
        "214",
        "220",
        "221",
        "250",
        "251",
        "252",
        "354",
        "420",
        "421",
        "422",
        "431",
        "432",
        "441",
        "442",
        "446",
        "447",
        "449",
        "450",
        "451",
        "471",
        "500",
        "502",
        "503",
        "504",
        "510",
        "511",
        "512",
        "513",
        "523",
        "530",
        "541",
        "550",
        "551",
        "552",
        "553",
        "554"
    };
    
    const size_t taille = sizeof(cmd) / sizeof(cmd[0]);
    const u_char *tmp = NULL;
    for(size_t i = 0; i < taille; i++)
    {
        tmp = memmem(paquet, data, cmd[i], strlen(cmd[i]));
        if(tmp != NULL)
        {
            res->msg = (int)i;
            break;
        }
    }
    if(tmp != NULL) res->position = (int)(tmp - paquet);

    return res;
}


void affiche_cmd(char *cmd, int id)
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
        printf("MAIL FROM");
        break;
    case 3:
        printf("RCPT TO");
        break;
    case 4:
        printf("DATA");
        break;
    case 5:
        printf("QUIT");
        break;
    case 6:
        printf("RSET");
        break;
    case 7:
        printf("VRFY");
        break;
    case 8:
        printf("NOOP");
        break;
    case 9:
        printf("TURN");
        break;
    case 10:
        printf("EXPN");
        break;
    case 11:
        printf("HELP");
        break;
    case 12:
        printf("SEND");
        break;
    case 13:
        printf("SOML");
        break;
    case 14:
        printf("SAML");
        break;
    case 15:
        printf("AUTH");
        break;
    case 16:
        printf("USER");
        break;
    case 17:
        printf("LOGIN");
        break;
    case 18:
        printf("PASS");
        break;
    
    default:
        if (id >= 0) {
            printf("Commande %d: %s", id, cmd);
        } else {
            printf("%s", cmd);
        }
        break;
    }
}

void affiche_rep(char * rep, int id)
{
    switch (id)
    {
    case 0:
        printf("101");
        break;
    case 1:
        printf("111");
        break;
    case 2:
        printf("211");
        break;
    case 3:
        printf("214");
        break;
    case 4:
        printf("220");
        break;
    case 5:
        printf("221");
        break;
    case 6:
        printf("250");
        break;
    case 7:
        printf("251");
        break;
    case 8:
        printf("252");
        break;
    case 9:
        printf("354");
        break;
    case 10:
        printf("420");
        break;
    case 11:
        printf("421");
        break;
    case 12:
        printf("422");
        break;
    case 13:
        printf("431");
        break;
    case 14:
        printf("432");
        break;
    case 15:
        printf("441");
        break;
    case 16:
        printf("442");
        break;
    case 17:
        printf("446");
        break;
    case 18:
        printf("447.");
        break;
    case 19:
        printf("449");
        break;
    case 20:
        printf("450");
        break;
    case 21:
        printf("451");
        break;
    case 22:
        printf("471");
        break;
    case 23:
        printf("500");
        break;
    case 24:
        printf("502");
        break;
    case 25:
        printf("503");
        break;
    case 26:
        printf("504");
        break;
    case 27:
        printf("510");
        break;
    case 28:
        printf("511");
        break;
    case 29:
        printf("512");
        break;
    case 30:
        printf("513");
        break;
    case 31:
        printf("523");
        break;
    case 32:
        printf("530");
        break;
    case 33:
        printf("541");
        break;
    case 34:
        printf("550");
        break;
    case 35:
        printf("551");
        break;
    case 36:
        printf("552");
        break;
    case 37:
        printf("553");
        break;
    case 38:
        printf("554");
        break;
    
    default:
        if (id > 0) {
            printf("Reponse %d: %s", id, rep);
        } else {
            printf("%s", rep);
        }
        break;
    }
}

void smtp_cmd(const u_char* paquet, int data, int verbosite)
{
    struct smtp* head = cmd_extract(paquet, data);
    if(head->position >= 0)
    {
        int ligne = smtp_ligne_taille(paquet, data);
        if (ligne < 0) 
        {
            printf("\n===== SMTP =====\n");
            printf("header illisible\n");
            return;
        }
        
        char *cmd = malloc((sizeof(char)) * ligne + 1);
        if (cmd == NULL)
        {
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
                printf("%s", cmd);
                printf("\n");
                break;
        }
        free(cmd);
    }
    free(head);
}

void smtp_rep(const u_char* paquet, int data, int verbosite)
{
    struct smtp* head = rep_extract(paquet, data);
    if(head->position >= 0)
    {
        int ligne = smtp_ligne_taille(paquet, data);
        if (ligne < 0) {
            printf("\n===== SMTP =====\n");
            printf("header illisible\n");
            return;
        }
        
        char *rep = malloc((sizeof(char)) * ligne + 1);
        if (rep == NULL) {
            printf("erreur malloc smtp\n");
            exit(EXIT_FAILURE);
        }
        memcpy(rep, paquet, (sizeof(char)) * ligne);
        rep[ligne] = '\0';
        
        switch (verbosite)
        {
            case 1:
                printf(" (SMTP) ");
                break;
            case 2:
                printf("[SMTP]: ");
                affiche_rep(rep, head->msg);
                printf("\n");
                break;
                    
                break;
            case 3:
                printf("\n===== SMTP =====\n");
                printf("%s", rep);
                printf("\n");
                break;
        }
        free(rep);
    }
    free(head);
}
