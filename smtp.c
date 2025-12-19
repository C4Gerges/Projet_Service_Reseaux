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

struct smtp* rep_extract(const u_char* paquet, int taille)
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
    
    const size_t cmd_count = sizeof(cmd) / sizeof(cmd[0]);
    const u_char *tmp = NULL;
    for(size_t i = 0; i < cmd_count; i++)
    {
        tmp = memmem(paquet, taille, cmd[i], strlen(cmd[i]));
        if(tmp != NULL)
        {
            res->msg = (int)i;
            break;
        }
    }
    if(tmp != NULL) res->position = (int)(tmp - paquet);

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
        printf("Commande DATA");
        break;
    case 5:
        printf("Commande QUIT");
        break;
    default:
        printf("Commande Inconnu");
        break;
    }
}

void affiche_rep(char * rep, int id)
{
    switch (id)
    {
    case 0:
        printf("101, Le serveur est incapable de se connecter.");
        break;
    case 1:
        printf("111, Connexion refusée ou l’impossibilité d’ouvrir un flux SMTP.");
        break;
    case 2:
        printf("211, Message d’état du système ou réponse d’aide.");
        break;
    case 3:
        printf("214, Message d'aide.");
        break;
    case 4:
        printf("220, Service prêt.");
        break;
    case 5:
        printf("221, Fermeture de la connexion SMTP.");
        break;
    case 6:
        printf("250, Action de messagerie effectuée.");
        break;
    case 7:
        printf("251, Utilisateur non local, le message sera redirigé.");
        break;
    case 8:
        printf("252, Impossible de vérifier l'utilisateur, message accepté.");
        break;
    case 9:
        printf("354, Début de la saisie du message (<CRLF>.<CRLF> pour terminer).");
        break;
    case 10:
        printf("420, Délai dépassé ou problème de connexion.");
        break;
    case 11:
        printf("421, Service indisponible, fermeture du canal de transmission.");
        break;
    case 12:
        printf("422, Boîte du destinataire saturée.");
        break;
    case 13:
        printf("431, Ressources serveur insuffisantes, réessayer plus tard.");
        break;
    case 14:
        printf("432, Transition d'authentification requise.");
        break;
    case 15:
        printf("441, Le serveur du destinataire ne répond pas.");
        break;
    case 16:
        printf("442, Connexion interrompue pendant la transmission.");
        break;
    case 17:
        printf("446, Trop de sauts ou boucle de routage détectée.");
        break;
    case 18:
        printf("447, Délai du serveur du destinataire dépassé, réessayer plus tard.");
        break;
    case 19:
        printf("449, Erreur de routage, nouvelle tentative recommandée.");
        break;
    case 20:
        printf("450, Action non effectuée : boîte aux lettres indisponible.");
        break;
    case 21:
        printf("451, Action abandonnée : erreur locale de traitement.");
        break;
    case 22:
        printf("471, Erreur du serveur de messagerie (souvent liée à l'anti-spam).");
        break;
    case 23:
        printf("500, Erreur de syntaxe, commande inconnue.");
        break;
    case 24:
        printf("502, Commande non implémentée.");
        break;
    case 25:
        printf("503, Mauvaise séquence de commandes.");
        break;
    case 26:
        printf("504, Paramètre de commande non implémenté.");
        break;
    case 27:
        printf("510, Adresse du destinataire invalide.");
        break;
    case 28:
        printf("511, Adresse du destinataire inexistante.");
        break;
    case 29:
        printf("512, Domaine du destinataire introuvable (DNS).");
        break;
    case 30:
        printf("513, Adresse du destinataire mal formée ou type incorrect.");
        break;
    case 31:
        printf("523, Message refusé (taille ou chiffrement requis).");
        break;
    case 32:
        printf("530, Authentification SMTP requise.");
        break;
    case 33:
        printf("541, Message refusé par le destinataire (souvent considéré comme spam).");
        break;
    case 34:
        printf("550, Action non effectuée : boîte aux lettres indisponible.");
        break;
    case 35:
        printf("551, Utilisateur non local.");
        break;
    case 36:
        printf("552, Action interrompue : quota dépassé.");
        break;
    case 37:
        printf("553, Nom de boîte aux lettres non autorisé.");
        break;
    case 38:
        printf("554, Transaction échouée.");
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
        if (ligne < 0) {
            printf("\n===== SMTP =====\n");
            printf("header illisible\n");
            free(head);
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
                affiche_cmd(cmd, head->msg);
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
            free(head);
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
                affiche_rep(rep, head->msg);
                printf("\n");
                break;
        }
        free(rep);
    }
    free(head);
}
