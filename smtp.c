#include "analyseur.h"

static int smtp_ligne_taille(const u_char *paquet, int taille)
{
    if (paquet == NULL) return -1;

    const u_char CRLF[] = {0x0D, 0x0A};
    const u_char *tmp = memmem(paquet, taille, CRLF, sizeof(CRLF));

    if (tmp == NULL) return -1;

    return (int)(tmp - paquet);
}

static void smtp_print_text(const char *buf, int len)
{
    for (int i = 0; i < len; i++) {
        unsigned char c = (unsigned char)buf[i];
        if (c == '\r' || c == '\n') continue;
        if (isprint(c) || c == '\t') {
            printf("%c", c);
        } else {
            printf("\\x%02x", c);
        }
    }
}

static void smtp_extract_email(const char *arg, char *dest, size_t dest_len)
{
    if (dest_len == 0) return;
    dest[0] = '\0';
    if (arg == NULL) return;

    while (*arg && isspace((unsigned char)*arg)) arg++;
    if (strncasecmp(arg, "FROM:", 5) == 0 || strncasecmp(arg, "TO:", 3) == 0) {
        const char *colon = strchr(arg, ':');
        if (colon != NULL) {
            arg = colon + 1;
        }
    }
    while (*arg && isspace((unsigned char)*arg)) arg++;

    const char *start = strchr(arg, '<');
    const char *end = NULL;
    if (start != NULL) {
        start++;
        end = strchr(start, '>');
    } else {
        start = arg;
        size_t len = strcspn(start, " \r\n");
        end = start + len;
    }

    size_t copy_len = (size_t)(end - start);
    if (copy_len >= dest_len) copy_len = dest_len - 1;
    memcpy(dest, start, copy_len);
    dest[copy_len] = '\0';
}

static int smtp_code_reponse(const char *ligne, int taille)
{
    if (ligne == NULL || taille < 3) return -1;
    if (!isdigit((unsigned char)ligne[0]) ||
        !isdigit((unsigned char)ligne[1]) ||
        !isdigit((unsigned char)ligne[2])) {
        return -1;
    }

    return (ligne[0] - '0') * 100 + (ligne[1] - '0') * 10 + (ligne[2] - '0');
}

static void smtp_request_detail(const char *cmd, const char *arg, int arg_len, int verbosite)
{
    char email[256];
    smtp_extract_email(arg, email, sizeof(email));
    int is_mail = (strcmp(cmd, "MAIL") == 0);
    int is_rcpt = (strcmp(cmd, "RCPT") == 0);

    switch (verbosite) {
        case 1:
            if (is_mail && email[0] != '\0') {
                printf(" (SMTP) MAIL FROM <%s>", email);
            } else if (is_rcpt && email[0] != '\0') {
                printf(" (SMTP) RCPT TO <%s>", email);
            } else {
                printf(" (SMTP) ");
            }
            break;

        case 2:
            if (is_mail) {
                printf("[SMTP-REQ] MAIL FROM: <%s>\n", email[0] ? email : "?");
            } else if (is_rcpt) {
                printf("[SMTP-REQ] RCPT TO: <%s>\n", email[0] ? email : "?");
            } else {
                printf("[SMTP-REQ] ");
                printf("%s", cmd);
                if (arg != NULL && arg_len > 0) {
                    printf(" ");
                    smtp_print_text(arg, arg_len);
                }
                printf("\n");
            }
            break;

        case 3:
            printf("\n===== SMTP Request =====\n");
            printf("Commande: %s\n", cmd);
            if (is_mail) {
                printf("Expediteur: %s\n", email[0] ? email : "(inconnu)");
            } else if (is_rcpt) {
                printf("Destinataire: %s\n", email[0] ? email : "(inconnu)");
            } else if (arg != NULL && arg_len > 0) {
                printf("Argument: ");
                smtp_print_text(arg, arg_len);
                printf("\n");
            }
            break;
    }
}

void smtp_request(const u_char* paquet, int data, int verbosite)
{
    int ligne = smtp_ligne_taille(paquet, data);
    if (ligne < 0) {
        if (verbosite == 3) {
            printf("\n===== SMTP Request =====\n");
            printf("header illisible\n");
        }
        return;
    }

    char *requete = malloc((sizeof(char)) * ligne + 1);
    if (requete == NULL) {
        printf("erreur malloc smtp\n");
        exit(EXIT_FAILURE);
    }
    memcpy(requete, paquet, (sizeof(char)) * ligne);
    requete[ligne] = '\0';

    char cmd[16] = {0};
    int i = 0;
    while (i < ligne && !isspace((unsigned char)requete[i]) && i < (int)sizeof(cmd) - 1) {
        cmd[i] = (char)toupper((unsigned char)requete[i]);
        i++;
    }
    cmd[i] = '\0';

    const char *arg = requete + i;
    while ((arg - requete) < ligne && isspace((unsigned char)*arg)) arg++;

    int arg_len = ligne - (int)(arg - requete);
    if (arg_len < 0) arg_len = 0;

    smtp_request_detail(cmd, arg, arg_len, verbosite);

    if (verbosite == 3) {
        int header_len = ligne + 2; // +CRLF
        if (data > header_len) {
            const u_char *payload = paquet + header_len;
            int payload_len = data - header_len;
            if (payload_len > 0) {
                printf("Contenu (apercu): ");
                int preview = payload_len > 80 ? 80 : payload_len;
                smtp_print_text((const char*)payload, preview);
                if (payload_len > preview) printf("...");
                printf("\n");
            }
        }
    }

    free(requete);
}

void smtp_response(const u_char* paquet, int data, int verbosite)
{
    int ligne = smtp_ligne_taille(paquet, data);
    if (ligne < 0) {
        if (verbosite == 3) {
            printf("\n===== SMTP Response =====\n");
            printf("header illisible\n");
        }
        return;
    }

    char *requete = malloc((sizeof(char)) * ligne + 1);
    if (requete == NULL) {
        printf("erreur malloc smtp\n");
        exit(EXIT_FAILURE);
    }
    memcpy(requete, paquet, (sizeof(char)) * ligne);
    requete[ligne] = '\0';

    int code = smtp_code_reponse(requete, ligne);
    const char *texte = requete + 3;
    if (ligne > 3 && (texte[0] == ' ' || texte[0] == '-')) texte++;
    while ((texte - requete) < ligne && isspace((unsigned char)*texte)) texte++;
    int texte_len = ligne - (int)(texte - requete);

    switch (verbosite) {
        case 1:
            if (code >= 0) printf(" (SMTP) %d", code);
            else printf(" (SMTP) ");
            break;

        case 2:
            if (code >= 0) {
                printf("[SMTP-RESP] code %d", code);
                if (texte_len > 0) {
                    printf(" : ");
                    smtp_print_text(texte, texte_len);
                }
                printf("\n");
            } else {
                printf("[SMTP-RESP] ");
                smtp_print_text(requete, ligne);
                printf("\n");
            }
            break;

        case 3:
            printf("\n===== SMTP Response =====\n");
            if (code >= 0) {
                printf("Code: %d\n", code);
            } else {
                printf("Code: (indetermine)\n");
            }
            if (texte_len > 0) {
                printf("Texte: ");
                smtp_print_text(texte, texte_len);
                printf("\n");
            }
            break;
    }

    free(requete);
}
