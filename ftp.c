#include "analyseur.h"
#include <ctype.h>

#define FTP_MAX_LINE 512
#define FTP_PREVIEW 32

static size_t ftp_line_length(const u_char* data)
{
    for (size_t i = 0; i < FTP_MAX_LINE; i++) {
        unsigned char c = data[i];
        if (c == '\r' || c == '\n' || c == '\0') {
            return i;
        }
    }
    return FTP_MAX_LINE;
}

static const char* ftp_response_desc(int code)
{
    switch (code) {
        case 110: return "Restart marker reply";
        case 120: return "Service ready in n minutes";
        case 125: return "Data connection open; transfer starting";
        case 150: return "File status OK; about to open data connection";
        case 200: return "Command OK";
        case 202: return "Command superfluous";
        case 211: return "System status";
        case 212: return "Directory status";
        case 213: return "File status";
        case 214: return "Help message";
        case 215: return "System type";
        case 220: return "Service ready";
        case 221: return "Service closing control connection";
        case 225: return "Data connection open";
        case 226: return "Closing data connection";
        case 227: return "Entering Passive Mode";
        case 229: return "Entering Extended Passive Mode";
        case 230: return "User logged in";
        case 250: return "Requested file action OK";
        case 257: return "Pathname created";
        case 331: return "User name OK, need password";
        case 332: return "Need account for login";
        case 350: return "Pending further information";
        case 421: return "Service not available";
        case 425: return "Can't open data connection";
        case 426: return "Connection closed; transfer aborted";
        case 450: return "Requested action not taken";
        case 451: return "Action aborted: local error";
        case 452: return "Insufficient storage space";
        case 500: return "Syntax error, command unrecognized";
        case 501: return "Syntax error in parameters";
        case 502: return "Command not implemented";
        case 503: return "Bad sequence of commands";
        case 504: return "Command not implemented for that parameter";
        case 530: return "Not logged in";
        case 532: return "Need account for storing files";
        case 550: return "Requested action not taken";
        case 551: return "Action aborted: page type unknown";
        case 552: return "Action aborted: storage allocation exceeded";
        case 553: return "Action not taken: file name not allowed";
        default:
            switch (code / 100) {
                case 1: return "Information";
                case 2: return "Succes";
                case 3: return "Action en attente";
                case 4: return "Erreur temporaire";
                case 5: return "Erreur permanente";
                default: return "Reponse FTP";
            }
    }
}

static const char* ftp_command_desc(const char* cmd)
{
    if (strcmp(cmd, "USER") == 0) return "Nom d'utilisateur";
    if (strcmp(cmd, "PASS") == 0) return "Mot de passe";
    if (strcmp(cmd, "ACCT") == 0) return "Compte";
    if (strcmp(cmd, "CWD")  == 0) return "Changer de dossier";
    if (strcmp(cmd, "CDUP") == 0) return "Dossier parent";
    if (strcmp(cmd, "QUIT") == 0) return "Deconnexion";
    if (strcmp(cmd, "PORT") == 0) return "Mode actif (adresse/port)";
    if (strcmp(cmd, "PASV") == 0) return "Mode passif";
    if (strcmp(cmd, "EPSV") == 0) return "Mode passif etendu";
    if (strcmp(cmd, "EPRT") == 0) return "Mode actif IPv6";
    if (strcmp(cmd, "TYPE") == 0) return "Type de transfert";
    if (strcmp(cmd, "STRU") == 0) return "Structure de fichier";
    if (strcmp(cmd, "MODE") == 0) return "Mode de transfert";
    if (strcmp(cmd, "RETR") == 0) return "Telechargement";
    if (strcmp(cmd, "STOR") == 0) return "Envoi de fichier";
    if (strcmp(cmd, "STOU") == 0) return "Envoi unique";
    if (strcmp(cmd, "APPE") == 0) return "Append sur fichier";
    if (strcmp(cmd, "LIST") == 0) return "Listing detaille";
    if (strcmp(cmd, "NLST") == 0) return "Listing simple";
    if (strcmp(cmd, "DELE") == 0) return "Suppression de fichier";
    if (strcmp(cmd, "RMD")  == 0) return "Suppression de dossier";
    if (strcmp(cmd, "MKD")  == 0) return "Creation de dossier";
    if (strcmp(cmd, "PWD")  == 0) return "Dossier courant";
    if (strcmp(cmd, "RNFR") == 0) return "Renommer (source)";
    if (strcmp(cmd, "RNTO") == 0) return "Renommer (destination)";
    if (strcmp(cmd, "REST") == 0) return "Reprise a l'offset";
    if (strcmp(cmd, "ABOR") == 0) return "Annuler transfert";
    if (strcmp(cmd, "SYST") == 0) return "Type de systeme";
    if (strcmp(cmd, "STAT") == 0) return "Statut";
    if (strcmp(cmd, "HELP") == 0) return "Aide";
    if (strcmp(cmd, "NOOP") == 0) return "No-op (keepalive)";
    if (strcmp(cmd, "FEAT") == 0) return "Fonctionnalites";
    if (strcmp(cmd, "AUTH") == 0) return "Auth TLS/SSL";
    if (strcmp(cmd, "PBSZ") == 0) return "Buffer protection";
    if (strcmp(cmd, "PROT") == 0) return "Protection du canal";
    return "Commande FTP";
}

static int ftp_parse_response(const u_char* data, size_t len, int* code, size_t* text_offset)
{
    if (len < 3 || !isdigit(data[0]) || !isdigit(data[1]) || !isdigit(data[2])) {
        return 0;
    }
    *code = (data[0] - '0') * 100 + (data[1] - '0') * 10 + (data[2] - '0');
    size_t offset = 3;
    if (offset < len && (data[offset] == ' ' || data[offset] == '-')) {
        offset++;
    }
    while (offset < len && data[offset] == ' ') {
        offset++;
    }
    *text_offset = offset;
    return 1;
}

static int ftp_parse_command(const u_char* data, size_t len, char* cmd, size_t cmd_len, size_t* arg_offset)
{
    size_t i = 0;
    while (i < len && i + 1 < cmd_len && isalpha(data[i])) {
        cmd[i] = (char) toupper(data[i]);
        i++;
    }
    cmd[i] = '\0';
    *arg_offset = i;
    return i > 0;
}

static void ftp_print_text(const u_char* data, size_t len)
{
    for (size_t i = 0; i < len; i++) {
        unsigned char c = data[i];
        if (c == '\r' || c == '\n') {
            continue;
        }
        if (isprint(c) || c == '\t') {
            printf("%c", c);
        } else {
            printf("\\x%02x", c);
        }
    }
}

static void ftp_print_preview(const u_char* data)
{
    printf("Apercu: ");
    for (size_t i = 0; i < FTP_PREVIEW; i++) {
        unsigned char c = data[i];
        if (c == '\r') {
            printf("\\r");
        } else if (c == '\n') {
            printf("\\n");
        } else if (isprint(c)) {
            printf("%c", c);
        } else {
            printf("\\x%02x", c);
        }
    }
    printf("\n");
}

void ftp(const u_char* paquet, int verbosite)
{
    if (paquet == NULL) {
        return;
    }

    size_t line_len = ftp_line_length(paquet);
    int code = 0;
    size_t text_offset = 0;
    int is_response = ftp_parse_response(paquet, line_len, &code, &text_offset);

    char cmd[8];
    size_t arg_offset = 0;
    int is_command = (!is_response) && ftp_parse_command(paquet, line_len, cmd, sizeof(cmd), &arg_offset);

    while (is_command && arg_offset < line_len && paquet[arg_offset] == ' ') {
        arg_offset++;
    }
    size_t arg_len = is_command && arg_offset < line_len ? line_len - arg_offset : 0;

    switch (verbosite) {
        case 1:
            if (is_response) {
                printf(" (FTP) %d", code);
            } else if (is_command) {
                printf(" (FTP) %s", cmd);
            } else {
                printf(" (FTP) ");
            }
            break;

        case 2:
            if (is_response) {
                printf("[FTP] : reponse %d (%s)\n", code, ftp_response_desc(code));
            } else if (is_command) {
                printf("[FTP] : commande %s", cmd);
                if (arg_len > 0) {
                    printf(" ");
                    size_t to_print = arg_len > 40 ? 40 : arg_len;
                    ftp_print_text(paquet + arg_offset, to_print);
                    if (arg_len > to_print) {
                        printf("...");
                    }
                }
                printf("\n");
            } else {
                printf("[FTP] : donnees (apercu %u octets)\n", FTP_PREVIEW);
                ftp_print_preview(paquet);
            }
            break;

        case 3:
            printf("\n===== FTP =====\n");
            if (is_response) {
                printf("Type: Reponse serveur\n");
                printf("Code: %d (%s)\n", code, ftp_response_desc(code));
                if (text_offset < line_len) {
                    printf("Texte: ");
                    ftp_print_text(paquet + text_offset, line_len - text_offset);
                    printf("\n");
                }
            } else if (is_command) {
                printf("Type: Commande client\n");
                printf("Commande: %s\n", cmd);
                printf("Description: %s\n", ftp_command_desc(cmd));
                if (arg_len > 0) {
                    printf("Argument: ");
                    ftp_print_text(paquet + arg_offset, arg_len);
                    printf("\n");
                }
            } else {
                printf("Type: Flux de donnees ou contenu binaire\n");
                ftp_print_preview(paquet);
            }
            break;
    }
}
