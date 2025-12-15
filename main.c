#include "analyseur.h"

static void usage(const char *progname)
{
    fprintf(stderr, "Usage: %s -i <interface> | -o <fichier pcap>\n", progname);
    exit(EXIT_FAILURE);
}

void print_mac(u_char *addr)
{
    for (int i = 0; i < 6; i++) {
        printf("%02x", addr[i]);
        if (i < 5){
            printf(":");
       }
    }
}

int main(int argc, char* argv[])
{
    struct bpf_program bpf;
    char filtre[256] = "";
    bpf_u_int32 net = 0;

    int opt;
    struct param arg = {0};

    const char *interface = NULL;
    const char *fichier = NULL;
    char errbuf[PCAP_ERRBUF_SIZE];

     while ((opt = getopt(argc, argv, "i:o:f:v:")) != -1) {
        switch (opt) {
            case 'i':
                interface = optarg;
                break;

            case 'o':
                fichier = optarg;
                break;

            case 'f': 
                strncpy(filtre, optarg, sizeof(filtre)-1);
                filtre[sizeof(filtre)-1] = '\0';
                break;

            case 'v': 
                arg.v = atoi(optarg);
                if (arg.v < 1 || arg.v > 3) {
                    fprintf(stderr, "Erreur : -v doit être 1, 2 ou 3\n");
                    usage(argv[0]);
                }

                break;

            default:
                usage(argv[0]);
        }
    }

    if ((interface == NULL && fichier == NULL) ||
        (interface != NULL && fichier != NULL)) {
        usage(argv[0]);
    }

    
    pcap_t *handler = NULL;
    if (interface != NULL) {
        handler = pcap_open_live(interface, 262144, 1, 1000, errbuf);
    } else {
        handler = pcap_open_offline(fichier, errbuf);
    }

    if (handler == NULL) {
        fprintf(stderr, "Erreur pcap: %s\n", errbuf);
        return EXIT_FAILURE;
    }

    if (strlen(filtre) != 0)
    {

        if (pcap_compile(handler, &bpf, filtre, 0, net) == -1) {
            fprintf(stderr, "Erreur pcap_compile: %s\n", pcap_geterr(handler));
            return 1;
        }
        
        if (pcap_setfilter(handler, &bpf) == -1) {
            fprintf(stderr, "Erreur pcap_setfilter: %s\n", pcap_geterr(handler));
            return 1;
        }
    }

    pcap_loop(handler, -1, analyse_ethernet, (u_char*)&arg);
    pcap_close(handler);
    return 0;
}
