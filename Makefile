CC = gcc
CFLAGS = -Wall -Wextra -std=c11
LDFLAGS = -lpcap

SRC = main.c ethernet.c ip.c arp.c udp.c dns.c icmp.c tcp.c ftp.c http.c smtp.c imap.c pop.c telnet.c bootp.c
OBJ = $(SRC:.c=.o)
EXEC = analyseur

all: $(EXEC)

$(EXEC): $(OBJ)
	$(CC) $(CFLAGS) -o $(EXEC) $(OBJ) $(LDFLAGS)

%.o: %.c analyseur.h
	$(CC) $(CFLAGS) -c $< -o $@

clean:
	rm -f $(OBJ)
	rm -f $(EXEC)
