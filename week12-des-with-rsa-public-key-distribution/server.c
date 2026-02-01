#include <arpa/inet.h>
#include <netinet/in.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#define PORT 8080
#define BUFFER_SIZE 4096

int main() {
  int server_socket, client_a_socket, client_b_socket;
  struct sockaddr_in server_addr, client_addr;
  socklen_t client_addr_len = sizeof(client_addr);
  char buffer[BUFFER_SIZE];
  int bytes_received;

  server_socket = socket(AF_INET, SOCK_STREAM, 0);
  if (server_socket == -1) {
    perror("socket creation failed");
    exit(EXIT_FAILURE);
  }

  int opt = 1;
  if (setsockopt(server_socket, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt)) <
      0) {
    perror("setsockopt failed");
    exit(EXIT_FAILURE);
  }

  server_addr.sin_family = AF_INET;
  server_addr.sin_addr.s_addr = INADDR_ANY;
  server_addr.sin_port = htons(PORT);

  if (bind(server_socket, (struct sockaddr *)&server_addr,
           sizeof(server_addr)) < 0) {
    perror("bind failed");
    exit(EXIT_FAILURE);
  }

  if (listen(server_socket, 2) < 0) {
    perror("listen failed");
    exit(EXIT_FAILURE);
  }

  printf("Server berjalan di port %d...\n", PORT);
  printf("Menunggu Client B (Sinta, penerima) untuk terhubung...\n");
  client_b_socket =
      accept(server_socket, (struct sockaddr *)&client_addr, &client_addr_len);
  if (client_b_socket < 0) {
    perror("accept client B failed");
    exit(EXIT_FAILURE);
  }
  printf("Server: Client B (Sinta) terhubung.\n");

  memset(buffer, 0, BUFFER_SIZE);
  bytes_received = recv(client_b_socket, buffer, BUFFER_SIZE - 1, 0);
  if (bytes_received <= 0) {
    printf("Server: Client B terputus saat mengirim public key.\n");
    close(client_b_socket);
    exit(EXIT_FAILURE);
  }

  char sinta_pubkey_pem[BUFFER_SIZE];
  strncpy(sinta_pubkey_pem, buffer, sizeof(sinta_pubkey_pem));
  printf("Server: Public key Sinta diterima dan disimpan.\n");

  printf("Menunggu Client A (Budi, pengirim) untuk terhubung...\n");
  client_a_socket =
      accept(server_socket, (struct sockaddr *)&client_addr, &client_addr_len);
  if (client_a_socket < 0) {
    perror("accept client A failed");
    exit(EXIT_FAILURE);
  }
  printf("Server: Client A (Budi) terhubung.\n");

  if (send(client_a_socket, sinta_pubkey_pem, strlen(sinta_pubkey_pem), 0) <
      0) {
    perror("send pubkey to A failed");
    exit(EXIT_FAILURE);
  }
  printf("Server: Public key Sinta telah dikirim ke Budi.\n");

  memset(buffer, 0, BUFFER_SIZE);
  bytes_received = recv(client_a_socket, buffer, BUFFER_SIZE - 1, 0);
  if (bytes_received <= 0) {
    printf("Server: Client A terputus saat mengirim DES key.\n");
    exit(EXIT_FAILURE);
  }
  printf("Server: Menerima encrypted DES key dari Budi.\n");

  if (send(client_b_socket, buffer, bytes_received, 0) < 0) {
    perror("relay DES key to B failed");
    exit(EXIT_FAILURE);
  }
  printf(
      "Server: Encrypted DES key diteruskan ke Sinta. Key exchange selesai.\n");
  printf("--- Server sekarang dalam mode relay dua arah (Ping-Pong) ---\n");

  while (1) {
    // 1. Terima dari A (Budi)
    memset(buffer, 0, BUFFER_SIZE);
    bytes_received = recv(client_a_socket, buffer, BUFFER_SIZE - 1, 0);
    if (bytes_received <= 0) {
      printf("Server: Client A terputus.\n");
      break;
    }
    buffer[bytes_received] = '\0';

    // Teruskan ke B (Sinta)
    if (send(client_b_socket, buffer, bytes_received, 0) < 0) {
      perror("relay message to B failed");
      break;
    }
    printf("Server: A -> B (%d bytes) %s.\n", bytes_received, buffer);

    // 2. Terima dari B (Sinta)
    memset(buffer, 0, BUFFER_SIZE);
    bytes_received = recv(client_b_socket, buffer, BUFFER_SIZE - 1, 0);
    if (bytes_received <= 0) {
      printf("Server: Client B terputus.\n");
      break;
    }
    buffer[bytes_received] = '\0';

    // Teruskan ke A (Budi)
    if (send(client_a_socket, buffer, bytes_received, 0) < 0) {
      perror("relay message to A failed");
      break;
    }
    printf("Server: B -> A (%d bytes) %s.\n", bytes_received, buffer);
  }

  printf("Server: Koneksi ditutup.\n");
  close(client_a_socket);
  close(client_b_socket);
  close(server_socket);
  return 0;
}