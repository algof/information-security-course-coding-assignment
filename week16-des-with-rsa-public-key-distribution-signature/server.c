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
    perror("Gagal membuat socket");
    exit(EXIT_FAILURE);
  }

  int opt = 1;
  if (setsockopt(server_socket, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt)) <
      0) {
    perror("Gagal setsockopt");
    exit(EXIT_FAILURE);
  }

  server_addr.sin_family = AF_INET;
  server_addr.sin_addr.s_addr = INADDR_ANY;
  server_addr.sin_port = htons(PORT);

  if (bind(server_socket, (struct sockaddr *)&server_addr,
           sizeof(server_addr)) < 0) {
    perror("Gagal bind");
    exit(EXIT_FAILURE);
  }

  if (listen(server_socket, 2) < 0) {
    perror("Gagal listen");
    exit(EXIT_FAILURE);
  }

  printf("Server berjalan di port %d...\n", PORT);

  // 1. Menunggu Client B (penerima) terhubung terlebih dahulu
  printf("Menunggu Client B (Sinta, penerima) untuk terhubung...\n");
  client_b_socket =
      accept(server_socket, (struct sockaddr *)&client_addr, &client_addr_len);
  if (client_b_socket < 0) {
    perror("Gagal menerima koneksi client B");
    exit(EXIT_FAILURE);
  }
  printf("Server: Client B (Sinta) terhubung.\n");

  // 2. Menerima Public Key dari Sinta
  memset(buffer, 0, BUFFER_SIZE);
  bytes_received = recv(client_b_socket, buffer, BUFFER_SIZE - 1, 0);
  if (bytes_received <= 0) {
    printf("Server: Client B terputus saat mengirim public key.\n");
    close(client_b_socket);
    exit(EXIT_FAILURE);
  }
  char sinta_pubkey_pem[BUFFER_SIZE];
  memset(sinta_pubkey_pem, 0, BUFFER_SIZE);
  strncpy(sinta_pubkey_pem, buffer, bytes_received);
  printf("Server: Public key Sinta diterima.\n");

  // 3. Menunggu Client A (pengirim) terhubung
  printf("Menunggu Client A (Budi, pengirim) untuk terhubung...\n");
  client_a_socket =
      accept(server_socket, (struct sockaddr *)&client_addr, &client_addr_len);
  if (client_a_socket < 0) {
    perror("Gagal menerima koneksi client A");
    exit(EXIT_FAILURE);
  }
  printf("Server: Client A (Budi) terhubung.\n");

  // 4. Mengirim Public Key Sinta ke Budi
  if (send(client_a_socket, sinta_pubkey_pem, strlen(sinta_pubkey_pem), 0) <
      0) {
    perror("Gagal mengirim pubkey B ke A");
    exit(EXIT_FAILURE);
  }
  printf("Server: Public key Sinta dikirim ke Budi.\n");

  // Jeda sebentar biar pesannya gak nempel (workaround sederhana buat framing
  // TCP)
  usleep(100000);

  // 5. Menerima Public Key Budi dari Client A
  memset(buffer, 0, BUFFER_SIZE);
  bytes_received = recv(client_a_socket, buffer, BUFFER_SIZE - 1, 0);
  if (bytes_received <= 0) {
    printf("Server: Client A terputus saat mengirim public key.\n");
    exit(EXIT_FAILURE);
  }
  char budi_pubkey_pem[BUFFER_SIZE];
  memset(budi_pubkey_pem, 0, BUFFER_SIZE);
  strncpy(budi_pubkey_pem, buffer, bytes_received);
  printf("Server: Public key Budi diterima.\n");

  // 6. Mengirim Public Key Budi ke Sinta
  if (send(client_b_socket, budi_pubkey_pem, strlen(budi_pubkey_pem), 0) < 0) {
    perror("Gagal mengirim pubkey A ke B");
    exit(EXIT_FAILURE);
  }
  printf("Server: Public key Budi dikirim ke Sinta.\n");

  // 7. Menerima Wrapped DES Key (Encrypted -> Signed) dari Budi
  memset(buffer, 0, BUFFER_SIZE);
  bytes_received = recv(client_a_socket, buffer, BUFFER_SIZE - 1, 0);
  if (bytes_received <= 0) {
    printf("Server: Client A terputus saat mengirim Wrapped DES key.\n");
    exit(EXIT_FAILURE);
  }
  printf(
      "Server: Menerima Wrapped DES Key dari Budi. Meneruskan ke Sinta...\n");

  // 8. Meneruskan Wrapped DES Key ke Sinta
  if (send(client_b_socket, buffer, bytes_received, 0) < 0) {
    perror("Gagal meneruskan Wrapped DES key ke B");
    exit(EXIT_FAILURE);
  }

  printf("Server: Handshake selesai. Mode Relay (Ping-Pong) dimulai.\n");
  printf("----------------------------------------------------------\n");

  while (1) {
    // 1. Terima pesan dari Budi
    memset(buffer, 0, BUFFER_SIZE);
    bytes_received = recv(client_a_socket, buffer, BUFFER_SIZE - 1, 0);
    if (bytes_received <= 0) {
      printf("Server: Client A terputus.\n");
      break;
    }
    buffer[bytes_received] = '\0';

    // Teruskan pesan ke Sinta
    if (send(client_b_socket, buffer, bytes_received, 0) < 0) {
      perror("Gagal meneruskan pesan ke B");
      break;
    }
    printf("Server: A -> B (%d bytes).\n", bytes_received);

    // 2. Terima balasan dari Sinta
    memset(buffer, 0, BUFFER_SIZE);
    bytes_received = recv(client_b_socket, buffer, BUFFER_SIZE - 1, 0);
    if (bytes_received <= 0) {
      printf("Server: Client B terputus.\n");
      break;
    }
    buffer[bytes_received] = '\0';

    // Teruskan balasan ke Budi
    if (send(client_a_socket, buffer, bytes_received, 0) < 0) {
      perror("Gagal meneruskan pesan ke A");
      break;
    }
    printf("Server: B -> A (%d bytes).\n", bytes_received);
  }

  printf("Server: Koneksi ditutup.\n");
  close(client_a_socket);
  close(client_b_socket);
  close(server_socket);
  return 0;
}