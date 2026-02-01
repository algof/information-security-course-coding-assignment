#include "des.h"
#include <arpa/inet.h>
#include <netinet/in.h>
#include <openssl/bio.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/rand.h>
#include <openssl/rsa.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#define PORT 8080
#define BUFFER_SIZE 4096

int generate_des_key(unsigned char *key) {
  if (RAND_bytes(key, 8) != 1) {
    return 0;
  }
  return 1;
}

RSA *pem_to_public_key(const char *pem_str) {
  BIO *bio = BIO_new_mem_buf(pem_str, -1);
  RSA *rsa = PEM_read_bio_RSA_PUBKEY(bio, NULL, NULL, NULL);
  BIO_free(bio);
  if (!rsa) {
    fprintf(stderr, "Error loading public key from PEM string.\n");
  }
  return rsa; 
}

int rsa_encrypt_data(RSA *rsa_pub, const unsigned char *data, int data_len,
                     unsigned char *encrypted_data) {
  return RSA_public_encrypt(data_len, data, encrypted_data, rsa_pub,
                            RSA_PKCS1_OAEP_PADDING);
}

char *base64_encode(const unsigned char *data, int input_length) {
  BIO *bio, *b64;
  BUF_MEM *bufferPtr;
  b64 = BIO_new(BIO_f_base64());
  bio = BIO_new(BIO_s_mem());
  bio = BIO_push(b64, bio);
  BIO_set_flags(bio, BIO_FLAGS_BASE64_NO_NL);
  BIO_write(bio, data, input_length);
  BIO_flush(bio);
  BIO_get_mem_ptr(bio, &bufferPtr);
  char *output = (char *)malloc(bufferPtr->length + 1);
  memcpy(output, bufferPtr->data, bufferPtr->length);
  output[bufferPtr->length] = '\0';
  BIO_free_all(bio);
  return output;
}

unsigned char *base64_decode(const char *data, int *output_length) {
  BIO *bio, *b64;
  int data_len = strlen(data);
  unsigned char *buffer = (unsigned char *)malloc(data_len);
  memset(buffer, 0, data_len);
  b64 = BIO_new(BIO_f_base64());
  bio = BIO_new_mem_buf(data, data_len);
  bio = BIO_push(b64, bio);
  BIO_set_flags(bio, BIO_FLAGS_BASE64_NO_NL);
  *output_length = BIO_read(bio, buffer, data_len);
  BIO_free_all(bio);
  return buffer;
}

int main() {
  int client_socket;
  struct sockaddr_in server_addr;
  char buffer[BUFFER_SIZE];
  int bytes_received;

  client_socket = socket(AF_INET, SOCK_STREAM, 0);
  server_addr.sin_family = AF_INET;
  server_addr.sin_port = htons(PORT);
  inet_pton(AF_INET, "127.0.0.1", &server_addr.sin_addr);

  if (connect(client_socket, (struct sockaddr *)&server_addr,
              sizeof(server_addr)) < 0) {
    perror("Koneksi Budi gagal");
    exit(EXIT_FAILURE);
  }
  printf("Budi: Terhubung ke server.\n");

  printf("Budi: Menunggu public key Sinta dari server...\n");
  memset(buffer, 0, BUFFER_SIZE);
  bytes_received = recv(client_socket, buffer, BUFFER_SIZE - 1, 0);
  if (bytes_received <= 0) {
    printf("Budi: Server terputus saat menunggu public key.\n");
    exit(EXIT_FAILURE);
  }
  printf("Budi: Public key Sinta diterima.\n");

  RSA *sinta_pubkey = pem_to_public_key(buffer);
  if (!sinta_pubkey) {
    fprintf(stderr, "Budi: Gagal mem-parsing public key Sinta.\n");
    exit(EXIT_FAILURE);
  }

  unsigned char des_key[8];
  if (!generate_des_key(des_key)) {
    fprintf(stderr, "Budi: Gagal membuat DES key.\n");
    exit(EXIT_FAILURE);
  }
  printf("Budi: DES key acak dibuat.\n");

  unsigned char encrypted_des_key[256];
  int encrypted_key_len =
      rsa_encrypt_data(sinta_pubkey, des_key, 8, encrypted_des_key);
  RSA_free(sinta_pubkey);
  if (encrypted_key_len == -1) {
    fprintf(stderr, "Budi: Gagal mengenkripsi DES key.\n");
    exit(EXIT_FAILURE);
  }

  char *b64_des_key = base64_encode(encrypted_des_key, encrypted_key_len);

  if (send(client_socket, b64_des_key, strlen(b64_des_key), 0) < 0) {
    perror("Budi gagal kirim DES key");
  }
  printf("Budi: Encrypted DES key telah dikirim. Key exchange selesai.\n");
  printf("--- Anda (Budi) sekarang bisa mengirim pesan ---\n");
  free(b64_des_key);

  char plaintext_input[1024];
  while (1) {
    printf("Budi (ketik pesan): ");
    if (!fgets(plaintext_input, sizeof(plaintext_input), stdin))
      break;
    plaintext_input[strcspn(plaintext_input, "\n")] = 0;

    unsigned char ciphertext_padded[1024];
    int ciphertext_len =
        des_encrypt_ecb((uint8_t *)plaintext_input, strlen(plaintext_input),
                        des_key, ciphertext_padded);

    char *b64_ciphertext = base64_encode(ciphertext_padded, ciphertext_len);

    if (send(client_socket, b64_ciphertext, strlen(b64_ciphertext), 0) < 0) {
      perror("Budi gagal kirim pesan");
      free(b64_ciphertext);
      break;
    }
    free(b64_ciphertext);

    printf("Budi: Menunggu balasan Sinta...\n");
    memset(buffer, 0, BUFFER_SIZE);
    bytes_received = recv(client_socket, buffer, BUFFER_SIZE - 1, 0);
    if (bytes_received <= 0) {
      printf("Budi: Server terputus.\n");
      break;
    }
    buffer[bytes_received] = '\0';

    int reply_len;
    unsigned char *reply_ciphertext = base64_decode(buffer, &reply_len);
    unsigned char reply_plaintext[BUFFER_SIZE];
    int reply_plain_len =
        des_decrypt_ecb(reply_ciphertext, reply_len, des_key, reply_plaintext);

    if (reply_plain_len < 0) {
      printf("Budi: Error decrypting reply.\n");
    } else {
      printf("Sinta membalas: %.*s\n", reply_plain_len, reply_plaintext);
    }
    free(reply_ciphertext);
  }

  printf("Budi: Menutup koneksi.\n");
  close(client_socket);
  return 0;
}