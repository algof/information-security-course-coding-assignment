#include "des.h"
#include <arpa/inet.h>
#include <netinet/in.h>
#include <openssl/bio.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/rsa.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#define PORT 8080
#define BUFFER_SIZE 4096

RSA *create_rsa_keypair() {
  RSA *rsa = NULL;
  BIGNUM *bn = NULL;
  bn = BN_new();
  if (!bn || !BN_set_word(bn, RSA_F4))
    goto cleanup;
  rsa = RSA_new();
  if (!rsa || !RSA_generate_key_ex(rsa, 2048, bn, NULL))
    goto cleanup;
  BN_free(bn);
  return rsa;
cleanup:
  if (rsa)
    RSA_free(rsa);
  if (bn)
    BN_free(bn);
  return NULL;
}

char *public_key_to_pem(RSA *rsa) {
  BIO *bio = BIO_new(BIO_s_mem());
  if (!PEM_write_bio_RSA_PUBKEY(bio, rsa)) {
    BIO_free(bio);
    return NULL;
  }
  char *pem_str;
  long len = BIO_get_mem_data(bio, &pem_str);
  char *result = (char *)malloc(len + 1);
  memcpy(result, pem_str, len);
  result[len] = '\0';
  BIO_free(bio);
  return result;
}

int rsa_decrypt_data(RSA *rsa_priv, const unsigned char *encrypted_data,
                     int encrypted_data_len, unsigned char *decrypted_data) {
  return RSA_private_decrypt(encrypted_data_len, encrypted_data, decrypted_data,
                             rsa_priv, RSA_PKCS1_OAEP_PADDING);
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

  printf("Sinta: Menghasilkan RSA keypair (2048-bit)...\n");
  RSA *my_keypair = create_rsa_keypair();
  if (!my_keypair) {
    fprintf(stderr, "Gagal membuat RSA keypair.\n");
    exit(EXIT_FAILURE);
  }
  char *my_pubkey_pem = public_key_to_pem(my_keypair);
  printf("Sinta: RSA keypair dibuat.\n");

  client_socket = socket(AF_INET, SOCK_STREAM, 0);
  server_addr.sin_family = AF_INET;
  server_addr.sin_port = htons(PORT);
  inet_pton(AF_INET, "127.0.0.1", &server_addr.sin_addr);

  if (connect(client_socket, (struct sockaddr *)&server_addr,
              sizeof(server_addr)) < 0) {
    perror("Koneksi Sinta gagal");
    exit(EXIT_FAILURE);
  }
  printf("Sinta: Terhubung ke server.\n");

  if (send(client_socket, my_pubkey_pem, strlen(my_pubkey_pem), 0) < 0) {
    perror("Sinta gagal kirim public key");
  }
  printf("Sinta: Public key telah dikirim ke server.\n");
  free(my_pubkey_pem);

  printf("Sinta: Menunggu Budi mengirim key DES...\n");
  memset(buffer, 0, BUFFER_SIZE);
  bytes_received = recv(client_socket, buffer, BUFFER_SIZE - 1, 0);
  if (bytes_received <= 0) {
    printf("Sinta: Server terputus saat menunggu DES key.\n");
    exit(EXIT_FAILURE);
  }

  printf("Sinta: Menerima key terenkripsi (Base64). Mendekripsi...\n");
  int encrypted_key_len;
  unsigned char *encrypted_des_key = base64_decode(buffer, &encrypted_key_len);

  unsigned char des_key[8];
  int decrypted_len = rsa_decrypt_data(my_keypair, encrypted_des_key,
                                       encrypted_key_len, des_key);

  if (decrypted_len != 8) {
    fprintf(stderr, "Sinta: Gagal mendekripsi DES key! Panjang salah.\n");
    exit(EXIT_FAILURE);
  }
  printf("Sinta: DES key berhasil didekripsi! Sesi aman dibuat.\n");
  printf("--- Sinta siap menerima pesan ---\n");

  RSA_free(my_keypair);
  free(encrypted_des_key);

  char plaintext_input[1024];

  while (1) {
    printf("Sinta: Menunggu pesan Budi...\n");
    memset(buffer, 0, BUFFER_SIZE);
    bytes_received = recv(client_socket, buffer, BUFFER_SIZE - 1, 0);
    if (bytes_received <= 0) {
      printf("Sinta: Server terputus.\n");
      break;
    }
    buffer[bytes_received] = '\0';

    int ciphertext_len;
    unsigned char *ciphertext = base64_decode(buffer, &ciphertext_len);

    unsigned char plaintext_padded[BUFFER_SIZE];
    int plaintext_len =
        des_decrypt_ecb(ciphertext, ciphertext_len, des_key, plaintext_padded);

    if (plaintext_len < 0) {
      printf("Sinta: Error padding, pesan korup.\n");
      free(ciphertext);
      continue;
    }

    printf("Budi berkata: %.*s\n", plaintext_len, plaintext_padded);
    free(ciphertext);

    // Reply
    printf("Sinta (balas pesan): ");
    if (!fgets(plaintext_input, sizeof(plaintext_input), stdin))
      break;
    plaintext_input[strcspn(plaintext_input, "\n")] = 0;

    unsigned char reply_padded[1024];
    int reply_len =
        des_encrypt_ecb((uint8_t *)plaintext_input, strlen(plaintext_input),
                        des_key, reply_padded);
    char *b64_reply = base64_encode(reply_padded, reply_len);

    if (send(client_socket, b64_reply, strlen(b64_reply), 0) < 0) {
      perror("Sinta gagal kirim balasan");
      free(b64_reply);
      break;
    }
    free(b64_reply);
  }

  printf("Sinta: Budi terputus. Menutup koneksi.\n");
  close(client_socket);
  return 0;
}