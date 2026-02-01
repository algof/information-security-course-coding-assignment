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

// -- Fungsi Pembantu untuk RSA --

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

RSA *pem_to_public_key(const char *pem_str) {
  BIO *bio = BIO_new_mem_buf(pem_str, -1);
  RSA *rsa = PEM_read_bio_RSA_PUBKEY(bio, NULL, NULL, NULL);
  BIO_free(bio);
  if (!rsa) {
    fprintf(stderr, "Error loading public key from PEM string.\n");
  }
  return rsa;
}

int rsa_public_encrypt(RSA *rsa_pub, const unsigned char *data, int data_len,
                       unsigned char *encrypted_data) {
  return RSA_public_encrypt(data_len, data, encrypted_data, rsa_pub,
                            RSA_PKCS1_OAEP_PADDING);
}

int rsa_private_encrypt(RSA *rsa_priv, const unsigned char *data, int data_len,
                        unsigned char *encrypted_data) {
  return RSA_private_encrypt(data_len, data, encrypted_data, rsa_priv,
                             RSA_PKCS1_PADDING);
}

int rsa_private_decrypt(RSA *rsa_priv, const unsigned char *encrypted_data,
                        int encrypted_data_len, unsigned char *decrypted_data) {
  return RSA_private_decrypt(encrypted_data_len, encrypted_data, decrypted_data,
                             rsa_priv, RSA_PKCS1_OAEP_PADDING);
}

int rsa_public_decrypt(RSA *rsa_pub, const unsigned char *encrypted_data,
                       int encrypted_data_len, unsigned char *decrypted_data) {
  return RSA_public_decrypt(encrypted_data_len, encrypted_data, decrypted_data,
                            rsa_pub, RSA_PKCS1_PADDING);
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

  // 1. Membuat RSA Keypair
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

  // 2. Mengirim Public Key Milik Sendiri
  if (send(client_socket, my_pubkey_pem, strlen(my_pubkey_pem), 0) < 0) {
    perror("Sinta gagal kirim public key");
  }
  printf("Sinta: Public key Sinta telah dikirim ke server.\n");
  free(my_pubkey_pem);

  // 3. Menerima Public Key Budi
  printf("Sinta: Menunggu Public Key Budi...\n");
  memset(buffer, 0, BUFFER_SIZE);
  bytes_received = recv(client_socket, buffer, BUFFER_SIZE - 1, 0);
  if (bytes_received <= 0) {
    printf("Sinta: Server terputus saat menunggu PubKey Budi.\n");
    exit(EXIT_FAILURE);
  }
  printf("Sinta: Public key Budi diterima.\n");

  RSA *budi_pubkey = pem_to_public_key(buffer);
  if (!budi_pubkey) {
    fprintf(stderr, "Sinta: Gagal parsing PubKey Budi.\n");
    exit(EXIT_FAILURE);
  }

  // 4. Menerima Wrapped DES Key (Encrypted -> Signed)
  // Ini menggantikan pengiriman parallel sebelumnya.
  printf("Sinta: Menunggu Wrapped DES Key...\n");
  memset(buffer, 0, BUFFER_SIZE);
  bytes_received = recv(client_socket, buffer, BUFFER_SIZE - 1, 0);
  if (bytes_received <= 0) {
    printf("Sinta: Server terputus saat menunggu Wrapped DES key.\n");
    exit(EXIT_FAILURE);
  }

  int wrapped_len;
  char *wrapped_blob = base64_decode(buffer, &wrapped_len);

  if (wrapped_len != 512) {
    fprintf(
        stderr,
        "Sinta: Panjang Wrapped Key salah (%d bytes). Harusnya 512 bytes.\n",
        wrapped_len);
    exit(EXIT_FAILURE);
  }

  // Step A: Otentikasi - Verifikasi (Decrypt pakai PubA) 2 Bagian
  // Tertanda-tangan Ingat Client A memecahnya menjadi 2 bagian karena limit
  // RSA.
  unsigned char signed_part1[256];
  unsigned char signed_part2[256];
  memcpy(signed_part1, wrapped_blob, 256);
  memcpy(signed_part2, wrapped_blob + 256, 256);
  free(wrapped_blob);

  unsigned char part1[256];
  unsigned char part2[256];

  // Decrypt signature dengan Public Key Budi
  int len1 = rsa_public_decrypt(budi_pubkey, signed_part1, 256, part1);
  int len2 = rsa_public_decrypt(budi_pubkey, signed_part2, 256, part2);

  if (len1 != 128 || len2 != 128) {
    // Jika signature Budi salah, maka decrypt ini akan gagal (hasil acak /
    // padding error)
    ERR_print_errors_fp(stderr);
    fprintf(stderr,
            "Sinta: Gagal memverifikasi signature Budi (Len1: %d, Len2: %d).\n",
            len1, len2);
    exit(EXIT_FAILURE);
  }
  printf("Sinta: Signature Budi terverifikasi. Paket ini asli dari Budi.\n");

  // Gabungkan hasil verifikasi untuk mendapatkan Ciphertext utuh (256 bytes)
  unsigned char encrypted_des_key[256];
  memcpy(encrypted_des_key, part1, 128);
  memcpy(encrypted_des_key + 128, part2, 128);

  // Step B: Kerahasiaan - Decrypt dengan PrivB
  unsigned char des_key[8];
  int dec_len =
      rsa_private_decrypt(my_keypair, encrypted_des_key, 256, des_key);

  if (dec_len != 8) {
    ERR_print_errors_fp(stderr);
    fprintf(stderr,
            "Sinta: Gagal mendekripsi DES Key (Cek kerahasiaan gagal).\n");
    exit(EXIT_FAILURE);
  }
  printf("Sinta: DES Key (Rahasia) berhasil dibuka.\n");
  printf("Sinta: Handshake Sukses. Key Valid & Aman.\n");

  printf("--- Sinta siap menerima pesan ---\n");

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

    unsigned char signed_padded[BUFFER_SIZE];
    // Decrypt DES -> Dapat Pesan Tertanda-tangan
    int signed_len =
        des_decrypt_ecb(ciphertext, ciphertext_len, des_key, signed_padded);

    if (signed_len != 256) {
      // Ignore len warning for now
    }

    // Verifikasi Signature (Dekripsi dengan PubA)
    unsigned char final_msg[BUFFER_SIZE];
    int final_len =
        rsa_public_decrypt(budi_pubkey, signed_padded, signed_len, final_msg);
    free(ciphertext);

    if (final_len < 0) {
      printf(
          "Sinta: Signature Invalid! Gagal memverifikasi pesan dari Budi.\n");
      // ERR_print_errors_fp(stdout);
      continue;
    }

    printf("Budi berkata (Terverifikasi): %.*s\n", final_len, final_msg);

    // Balas
    printf("Sinta (balas pesan): ");
    if (!fgets(plaintext_input, sizeof(plaintext_input), stdin))
      break;
    plaintext_input[strcspn(plaintext_input, "\n")] = 0;

    // Tanda-tangani Balasan
    unsigned char signed_reply[256];
    if (strlen(plaintext_input) > 245) {
      printf("Pesan terlalu panjang.\n");
      continue;
    }
    int reply_sig_len =
        rsa_private_encrypt(my_keypair, (unsigned char *)plaintext_input,
                            strlen(plaintext_input), signed_reply);

    // Enkripsi Balasan dengan DES
    unsigned char reply_padded[1024];
    int reply_len_des =
        des_encrypt_ecb(signed_reply, reply_sig_len, des_key, reply_padded);

    char *b64_reply = base64_encode(reply_padded, reply_len_des);

    if (send(client_socket, b64_reply, strlen(b64_reply), 0) < 0) {
      perror("Sinta gagal kirim balasan");
      free(b64_reply);
      break;
    }
    free(b64_reply);
  }

  printf("Sinta: Budi terputus. Menutup koneksi.\n");
  close(client_socket);
  RSA_free(my_keypair);
  RSA_free(budi_pubkey);
  return 0;
}