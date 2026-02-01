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
    fprintf(stderr, "Gagal memuat public key dari format PEM.\n");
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
  // Tanda tangan RSA standar biasanya menggunakan padding PKCS1
  return RSA_private_encrypt(data_len, data, encrypted_data, rsa_priv,
                             RSA_PKCS1_PADDING);
}

int rsa_public_decrypt(RSA *rsa_pub, const unsigned char *encrypted_data,
                       int encrypted_data_len, unsigned char *decrypted_data) {
  // Verifikasi tanda tangan (Kebalikan dari enkripsi private)
  return RSA_public_decrypt(encrypted_data_len, encrypted_data, decrypted_data,
                            rsa_pub, RSA_PKCS1_PADDING);
}

int generate_des_key(unsigned char *key) {
  if (RAND_bytes(key, 8) != 1) {
    return 0;
  }
  return 1;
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

  // 1. Membuat Keypair RSA
  printf("Budi: Menghasilkan RSA keypair (2048-bit)...\n");
  RSA *my_keypair = create_rsa_keypair();
  if (!my_keypair) {
    fprintf(stderr, "Budi: Gagal membuat RSA keypair.\n");
    exit(EXIT_FAILURE);
  }
  char *my_pubkey_pem = public_key_to_pem(my_keypair);
  printf("Budi: RSA keypair dibuat.\n");

  // 2. Terhubung ke Server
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

  // 3. Menerima Public Key Sinta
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

  // 4. Mengirim Public Key Milik Budi
  if (send(client_socket, my_pubkey_pem, strlen(my_pubkey_pem), 0) < 0) {
    perror("Budi gagal kirim public key");
    exit(EXIT_FAILURE);
  }
  printf("Budi: Public key Budi dikirim ke server.\n");
  free(my_pubkey_pem);

  usleep(100000); // Sleep sebentar agar pesan tidak menumpuk

  // 5. Membuat DES Key Acak
  unsigned char des_key[8];
  if (!generate_des_key(des_key)) {
    fprintf(stderr, "Budi: Gagal membuat DES key.\n");
    exit(EXIT_FAILURE);
  }
  printf("Budi: DES key acak dibuat.\n");

  // 6. WRAPPED KEY EXCHANGE (ENCRYPT THEN SIGN)
  // Step A: Confidentiality - Encrypt DES Key (8 bytes) with Sinta's Public Key
  // Result is 256 bytes (RSA 2048)
  unsigned char encrypted_des_key[256];
  int encrypted_key_len =
      rsa_public_encrypt(sinta_pubkey, des_key, 8, encrypted_des_key);

  if (encrypted_key_len != 256) {
    ERR_print_errors_fp(stderr);
    fprintf(stderr, "Budi: Gagal mengenkripsi DES key (Len: %d).\n",
            encrypted_key_len);
    exit(EXIT_FAILURE);
  }

  // Step B: Authenticity - Sign the Encrypted Key with Budi's Private Key
  // Masalah: RSA Private Encrypt tidak bisa memproses 256 byte data secara
  // langsung karena padding. Solusi: Bagi hasil enkripsi (256 byte) menjadi 2
  // bagian @ 128 byte.

  unsigned char part1[128];
  unsigned char part2[128];
  memcpy(part1, encrypted_des_key, 128);
  memcpy(part2, encrypted_des_key + 128, 128);

  unsigned char signed_part1[256];
  unsigned char signed_part2[256];

  int sig_len1 = rsa_private_encrypt(my_keypair, part1, 128, signed_part1);
  int sig_len2 = rsa_private_encrypt(my_keypair, part2, 128, signed_part2);

  if (sig_len1 < 0 || sig_len2 < 0) {
    ERR_print_errors_fp(stderr);
    fprintf(stderr, "Budi: Gagal menandatangani encrypted key parts.\n");
    exit(EXIT_FAILURE);
  }

  // Gabungkan kedua bagian yang ditandatangani (Total 512 bytes)
  unsigned char wrapped_key_blob[512];
  memcpy(wrapped_key_blob, signed_part1, 256);
  memcpy(wrapped_key_blob + 256, signed_part2, 256);

  // Kirim Blob Besar ini dalam satu pesan
  char *b64_wrapped_key = base64_encode(wrapped_key_blob, 512);

  if (send(client_socket, b64_wrapped_key, strlen(b64_wrapped_key), 0) < 0) {
    perror("Budi gagal kirim wrapped DES key");
  }
  printf("Budi: Wrapped DES Key (Encrypted -> Split -> Signed) dikirim.\n");
  free(b64_wrapped_key);

  printf("Budi: Key exchange selesai.\n");
  printf("--- Anda (Budi) sekarang bisa mengirim pesan ---\n");

  // RSA_free(sinta_pubkey) removed from here to allow usage in loop

  char plaintext_input[1024];
  while (1) {
    printf("Budi (ketik pesan): ");
    if (!fgets(plaintext_input, sizeof(plaintext_input), stdin))
      break;
    plaintext_input[strcspn(plaintext_input, "\n")] = 0;

    // A. Tanda-tangani Pesan (Enkripsi dengan Private Key Budi)
    unsigned char signed_msg[256];
    if (strlen(plaintext_input) > 245) {
      printf("Pesan terlalu panjang untuk ditandatangani RSA (maks 245 "
             "karakter).\n");
      continue;
    }

    int signed_len =
        rsa_private_encrypt(my_keypair, (unsigned char *)plaintext_input,
                            strlen(plaintext_input), signed_msg);
    if (signed_len < 0) {
      printf("Gagal menandatangani pesan.\n");
      ERR_print_errors_fp(stdout);
      continue;
    }

    // B. Enkripsi pesan yang sudah ditanda-tangani dengan DES
    unsigned char ciphertext_padded[1024];
    int ciphertext_len =
        des_encrypt_ecb(signed_msg, signed_len, des_key, ciphertext_padded);

    // C. Kirim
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

    // Penanganan Balasan
    int reply_len;
    unsigned char *reply_ciphertext = base64_decode(buffer, &reply_len);
    unsigned char reply_decrypted_des[BUFFER_SIZE];

    // D. Dekripsi dengan DES
    int reply_plain_len = des_decrypt_ecb(reply_ciphertext, reply_len, des_key,
                                          reply_decrypted_des);

    // E. Dekripsi dengan Public Key Sinta (Verifikasi Signature)
    if (reply_plain_len != 256) {
      // Just warn
    }

    unsigned char verified_msg[BUFFER_SIZE];
    int verified_len = rsa_public_decrypt(sinta_pubkey, reply_decrypted_des,
                                          reply_plain_len, verified_msg);

    if (verified_len < 0) {
      printf("Budi: Verifikasi Signature Gagal! Pesan mungkin palsu.\n");
      // ERR_print_errors_fp(stdout);
    } else {
      printf("Sinta membalas (Terverifikasi): %.*s\n", verified_len,
             verified_msg);
    }
    free(reply_ciphertext);
  }

  printf("Budi: Menutup koneksi.\n");
  close(client_socket);
  RSA_free(sinta_pubkey);
  RSA_free(my_keypair);
  return 0;
}