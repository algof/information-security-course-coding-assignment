# Tugas 3 Keamanan Informasi

| Name           | NRP        | Kelas     |
| ---            | ---        | ----------|
| Algof Kristian Zega | 5025231235 | Keamanan Informasi (B) |

# Client-Server-Client Communication with DES Encryption and RSA Key Distribution

[![C](https://img.shields.io/badge/Language-C-lightgrey.svg)](https://en.wikipedia.org/wiki/C_(programming_language))
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](https://opensource.org/licenses/MIT)

## Referensi

- [geeksforgeeks.org/c/tcp-server-client-implementation-in-c/](https://www.geeksforgeeks.org/c/tcp-server-client-implementation-in-c/)
- [geeksforgeeks.org/computer-networks/data-encryption-standard-des-set-1/](https://www.geeksforgeeks.org/computer-networks/data-encryption-standard-des-set-1/)
- [medium.com/key-expansion-function-and-key-schedule-of-des-data-encryption-standard-algorithm](https://ritul-patidar.medium.com/key-expansion-function-and-key-schedule-of-des-data-encryption-standard-algorithm-1bfc7476157)
- [geeksforgeeks.org/easy-key-management-in-cryptography](https://www.geeksforgeeks.org/computer-networks/easy-key-management-in-cryptography/)
- [geeksforgeeks.org/rsa-algorithm-cryptography](https://www.geeksforgeeks.org/computer-networks/rsa-algorithm-cryptography/)
- [geeksforgeeks.org/dsa/how-to-solve-rsa-algorithm-problems/](https://www.geeksforgeeks.org/dsa/how-to-solve-rsa-algorithm-problems/)

## Sequence Diagram

![Sequence Diagram](tugas_4.png)

## Cara Compile dan Run

Contoh compile menggunakan gcc dalam environment Linux lewat terminal Windows Subsystem for Linux (WSL)
- Untuk keseluruhan program

```sh
gcc server.c -o server && gcc client_a.c des.c -o client_a -lssl -lcrypto && gcc client_b.c des.c -o client_b -lssl -lcrypto
```

- Untuk server

```sh
gcc server.c -o server
```

- Untuk client A

```sh
gcc client_a.c des.c -o client_a -lssl -lcrypto
```

- Untuk client B

```sh
gcc client_b.c des.c -o client_b -lssl -lcrypto
```

## Instruksi Menjalankan (SANGAT PENTING!)

1. Jalankan server
    ```sh
    ./server
    ```
2. Jalankan client_b (Sinta)
    ```sh
    ./client_b
    ```
3. Jalankan client_a (Budi)
    ```sh
    ./client_a
    ```
4. Jalankan kedua client seperti melakukan pertukaran pesan seperti biasa