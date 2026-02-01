# 🔐 Information Security Course - Coding Assignments

[![C](https://img.shields.io/badge/Language-C-lightgrey.svg)](https://en.wikipedia.org/wiki/C_(programming_language))
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](https://opensource.org/licenses/MIT)

> A collection of cryptography implementations for the Information Security course, demonstrating the progressive development from basic DES encryption to secure client-server communication with RSA key distribution and digital signatures.

---

| Name                 | NRP        | Class                      |
| -------------------- | ---------- | -------------------------- |
| Algof Kristian Zega  | 5025231235 | Keamanan Informasi (B)     |

---

## 📋 Table of Contents

- [Overview](#-overview)
- [Projects](#-projects)
  - [Week 7 - DES Algorithm](#week-7---des-algorithm)
  - [Week 10 - DES Client-Server](#week-10---des-client-server)
  - [Week 12 - DES with RSA Key Distribution](#week-12---des-with-rsa-key-distribution)
  - [Week 16 - DES with RSA Key Distribution & Signature](#week-16---des-with-rsa-key-distribution--signature)
- [Technologies Used](#-technologies-used)
- [References](#-references)

---

## 🎯 Overview

This repository contains a series of cryptographic implementations completed as part of the **Information Security** course. The projects demonstrate a progressive learning path through core cryptographic concepts:

1. **Symmetric Encryption (DES)** - Understanding block cipher fundamentals
2. **Network Communication** - Implementing secure client-server architecture
3. **Asymmetric Encryption (RSA)** - Key distribution using public-key cryptography
4. **Digital Signatures** - Authentication and non-repudiation

---

## 📁 Projects

### Week 7 - DES Algorithm

> Basic implementation of the Data Encryption Standard (DES) algorithm.

**📂 Directory:** [`week7-des-algorithm/`](./week7-des-algorithm/)

**Features:**
- 64-bit block encryption/decryption
- 56-bit key with key expansion
- Full 16-round Feistel network implementation

**Quick Start:**
```bash
gcc -o des src.c
./des
```

---

### Week 10 - DES Client-Server

> DES encryption implemented in a TCP client-server architecture.

**📂 Directory:** [`week10-des-client-server/`](./week10-des-client-server/)

**Features:**
- TCP socket communication
- DES encryption for secure message exchange
- Separate client and server applications

**Components:**

| File       | Description           |
| ---------- | --------------------- |
| `server.c` | Server implementation |
| `client.c` | Client implementation |
| `des.c`    | DES algorithm library |
| `des.h`    | DES header file       |

**Quick Start (Windows):**
```bash
# Terminal 1 - Server
gcc server.c des.c -o server -lws2_32
./server

# Terminal 2 - Client
gcc client.c des.c -o client -lws2_32
./client
```

---

### Week 12 - DES with RSA Key Distribution

> Secure client-to-client communication using DES encryption with RSA-based key distribution.

**📂 Directory:** [`week12-des-with-rsa-public-key-distribution/`](./week12-des-with-rsa-public-key-distribution/)

**Features:**
- RSA public-key cryptography for DES key distribution
- Server acts as relay between two clients
- Hybrid encryption (RSA + DES)

**Architecture:**
```
Client A (Budi) <---> Server <---> Client B (Sinta)
```

**Components:**

| File         | Description                     |
| ------------ | ------------------------------- |
| `server.c`   | Relay server implementation     |
| `client_a.c` | Client A (Budi) implementation  |
| `client_b.c` | Client B (Sinta) implementation |
| `des.c/h`    | DES algorithm library           |

**Quick Start (Linux/WSL):**
```bash
# Compile
gcc server.c -o server
gcc client_a.c des.c -o client_a -lssl -lcrypto
gcc client_b.c des.c -o client_b -lssl -lcrypto

# Run in order:
./server      # Terminal 1
./client_b    # Terminal 2
./client_a    # Terminal 3
```

---

### Week 16 - DES with RSA Key Distribution & Signature

> Complete secure communication system with DES encryption, RSA key distribution, and digital signatures for authentication.

**📂 Directory:** [`week16-des-with-rsa-public-key-distribution-signature/`](./week16-des-with-rsa-public-key-distribution-signature/)

**Features:**
- All features from Week 12
- **Digital signatures** for message authentication
- Non-repudiation of message origin

**Architecture:**
```
┌──────────────┐     encrypted key + signature     ┌──────────────┐
│   Client A   │ ─────────────────────────────────▶│    Server    │
│    (Budi)    │                                   │    (Relay)   │
│              │◀─────────────────────────────────│              │
└──────────────┘     encrypted message + signature └──────────────┘
                                                          │
                                                          ▼
                                                   ┌──────────────┐
                                                   │   Client B   │
                                                   │   (Sinta)    │
                                                   └──────────────┘
```

**Quick Start (Linux/WSL):**
```bash
# Compile all
gcc server.c -o server && \
gcc client_a.c des.c -o client_a -lssl -lcrypto && \
gcc client_b.c des.c -o client_b -lssl -lcrypto

# Run in order:
./server      # Terminal 1
./client_b    # Terminal 2
./client_a    # Terminal 3
```

---

## 🛠 Technologies Used

| Technology   | Purpose                                        |
| ------------ | ---------------------------------------------- |
| **C**        | Core implementation language                   |
| **OpenSSL**  | RSA cryptographic operations                   |
| **TCP Sockets** | Network communication                       |
| **GCC**      | Compilation                                    |

---

## 📚 References

- [TCP Server-Client Implementation in C](https://www.geeksforgeeks.org/c/tcp-server-client-implementation-in-c/)
- [Data Encryption Standard (DES)](https://www.geeksforgeeks.org/computer-networks/data-encryption-standard-des-set-1/)
- [DES Key Expansion Function](https://ritul-patidar.medium.com/key-expansion-function-and-key-schedule-of-des-data-encryption-standard-algorithm-1bfc7476157)
- [Key Management in Cryptography](https://www.geeksforgeeks.org/computer-networks/easy-key-management-in-cryptography/)
- [RSA Algorithm](https://www.geeksforgeeks.org/computer-networks/rsa-algorithm-cryptography/)
- [RSA Algorithm Problems](https://www.geeksforgeeks.org/dsa/how-to-solve-rsa-algorithm-problems/)

---

## 📄 License

This project is licensed under the MIT License - see the [LICENSE](LICENSE) file for details.

---

<p align="center">
  <b>Institut Teknologi Sepuluh Nopember</b><br>
  Information Security Course - 2025/2026
</p>
