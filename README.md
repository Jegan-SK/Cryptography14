# EX-NO14-HASH-ALGORITHM

## AIM:
To implement HASH ALGORITHM

## ALGORITHM:

1. Hash Algorithm is used to convert input data (message) into a fixed-size string, typically a hash value, which uniquely represents the original data.

2. Initialization:
   - Choose a hash function \( H \) (e.g., SHA-256, MD5, etc.).
   - The message \( M \) to be hashed is input.

3. Message Preprocessing:
   - Break the message \( M \) into fixed-size blocks. If necessary, pad the message to make it compatible with the block size required by the hash function.
   - For example, in SHA-256, the message is padded to ensure that its length is a multiple of 512 bits.

4. Hash Calculation:
   - Process the message block by block, applying the hash function \( H \) iteratively to produce an intermediate hash value.
   - For SHA-256, each block is processed through a series of logical operations, bitwise manipulations, and modular additions.

5. Output:
   - After all blocks are processed, the final hash value (digest) is produced, which is a fixed-size output (e.g., 256-bit for SHA-256).
   - The resulting hash is unique to the input message, meaning even a small change in the message will result in a completely different hash.

6. Security: The strength of the hash algorithm lies in its collision resistance, ensuring that it is computationally infeasible to find two different messages that produce the same hash value.


## Program:

```
#include <stdio.h>
#include <string.h>
#include <stdint.h>

#define MAX_MSG   200          /* maximum message length in bytes */
#define HASH_SIZE 32           /* SHA-256 digest = 32 bytes = 256 bits */

#define ROTR(x, n) (((x) >> (n)) | ((x) << (32 - (n))))

static const uint32_t kTable[64] = {
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5,
    0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3,
    0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc,
    0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
    0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13,
    0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3,
    0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5,
    0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208,
    0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2
};

/* Process one 512 bit (64 byte) block and update the hash value */
void processBlock(uint32_t state[8], const unsigned char *block)
{
    uint32_t w[64], a, b, c, d, e, f, g, h, t1, t2;
    int i;

    for (i = 0; i < 16; i++) {
        w[i] = ((uint32_t)block[4 * i] << 24) |
               ((uint32_t)block[4 * i + 1] << 16) |
               ((uint32_t)block[4 * i + 2] << 8) |
               ((uint32_t)block[4 * i + 3]);
    }
    for (i = 16; i < 64; i++) {
        uint32_t s0 = ROTR(w[i - 15], 7) ^ ROTR(w[i - 15], 18) ^
                      (w[i - 15] >> 3);
        uint32_t s1 = ROTR(w[i - 2], 17) ^ ROTR(w[i - 2], 19) ^
                      (w[i - 2] >> 10);
        w[i] = w[i - 16] + s0 + w[i - 7] + s1;
    }

    a = state[0]; b = state[1]; c = state[2]; d = state[3];
    e = state[4]; f = state[5]; g = state[6]; h = state[7];

    for (i = 0; i < 64; i++) {
        t1 = h + (ROTR(e, 6) ^ ROTR(e, 11) ^ ROTR(e, 25)) +
             ((e & f) ^ (~e & g)) + kTable[i] + w[i];
        t2 = (ROTR(a, 2) ^ ROTR(a, 13) ^ ROTR(a, 22)) +
             ((a & b) ^ (a & c) ^ (b & c));
        h = g; g = f; f = e; e = d + t1;
        d = c; c = b; b = a; a = t1 + t2;
    }

    state[0] += a; state[1] += b; state[2] += c; state[3] += d;
    state[4] += e; state[5] += f; state[6] += g; state[7] += h;
}

/* Print the 8 words of the hash value as 64 hexadecimal digits */
void printState(const uint32_t state[8])
{
    int i;

    for (i = 0; i < 8; i++) {
        printf("%08x", (unsigned int)state[i]);
    }
    printf("\n");
}

/*
 * SHA-256 of a text message. Stores the 32 byte digest in hash.
 * If verbose is 1, the padding details and the intermediate hash value
 * after every block are displayed. Returns 0 if the message is too long.
 */
int sha256(const char *msg, unsigned char *hash, int verbose)
{
    uint32_t state[8] = {
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
        0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19
    };
    unsigned char buf[MAX_MSG + 72];
    size_t len = strlen(msg);
    uint64_t bitLen = (uint64_t)len * 8;
    size_t padLen, i;

    if (len > MAX_MSG) {
        return 0;
    }

    /* Preprocessing: append 1 bit, zeros and the 64 bit message length */
    memcpy(buf, msg, len);
    buf[len] = 0x80;
    padLen = len + 1;
    while (padLen % 64 != 56) {
        buf[padLen++] = 0;
    }
    for (i = 0; i < 8; i++) {
        buf[padLen++] = (unsigned char)(bitLen >> (56 - 8 * i));
    }

    if (verbose) {
        printf("Message length : %lu bytes (%lu bits)\n",
               (unsigned long)len, (unsigned long)bitLen);
        printf("Padded length  : %lu bytes = %lu block(s) of 512 bits\n",
               (unsigned long)padLen, (unsigned long)(padLen / 64));
    }

    /* Hash calculation: process the message block by block */
    for (i = 0; i < padLen; i += 64) {
        processBlock(state, buf + i);
        if (verbose) {
            printf("Block %lu: ", (unsigned long)(i / 64 + 1));
            printState(state);
        }
    }

    for (i = 0; i < 8; i++) {
        hash[4 * i]     = (unsigned char)(state[i] >> 24);
        hash[4 * i + 1] = (unsigned char)(state[i] >> 16);
        hash[4 * i + 2] = (unsigned char)(state[i] >> 8);
        hash[4 * i + 3] = (unsigned char)(state[i]);
    }
    return 1;
}

void printDigest(const char *label, const unsigned char *hash)
{
    int i;

    printf("%s", label);
    for (i = 0; i < HASH_SIZE; i++) {
        printf("%02x", hash[i]);
    }
    printf("\n");
}

/* Number of bits that differ between two hash values */
int bitsDifferent(const unsigned char *h1, const unsigned char *h2)
{
    int i, bit, count = 0;

    for (i = 0; i < HASH_SIZE; i++) {
        for (bit = 0; bit < 8; bit++) {
            count += ((h1[i] ^ h2[i]) >> bit) & 1;
        }
    }
    return count;
}

int main(void)
{
    const char *m1 = "abc";
    const char *m2 = "";
    const char *m3 = "abcdbcdecdefdefgefghfghighijhijkijkljklm"
                     "klmnlmnomnopnopq";
    const char *a = "The quick brown fox jumps over the lazy dog";
    const char *b = "The quick brown fox jumps over the lazy cog";
    unsigned char h1[HASH_SIZE], h2[HASH_SIZE];

    printf("HASH ALGORITHM (SHA-256)\n");
    printf("------------------------\n");

    printf("Example 1: message = \"%s\"\n", m1);
    sha256(m1, h1, 1);
    printDigest("Digest : ", h1);

    printf("\nExample 2: empty message\n");
    sha256(m2, h1, 1);
    printDigest("Digest : ", h1);

    printf("\nExample 3: message of 56 characters (needs two blocks)\n");
    printf("Message = \"%s\"\n", m3);
    sha256(m3, h1, 1);
    printDigest("Digest : ", h1);

    printf("\nExample 4: effect of a small change in the message\n");
    printf("Message A = \"%s\"\n", a);
    printf("Message B = \"%s\"\n", b);
    sha256(a, h1, 0);
    sha256(b, h2, 0);
    printDigest("Hash A : ", h1);
    printDigest("Hash B : ", h2);
    printf("Bits that differ: %d out of %d\n",
           bitsDifferent(h1, h2), HASH_SIZE * 8);
    return 0;
}
```
## Output:

<img width="952" height="846" alt="image" src="https://github.com/user-attachments/assets/d942f3f4-bddb-4cab-a7b0-1508bb85ebfe" />


## Result:
The program is executed successfully.
