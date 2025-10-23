#include <stdio.h>
#include <stdlib.h>
#include <openssl/sha.h>
#include <string.h>
#include <sys/stat.h>
#include <dirent.h>

#define OBJECT_DIR "objects"
#define BLOCK_SIZE 4096


// sha256 spits out 256 bits -> 32 bytes . Split one byte into two hexadecimal char (64 characters);
void hash_to_hex(unsigned char hash[SHA256_DIGEST_LENGTH], char hex[65]){
    for(int i = 0 ; i < SHA256_DIGEST_LENGTH ; ++i)
        sprintf(hex + i*2, "%02x", hash[i]);
    hex[64] = '\0';
}


void ensure_object_dir() {
    struct stat st = {0};
    if (stat(OBJECT_DIR, &st) == -1) {
        mkdir(OBJECT_DIR, 0700);
    }
}

int store_block(const unsigned char *data , size_t len, char hash_hex[65]) {
    unsigned char hash[SHA256_DIGEST_LENGTH];
    SHA256(data, len , hash);
    hash_to_hex(hash , hash_hex);

    char path[512];

    //write objects/hash_name string to "path" array
    snprintf(path, sizeof(path), "%s/%s", OBJECT_DIR, hash_hex);

    FILE *f = fopen(path, "rb");
    if (f) {
        fclose(f);
        return 0; 
    }

    f = fopen(path, "wb");
    if (!f) {
        perror("fopen");
        return -1;
    }

    fwrite(data, 1, len, f);
    fclose(f);

    return 1; 
}

void store_file(const char* filepath, char root_hash[65]) {
    FILE *f = fopen(filepath, "rb");
    if (!f) {
        perror("fopen");
        exit(1);
    }

    size_t manifest_capacity = 1024 * 1024;
    size_t manifest_len = 0;
    char *manifest = malloc(manifest_capacity);
    if (!manifest){
         perror("malloc");
          exit(1); 
    }
    manifest[0] = '\0';

    unsigned char block[BLOCK_SIZE];
    size_t bytes_read;


    // could use rabin karp for better chunking of file but just doing simple fixed chunking is simple :/
    while ((bytes_read = fread(block, 1, BLOCK_SIZE, f)) > 0) {
        char chunk_hash[65];
        int result = store_block(block, bytes_read, chunk_hash);

        if (result == 1) {
            printf("new chunk %s found of size (%zu bytes)\n", chunk_hash, bytes_read);
        } else {
            printf("Duplicate chunk found %s of size (%zu bytes)\n", chunk_hash, bytes_read);
        }

        size_t chunk_str_len = strlen(chunk_hash) + 1; 
        if (manifest_len + chunk_str_len + 1 > manifest_capacity) {
            manifest_capacity *= 2;
            manifest = realloc(manifest, manifest_capacity);
            if (!manifest){
                 perror("realloc");
                  exit(1); 
            }
        }

        strcat(manifest, chunk_hash);
        strcat(manifest, "\n");
        manifest_len += chunk_str_len;
    }

    fclose(f);

    if (store_block((unsigned char*)manifest, strlen(manifest), root_hash) < 0) {
        fprintf(stderr, "Failed to store manifest/root block\n");
        free(manifest);
        exit(1);
    }

    printf("\nRoot hash: %s\n", root_hash);

    free(manifest);
}

size_t retrieve_block(const char *hash_hex, unsigned char *buffer, size_t max_size) {
    char path[512];
    snprintf(path, sizeof(path), "%s/%s", OBJECT_DIR, hash_hex);

    FILE *f = fopen(path, "rb");
    if (!f) {
        printf("ERROR: Block not found: %s\n", hash_hex);
        return 0;
    }

    size_t bytes_read = fread(buffer, 1, max_size, f);
    fclose(f);
    return bytes_read;
}

void reconstruct_file(const char *root_hash, const char *output_path) {
    
    size_t manifest_capacity = 1024 * 1024;
    unsigned char *manifest_data = malloc(manifest_capacity);
    if (!manifest_data) { perror("malloc"); exit(1); }

    size_t manifest_size = retrieve_block(root_hash, manifest_data, manifest_capacity);
    if (manifest_size == 0) {
        printf("ERROR: Cannot find root hash!\n");
        free(manifest_data);
        return;
    }

    manifest_data[manifest_size] = '\0';

    FILE *out = fopen(output_path, "wb");
    if (!out) {
        perror("fopen");
        free(manifest_data);
        return;
    }

    char *line = strtok((char*)manifest_data, "\n");
    int chunk_num = 0;

    while (line != NULL) {
        unsigned char chunk_data[BLOCK_SIZE];
        size_t chunk_size = retrieve_block(line, chunk_data, BLOCK_SIZE);

        if (chunk_size == 0) {
            printf("ERROR: Missing chunk %d (%s)\n", chunk_num, line);
            break;
        }

        fwrite(chunk_data, 1, chunk_size, out);
        printf("Chunk %d: %s (%zu bytes)\n", chunk_num, line, chunk_size);

        line = strtok(NULL, "\n");
        chunk_num++;
    }

    fclose(out);
    free(manifest_data);

    printf("\nFile reconstructed: %s (%d chunks)\n", output_path, chunk_num);
}

int verify_file(const char *root_hash) {


    size_t manifest_capacity = 1024 * 1024;
    unsigned char *manifest_data = malloc(manifest_capacity);
    if (!manifest_data) { perror("malloc"); exit(1); }

    size_t manifest_size = retrieve_block(root_hash, manifest_data, manifest_capacity);
    manifest_data[manifest_size] = '\0';

    char *line = strtok((char*)manifest_data, "\n");
    int chunk_num = 0;
    int errors = 0;

    while (line != NULL) {
        unsigned char chunk_data[BLOCK_SIZE];
        size_t chunk_size = retrieve_block(line, chunk_data, BLOCK_SIZE);

        if (chunk_size == 0) {
            printf("✗ Chunk %d: MISSING (%s)\n", chunk_num, line);
            errors++;
        } else {
            unsigned char hash[SHA256_DIGEST_LENGTH];
            SHA256(chunk_data, chunk_size, hash);
            char computed_hash[65];
            hash_to_hex(hash, computed_hash);

            if (strcmp(line, computed_hash) == 0) {
                printf("Chunk %d: OK %s\n", chunk_num, line);
            } else {
                printf("Chunk %d: corrupted .. Expected %s, got %s\n",
                       chunk_num, line, computed_hash);
                errors++;
            }
        }

        line = strtok(NULL, "\n");
        chunk_num++;
    }

    free(manifest_data);

    printf("Verification: %d chunks checked, %d errors\n", chunk_num, errors);
    return errors == 0;
}


int main(int argc, char *argv[]) {
    
    ensure_object_dir();

    if (argc < 2) {
        printf("Use like this :// \n");
        printf("store <file> \n");
        printf("get <hash> <output> \n");
        printf("verify <hash> integrity\n");
        return 1;
    }

    if (strcmp(argv[1], "store") == 0) {
        if (argc < 3) {
            printf("Usage: %s store <file>\n", argv[0]);
            return 1;
        }

        char root_hash[65];
        store_file(argv[2], root_hash);

        printf("File stored successfully!\n");
        printf("Root hash: %s\n", root_hash);
    }

    else if (strcmp(argv[1], "get") == 0) {
        if (argc < 4) {
            printf("Usage: %s get <hash> <output_file>\n", argv[0]);
            return 1;
        }

        reconstruct_file(argv[2], argv[3]);
    }
    else if (strcmp(argv[1], "verify") == 0) {
        if (argc < 3) {
            printf("Usage: %s verify <hash>\n", argv[0]);
            return 1;
        }

        if (verify_file(argv[2])) 
            printf("All chunks verified successfully :P\n");
        else 
            printf("data corruption detected!\n");
    }
   return 0;
}
