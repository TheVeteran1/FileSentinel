#define _CRT_SECURE_NO_WARNINGS
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <time.h>
#include <errno.h>
#include <sys/stat.h>

#ifdef _WIN32
    #include <windows.h>
    #include <bcrypt.h>
    #include <direct.h>
    #define PATH_SEP '\\'
    #define mkdir_one(path) _mkdir(path)
    #pragma comment(lib, "bcrypt.lib")
#else
    #include <dirent.h>
    #include <unistd.h>
    #include <fcntl.h>
    #include <sys/inotify.h>
    #include <openssl/evp.h>
    #define PATH_SEP '/'
    #define mkdir_one(path) mkdir(path, 0755)
#endif

#define BASELINE_FILE "filesentinel.baseline"
#define EVENT_FILE "filesentinel.events"
#define HASH_LEN 65
#define MAX_PATH_BUFFER 4096

typedef struct {
    char *path;
    char hash[HASH_LEN];
    unsigned long long size;
    unsigned int mode;
    unsigned int uid;
    unsigned int gid;
} FileRecord;

static FileRecord *records;
static size_t record_count;
static size_t record_capacity;

static void print_usage(const char *program) {
    printf("FileSentinel - Cross-platform file integrity monitor\n\n");
    printf("Usage:\n");
    printf("  %s baseline <directory>\n", program);
    printf("  %s scan <directory>\n", program);
    printf("  %s monitor <directory>\n", program);
    printf("  %s events\n", program);
    printf("  %s help\n", program);
}

static int add_record(const char *path, const struct stat *st, const char *hash) {
    if (record_count == record_capacity) {
        size_t next = record_capacity ? record_capacity * 2 : 128;
        FileRecord *tmp = realloc(records, next * sizeof(*records));
        if (!tmp) return -1;
        records = tmp;
        record_capacity = next;
    }

    FileRecord *record = &records[record_count];
    record->path = malloc(strlen(path) + 1);
    if (!record->path) return -1;
    strcpy(record->path, path);
    snprintf(record->hash, sizeof(record->hash), "%s", hash);
    record->size = (unsigned long long)st->st_size;
    record->mode = (unsigned int)st->st_mode;
#ifdef _WIN32
    record->uid = 0;
    record->gid = 0;
#else
    record->uid = (unsigned int)st->st_uid;
    record->gid = (unsigned int)st->st_gid;
#endif
    record_count++;
    return 0;
}

static int calculate_sha256(const char *path, char output[HASH_LEN]) {
    FILE *file = fopen(path, "rb");
    if (!file) return -1;

    unsigned char buffer[8192];
    unsigned char digest[32];
    int result = -1;

#ifdef _WIN32
    BCRYPT_ALG_HANDLE algorithm = NULL;
    BCRYPT_HASH_HANDLE hash = NULL;
    DWORD object_size = 0, bytes = 0;
    unsigned char *hash_object = NULL;

    if (BCryptOpenAlgorithmProvider(&algorithm, BCRYPT_SHA256_ALGORITHM, NULL, 0) != 0)
        goto windows_cleanup;
    if (BCryptGetProperty(algorithm, BCRYPT_OBJECT_LENGTH, (PUCHAR)&object_size,
                          sizeof(object_size), &bytes, 0) != 0)
        goto windows_cleanup;

    hash_object = malloc(object_size);
    if (!hash_object) goto windows_cleanup;

    if (BCryptCreateHash(algorithm, &hash, hash_object, object_size, NULL, 0, 0) != 0)
        goto windows_cleanup;

    size_t count;
    while ((count = fread(buffer, 1, sizeof(buffer), file)) > 0) {
        if (BCryptHashData(hash, buffer, (ULONG)count, 0) != 0)
            goto windows_cleanup;
    }
    if (ferror(file)) goto windows_cleanup;
    if (BCryptFinishHash(hash, digest, sizeof(digest), 0) != 0)
        goto windows_cleanup;
    result = 0;

windows_cleanup:
    if (hash) BCryptDestroyHash(hash);
    if (hash_object) free(hash_object);
    if (algorithm) BCryptCloseAlgorithmProvider(algorithm, 0);
#else
    EVP_MD_CTX *context = EVP_MD_CTX_new();
    if (!context) {
        fclose(file);
        return -1;
    }

    unsigned int digest_length = 0;
    int ok = EVP_DigestInit_ex(context, EVP_sha256(), NULL);
    size_t count;

    while (ok == 1 && (count = fread(buffer, 1, sizeof(buffer), file)) > 0)
        ok = EVP_DigestUpdate(context, buffer, count);

    if (ferror(file)) ok = 0;
    if (ok == 1)
        ok = EVP_DigestFinal_ex(context, digest, &digest_length);

    if (ok == 1 && digest_length == sizeof(digest))
        result = 0;

    EVP_MD_CTX_free(context);
#endif

    fclose(file);
    if (result != 0) return -1;

    for (size_t i = 0; i < sizeof(digest); i++)
        sprintf(output + (i * 2), "%02x", digest[i]);
    output[64] = '\0';
    return 0;
}

static int is_dot_entry(const char *name) {
    return strcmp(name, ".") == 0 || strcmp(name, "..") == 0;
}

static int join_path(char *output, size_t output_size,
                     const char *directory, const char *name) {
    size_t length = strlen(directory);
    const char *separator = (length && directory[length - 1] != '/' &&
                             directory[length - 1] != '\\') ?
                            (PATH_SEP == '\\' ? "\\" : "/") : "";
    int written = snprintf(output, output_size, "%s%s%s", directory, separator, name);
    return written >= 0 && (size_t)written < output_size ? 0 : -1;
}

static int scan_directory(const char *directory) {
#ifdef _WIN32
    char pattern[MAX_PATH_BUFFER];
    if (join_path(pattern, sizeof(pattern), directory, "*") != 0) return -1;

    WIN32_FIND_DATAA data;
    HANDLE search = FindFirstFileA(pattern, &data);
    if (search == INVALID_HANDLE_VALUE) {
        fprintf(stderr, "Cannot read directory: %s\n", directory);
        return -1;
    }

    do {
        if (is_dot_entry(data.cFileName)) continue;

        char full_path[MAX_PATH_BUFFER];
        if (join_path(full_path, sizeof(full_path), directory, data.cFileName) != 0)
            continue;

        if (data.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT)
            continue; /* Do not follow symlinks/junctions. */

        if (data.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) {
            scan_directory(full_path);
        } else {
            struct stat st;
            char hash[HASH_LEN];
            if (stat(full_path, &st) == 0 && calculate_sha256(full_path, hash) == 0) {
                if (add_record(full_path, &st, hash) != 0) {
                    FindClose(search);
                    return -1;
                }
            }
        }
    } while (FindNextFileA(search, &data));

    FindClose(search);
    return 0;
#else
    DIR *dir = opendir(directory);
    if (!dir) {
        fprintf(stderr, "Cannot read directory %s: %s\n", directory, strerror(errno));
        return -1;
    }

    struct dirent *entry;
    int result = 0;

    while ((entry = readdir(dir)) != NULL) {
        if (is_dot_entry(entry->d_name)) continue;

        char full_path[MAX_PATH_BUFFER];
        if (join_path(full_path, sizeof(full_path), directory, entry->d_name) != 0)
            continue;

        struct stat st;
        if (lstat(full_path, &st) != 0) continue;
        if (S_ISLNK(st.st_mode)) continue;

        if (S_ISDIR(st.st_mode)) {
            if (scan_directory(full_path) != 0) result = -1;
        } else if (S_ISREG(st.st_mode)) {
            char hash[HASH_LEN];
            if (calculate_sha256(full_path, hash) == 0) {
                if (add_record(full_path, &st, hash) != 0) {
                    result = -1;
                    break;
                }
            }
        }
    }

    closedir(dir);
    return result;
#endif
}

static int collect_files(const char *directory) {
    struct stat st;
    if (stat(directory, &st) != 0) {
        fprintf(stderr, "Cannot access directory: %s\n", directory);
        return -1;
    }
    if (!S_ISDIR(st.st_mode)) {
        fprintf(stderr, "Path is not a directory: %s\n", directory);
        return -1;
    }

    for (size_t i = 0; i < record_count; i++) free(records[i].path);
    free(records);
    records = NULL;
    record_count = record_capacity = 0;

    return scan_directory(directory);
}

static void write_hex(FILE *file, const char *text) {
    for (const unsigned char *p = (const unsigned char *)text; *p; p++)
        fprintf(file, "%02x", *p);
}

static char *decode_hex(const char *hex) {
    size_t length = strlen(hex);
    if (length % 2) return NULL;

    char *text = calloc(length / 2 + 1, 1);
    if (!text) return NULL;

    for (size_t i = 0; i < length; i += 2) {
        unsigned int value;
        if (sscanf(hex + i, "%2x", &value) != 1) {
            free(text);
            return NULL;
        }
        text[i / 2] = (char)value;
    }
    return text;
}

static int save_baseline(void) {
    FILE *file = fopen(BASELINE_FILE, "w");
    if (!file) {
        perror("Could not write baseline");
        return -1;
    }

    fprintf(file, "# FileSentinel baseline v1\n");
    for (size_t i = 0; i < record_count; i++) {
        FileRecord *r = &records[i];
        write_hex(file, r->path);
        fprintf(file, "\t%s\t%llu\t%u\t%u\t%u\n",
                r->hash, r->size, r->mode, r->uid, r->gid);
    }

    fclose(file);
    return 0;
}

static int load_baseline(void) {
    FILE *file = fopen(BASELINE_FILE, "r");
    if (!file) {
        fprintf(stderr, "Baseline not found. Run 'filesentinel baseline <directory>' first.\n");
        return -1;
    }

    for (size_t i = 0; i < record_count; i++) free(records[i].path);
    free(records);
    records = NULL;
    record_count = record_capacity = 0;

    char *line = NULL;
    size_t capacity = 0;
    while (getline(&line, &capacity, file) != -1) {
        if (line[0] == '#') continue;
        line[strcspn(line, "\r\n")] = '\0';

        char *save = NULL;
        char *encoded_path = strtok_r(line, "\t", &save);
        char *hash = strtok_r(NULL, "\t", &save);
        char *size = strtok_r(NULL, "\t", &save);
        char *mode = strtok_r(NULL, "\t", &save);
        char *uid = strtok_r(NULL, "\t", &save);
        char *gid = strtok_r(NULL, "\t", &save);
        if (!encoded_path || !hash || !size || !mode || !uid || !gid ||
            strlen(hash) != 64) continue;

        char *path = decode_hex(encoded_path);
        if (!path) continue;

        struct stat st;
        memset(&st, 0, sizeof(st));
        st.st_size = (off_t)strtoull(size, NULL, 10);
        st.st_mode = (mode_t)strtoul(mode, NULL, 10);
#ifndef _WIN32
        st.st_uid = (uid_t)strtoul(uid, NULL, 10);
        st.st_gid = (gid_t)strtoul(gid, NULL, 10);
#endif
        if (add_record(path, &st, hash) != 0) {
            free(path);
            free(line);
            fclose(file);
            return -1;
        }
        free(path);
    }

    free(line);
    fclose(file);
    return 0;
}

static FileRecord *find_record(const char *path) {
    for (size_t i = 0; i < record_count; i++)
        if (strcmp(records[i].path, path) == 0) return &records[i];
    return NULL;
}

static void log_event(const char *type, const char *path, const char *details) {
    FILE *file = fopen(EVENT_FILE, "a");
    if (!file) return;

    time_t now = time(NULL);
    struct tm *local = localtime(&now);
    char timestamp[32] = "unknown-time";
    if (local) strftime(timestamp, sizeof(timestamp), "%Y-%m-%d %H:%M:%S", local);

    fprintf(file, "%s | %-10s | %s | %s\n",
            timestamp, type, path, details ? details : "");
    fclose(file);
}

static int command_baseline(const char *directory) {
    if (collect_files(directory) != 0) return 1;
    if (save_baseline() != 0) return 1;

    printf("[+] Baseline created: %s\n", BASELINE_FILE);
    printf("[+] Files recorded: %zu\n", record_count);
    printf("[!] Store this file outside the monitored directory and protect it.\n");
    return 0;
}

static int command_scan(const char *directory) {
    if (load_baseline() != 0) return 1;

    FileRecord *baseline = records;
    size_t baseline_count = record_count;
    records = NULL;
    record_count = record_capacity = 0;

    if (collect_files(directory) != 0) {
        records = baseline;
        record_count = baseline_count;
        return 1;
    }

    size_t changes = 0;
    for (size_t i = 0; i < record_count; i++) {
        FileRecord *current = &records[i];
        FileRecord *old = NULL;
        for (size_t j = 0; j < baseline_count; j++) {
            if (strcmp(baseline[j].path, current->path) == 0) {
                old = &baseline[j];
                break;
            }
        }

        if (!old) {
            printf("[NEW]       %s\n", current->path);
            log_event("NEW", current->path, "File appeared after baseline");
            changes++;
        } else {
            if (strcmp(old->hash, current->hash) != 0) {
                printf("[MODIFIED]  %s\n", current->path);
                log_event("MODIFIED", current->path, "SHA-256 mismatch");
                changes++;
            }
            if (old->mode != current->mode
#ifndef _WIN32
                || old->uid != current->uid || old->gid != current->gid
#endif
            ) {
                printf("[METADATA]  %s\n", current->path);
                log_event("METADATA", current->path, "File metadata changed");
                changes++;
            }
        }
    }

    for (size_t j = 0; j < baseline_count; j++) {
        if (!find_record(baseline[j].path)) {
            printf("[DELETED]   %s\n", baseline[j].path);
            log_event("DELETED", baseline[j].path, "File missing from current scan");
            changes++;
        }
    }

    if (!changes) printf("[+] Integrity check passed. No changes found.\n");
    else printf("[!] Scan complete. %zu change event(s) found.\n", changes);

    for (size_t i = 0; i < record_count; i++) free(records[i].path);
    free(records);
    for (size_t i = 0; i < baseline_count; i++) free(baseline[i].path);
    free(baseline);
    records = NULL;
    record_count = record_capacity = 0;
    return changes ? 2 : 0;
}

static void command_events(void) {
    FILE *file = fopen(EVENT_FILE, "r");
    if (!file) {
        printf("No events recorded yet.\n");
        return;
    }
    char line[2048];
    while (fgets(line, sizeof(line), file)) fputs(line, stdout);
    fclose(file);
}

#ifdef _WIN32
static int command_monitor(const char *directory) {
    HANDLE handle = CreateFileA(directory, FILE_LIST_DIRECTORY,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        NULL, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, NULL);

    if (handle == INVALID_HANDLE_VALUE) {
        fprintf(stderr, "Could not monitor directory (error %lu).\n", GetLastError());
        return 1;
    }

    printf("[+] Monitoring directory: %s\n", directory);
    printf("[+] Press Ctrl+C to stop. Run 'scan' to verify against baseline.\n");

    char buffer[8192];
    DWORD bytes;
    while (ReadDirectoryChangesW(handle, buffer, sizeof(buffer), TRUE,
           FILE_NOTIFY_CHANGE_FILE_NAME | FILE_NOTIFY_CHANGE_DIR_NAME |
           FILE_NOTIFY_CHANGE_ATTRIBUTES | FILE_NOTIFY_CHANGE_SIZE |
           FILE_NOTIFY_CHANGE_LAST_WRITE | FILE_NOTIFY_CHANGE_CREATION,
           &bytes, NULL, NULL)) {
        FILE_NOTIFY_INFORMATION *event = (FILE_NOTIFY_INFORMATION *)buffer;
        do {
            char name[MAX_PATH_BUFFER];
            int chars = WideCharToMultiByte(CP_UTF8, 0, event->FileName,
                (int)(event->FileNameLength / sizeof(WCHAR)),
                name, sizeof(name) - 1, NULL, NULL);
            if (chars < 0) chars = 0;
            name[chars] = '\0';

            const char *kind = "CHANGED";
            switch (event->Action) {
                case FILE_ACTION_ADDED: kind = "CREATED"; break;
                case FILE_ACTION_REMOVED: kind = "DELETED"; break;
                case FILE_ACTION_MODIFIED: kind = "MODIFIED"; break;
                case FILE_ACTION_RENAMED_OLD_NAME:
                case FILE_ACTION_RENAMED_NEW_NAME: kind = "RENAMED"; break;
            }
            printf("[%s] %s\n", kind, name);
            log_event(kind, name, "Windows directory notification");
            if (!event->NextEntryOffset) break;
            event = (FILE_NOTIFY_INFORMATION *)((char *)event + event->NextEntryOffset);
        } while (1);
    }

    fprintf(stderr, "Monitoring stopped (error %lu).\n", GetLastError());
    CloseHandle(handle);
    return 1;
}
#else
static int command_monitor(const char *directory) {
    int fd = inotify_init1(0);
    if (fd < 0) {
        perror("inotify_init");
        return 1;
    }

    int watch = inotify_add_watch(fd, directory,
        IN_CREATE | IN_DELETE | IN_MODIFY | IN_ATTRIB |
        IN_MOVED_FROM | IN_MOVED_TO);

    if (watch < 0) {
        perror("inotify_add_watch");
        close(fd);
        return 1;
    }

    printf("[+] Monitoring directory: %s\n", directory);
    printf("[+] Press Ctrl+C to stop. Run 'scan' to verify against baseline.\n");

    char buffer[8192];
    while (1) {
        ssize_t length = read(fd, buffer, sizeof(buffer));
        if (length < 0) {
            if (errno == EINTR) continue;
            perror("inotify read");
            break;
        }

        for (char *ptr = buffer; ptr < buffer + length; ) {
            struct inotify_event *event = (struct inotify_event *)ptr;
            const char *kind = "CHANGED";
            if (event->mask & IN_CREATE) kind = "CREATED";
            else if (event->mask & IN_DELETE) kind = "DELETED";
            else if (event->mask & IN_ATTRIB) kind = "ATTRIB";
            else if (event->mask & (IN_MOVED_FROM | IN_MOVED_TO)) kind = "RENAMED";
            else if (event->mask & IN_MODIFY) kind = "MODIFIED";

            printf("[%s] %s%s%s\n", kind, directory,
                   event->len ? "/" : "", event->len ? event->name : "");
            log_event(kind, event->len ? event->name : directory,
                      "Linux filesystem notification");
            ptr += sizeof(struct inotify_event) + event->len;
        }
    }

    inotify_rm_watch(fd, watch);
    close(fd);
    return 0;
}
#endif

int main(int argc, char **argv) {
    if (argc < 2 || strcmp(argv[1], "help") == 0) {
        print_usage(argv[0]);
        return argc < 2 ? 1 : 0;
    }

    if (strcmp(argv[1], "baseline") == 0 && argc == 3)
        return command_baseline(argv[2]);
    if (strcmp(argv[1], "scan") == 0 && argc == 3)
        return command_scan(argv[2]);
    if (strcmp(argv[1], "monitor") == 0 && argc == 3)
        return command_monitor(argv[2]);
    if (strcmp(argv[1], "events") == 0 && argc == 2) {
        command_events();
        return 0;
    }

    print_usage(argv[0]);
    return 1;
}
