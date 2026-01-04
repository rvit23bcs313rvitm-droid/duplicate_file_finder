// dup_finder.c
// Ubuntu-ready. Demonstrates: fork(), pipe(), open(), read(), write(), waitpid(), exec(), signal(), unlink()
// Compile: gcc -std=c11 -O2 -Wall -Wextra -o dup_finder dup_finder.c
// Run: ./dup_finder [directory]

#define _XOPEN_SOURCE 700
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <dirent.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>
#include <fcntl.h>
#include <sys/wait.h>
#include <signal.h>
#include <errno.h>
#include <limits.h>

#define BUF_SZ 65536

volatile sig_atomic_t interrupted = 0;

void handle_sigint(int signo) {
    (void)signo;
    interrupted = 1;
    const char msg[] = "\nInterrupted by user\n";
    ssize_t _ = write(STDOUT_FILENO, msg, sizeof(msg) - 1);
    (void)_;
}

/* FNV-1a 64-bit hash */
uint64_t fnv1a_hash_fd(int fd) {
    uint64_t h = 14695981039346656037ULL;
    unsigned char buf[BUF_SZ];
    ssize_t r;
    while ((r = read(fd, buf, sizeof(buf))) > 0) {
        for (ssize_t i = 0; i < r; ++i) {
            h ^= (uint64_t)buf[i];
            h *= 1099511628211ULL;
        }
    }
    return h;
}

char *hex_of_uint64(uint64_t v) {
    char *s = malloc(17);
    if (!s) return NULL;
    snprintf(s, 17, "%016llx", (unsigned long long)v);
    return s;
}

typedef struct {
    char *path;
    off_t size;
    char *hash;
    time_t mtime;
} FileEntry;

typedef struct {
    FileEntry *a;
    size_t n, cap;
} EntryList;

void push_entry(EntryList *L, const char *path, off_t size, const char *hash, time_t mtime) {
    if (L->n == L->cap) {
        size_t nc = L->cap ? L->cap * 2 : 64;
        FileEntry *tmp = realloc(L->a, nc * sizeof(FileEntry));
        if (!tmp) { perror("realloc"); exit(1); }
        L->a = tmp;
        L->cap = nc;
    }
    L->a[L->n].path = strdup(path);
    L->a[L->n].size = size;
    L->a[L->n].hash = strdup(hash);
    L->a[L->n].mtime = mtime;
    L->n++;
}

void free_entrylist(EntryList *L) {
    for (size_t i = 0; i < L->n; ++i) {
        free(L->a[i].path);
        free(L->a[i].hash);
    }
    free(L->a);
    L->a = NULL;
    L->n = L->cap = 0;
}

/* Compute file hash via child */
int compute_file_hash_via_child(const char *filepath, char **out_hash, off_t *out_size, time_t *out_mtime) {
    int pfd[2];
    if (pipe(pfd) == -1) return -1;
    pid_t pid = fork();
    if (pid < 0) { perror("fork"); close(pfd[0]); close(pfd[1]); return -1; }

    if (pid == 0) {
        close(pfd[0]);
        int fd = open(filepath, O_RDONLY);
        if (fd < 0) { dprintf(pfd[1], "ERR\n"); close(pfd[1]); _exit(1); }
        struct stat st;
        if (fstat(fd, &st) == -1) { dprintf(pfd[1], "ERR\n"); close(fd); close(pfd[1]); _exit(1); }
        uint64_t h = fnv1a_hash_fd(fd);
        char *hex = hex_of_uint64(h);
        if (hex) {
            dprintf(pfd[1], "%s %lld %lld\n", hex, (long long)st.st_size, (long long)st.st_mtime);
            free(hex);
        } else dprintf(pfd[1], "ERR\n");
        close(fd);
        close(pfd[1]);
        _exit(0);
    } else {
        close(pfd[1]);
        char buf[256];
        ssize_t total = read(pfd[0], buf, sizeof(buf) - 1);
        buf[(total > 0) ? total : 0] = '\0';
        waitpid(pid, NULL, 0);
        close(pfd[0]);
        if (strncmp(buf, "ERR", 3) == 0) return -1;
        char hex[64]; long long size, mtime;
        if (sscanf(buf, "%63s %lld %lld", hex, &size, &mtime) != 3) return -1;
        *out_hash = strdup(hex);
        *out_size = (off_t)size;
        *out_mtime = (time_t)mtime;
        return 0;
    }
}

/* Recursive directory traversal */
void walk_directory(const char *dirpath, EntryList *out) {
    if (interrupted) return;
    DIR *d = opendir(dirpath);
    if (!d) { perror("opendir"); return; }

    struct dirent *ent;
    while ((ent = readdir(d)) != NULL) {
        if (strcmp(ent->d_name, ".") == 0 || strcmp(ent->d_name, "..") == 0) continue;

        char full[PATH_MAX];
        snprintf(full, sizeof(full), "%s/%s", dirpath, ent->d_name);

        struct stat st;
        if (lstat(full, &st) == -1) continue;

        if (S_ISDIR(st.st_mode)) {
            walk_directory(full, out);
        } else if (S_ISREG(st.st_mode)) {
            char *hex = NULL;
            off_t size;
            time_t mtime;
            if (compute_file_hash_via_child(full, &hex, &size, &mtime) == 0) {
                push_entry(out, full, size, hex, mtime);
                free(hex);
            }
        }
    }
    closedir(d);
}

int main(int argc, char **argv) {
    const char *startdir = (argc >= 2) ? argv[1] : ".";
    signal(SIGINT, handle_sigint);

    printf("Duplicate File Finder (Unix System Calls)\n");
    printf("Scanning directory: %s\n\n", startdir);

    EntryList list = {0};
    walk_directory(startdir, &list);

    if (list.n == 0) {
        printf("No files found.\n");
        return 0;
    }

    typedef struct { char *orig; char *dup; } Dup;
    Dup *dups = NULL; size_t dups_n = 0, cap = 0;

    for (size_t i = 0; i < list.n; ++i) {
        for (size_t j = i + 1; j < list.n; ++j) {
            if (list.a[i].size == list.a[j].size && strcmp(list.a[i].hash, list.a[j].hash) == 0) {
                const FileEntry *orig, *dup;
                if (list.a[i].mtime <= list.a[j].mtime) {
                    orig = &list.a[i];
                    dup = &list.a[j];
                } else {
                    orig = &list.a[j];
                    dup = &list.a[i];
                }

                if (dups_n == cap) {
                    cap = cap ? cap * 2 : 32;
                    dups = realloc(dups, cap * sizeof(Dup));
                }
                dups[dups_n].orig = strdup(orig->path);
                dups[dups_n].dup = strdup(dup->path);
                dups_n++;
            }
        }
    }

    if (dups_n == 0) {
        printf("No duplicates found.\n");
    } else {
        for (size_t k = 0; k < dups_n; ++k) {
            printf("Duplicate Found:\n");
            printf("Duplicate: %s\n", dups[k].dup);
            printf("Original:  %s\n\n", dups[k].orig);
        }

        printf("Do you want to delete duplicate files? (y/n): ");
        fflush(stdout);
        char ans[8];
        if (fgets(ans, sizeof(ans), stdin) && (ans[0] == 'y' || ans[0] == 'Y')) {
            for (size_t k = 0; k < dups_n; ++k) {
                pid_t pid = fork();
                if (pid == 0) {
                    execlp("rm", "rm", "-f", dups[k].dup, (char *)NULL);
                    unlink(dups[k].dup);
                    _exit(0);
                } else {
                    waitpid(pid, NULL, 0);
                    printf("Deleted: %s\n", dups[k].dup);
                }
            }
            printf("\nAll duplicates deleted.\n");
        } else {
            printf("No files deleted.\n");
        }
    }

    for (size_t k = 0; k < dups_n; ++k) {
        free(dups[k].orig);
        free(dups[k].dup);
    }
    free(dups);
    free_entrylist(&list);
    return 0;
}
