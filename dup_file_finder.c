// dup_finder.c
// Compile: gcc -std=c11 -O2 -Wall -Wextra -o dup_finder dup_finder.c
// Run:     ./dup_finder [directory]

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
    ssize_t r = write(STDOUT_FILENO, msg, sizeof(msg) - 1);
    (void)r;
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
        if (!tmp) {
            perror("realloc");
            exit(1);
        }
        L->a = tmp;
        L->cap = nc;
    }
    L->a[L->n].path  = strdup(path);
    L->a[L->n].size  = size;
    L->a[L->n].hash  = strdup(hash);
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

/* Compute file hash via child process */
int compute_file_hash_via_child(const char *filepath, char **out_hash,
                                off_t *out_size, time_t *out_mtime) {
    int pfd[2];
    if (pipe(pfd) == -1) return -1;

    pid_t pid = fork();
    if (pid < 0) {
        perror("fork");
        close(pfd[0]);
        close(pfd[1]);
        return -1;
    }

    if (pid == 0) {
        // child
        close(pfd[0]);
        int fd = open(filepath, O_RDONLY);
        if (fd < 0) {
            dprintf(pfd[1], "ERR\n");
            close(pfd[1]);
            _exit(1);
        }
        struct stat st;
        if (fstat(fd, &st) == -1) {
            dprintf(pfd[1], "ERR\n");
            close(fd);
            close(pfd[1]);
            _exit(1);
        }
        uint64_t h = fnv1a_hash_fd(fd);
        char *hex = hex_of_uint64(h);
        if (hex) {
            dprintf(pfd[1], "%s %lld %lld\n",
                    hex,
                    (long long)st.st_size,
                    (long long)st.st_mtime);
            free(hex);
        } else {
            dprintf(pfd[1], "ERR\n");
        }
        close(fd);
        close(pfd[1]);
        _exit(0);
    } else {
        // parent
        close(pfd[1]);
        char buf[256];
        ssize_t total = read(pfd[0], buf, sizeof(buf) - 1);
        buf[(total > 0) ? total : 0] = '\0';
        waitpid(pid, NULL, 0);
        close(pfd[0]);

        if (strncmp(buf, "ERR", 3) == 0) return -1;

        char hex[64];
        long long size, mtime;
        if (sscanf(buf, "%63s %lld %lld", hex, &size, &mtime) != 3) return -1;

        *out_hash  = strdup(hex);
        *out_size  = (off_t)size;
        *out_mtime = (time_t)mtime;
        return 0;
    }
}

/* Recursive directory traversal */
void walk_directory(const char *dirpath, EntryList *out) {
    if (interrupted) return;

    DIR *d = opendir(dirpath);
    if (!d) {
        perror("opendir");
        return;
    }

    struct dirent *ent;
    while ((ent = readdir(d)) != NULL) {
        if (strcmp(ent->d_name, ".") == 0 || strcmp(ent->d_name, "..") == 0)
            continue;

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

/* Find entry index by exact path */
int find_entry_by_path(const EntryList *L, const char *path) {
    for (size_t i = 0; i < L->n; ++i) {
        if (strcmp(L->a[i].path, path) == 0) return (int)i;
    }
    return -1;
}

/*
 * Compute the expected original path based on Windows " - Copy" naming.
 *
 * Examples:
 *   "Hello - Copy.docx"              -> "Hello.docx"
 *   "Hello - Copy (2).docx"          -> "Hello.docx"
 *   "Hello - Copy (2) - Copy.docx"   -> "Hello - Copy (2).docx"
 */
char *compute_original_path(const char *path) {
    const char *slash = strrchr(path, '/');
    const char *fname = slash ? slash + 1 : path;
    size_t dirlen = slash ? (size_t)(slash - path + 1) : 0; // include '/'

    char *name = strdup(fname);
    if (!name) return NULL;

    char *last = strstr(name, " - Copy");
    if (!last) {
        free(name);
        return NULL; // no "Copy" => we don't treat as copied file
    }

    // find LAST occurrence of " - Copy"
    char *p = last;
    while ((p = strstr(p + 1, " - Copy")) != NULL) {
        last = p;
    }

    char *dot = strrchr(name, '.');
    if (!dot || dot <= last) {
        free(name);
        return NULL;
    }

    // Remove from last " - Copy..." up to dot
    memmove(last, dot, strlen(dot) + 1); // shift extension over the " - Copy..." part

    // Build full path: [dir][new name]
    size_t newlen = dirlen + strlen(name);
    char *res = malloc(newlen + 1);
    if (!res) {
        free(name);
        return NULL;
    }

    if (dirlen) {
        memcpy(res, path, dirlen);
    }
    strcpy(res + dirlen, name);

    free(name);
    return res;
}

typedef struct {
    int orig_idx;
    int dup_idx;
} Dup;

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

    Dup *dups = NULL;
    size_t dups_n = 0, cap = 0;

    // For each file, see if it looks like a "Copy" and map it to its original
    for (size_t i = 0; i < list.n; ++i) {
        char *orig_path = compute_original_path(list.a[i].path);
        if (!orig_path) continue; // not a copied file

        int j = find_entry_by_path(&list, orig_path);
        free(orig_path);

        if (j < 0) continue; // original file not found

        // Verify they are really identical
        if (list.a[i].size == list.a[j].size &&
            strcmp(list.a[i].hash, list.a[j].hash) == 0) {

            if (dups_n == cap) {
                cap = cap ? cap * 2 : 32;
                Dup *tmp = realloc(dups, cap * sizeof(Dup));
                if (!tmp) {
                    perror("realloc");
                    free(dups);
                    free_entrylist(&list);
                    return 1;
                }
                dups = tmp;
            }
            dups[dups_n].orig_idx = j;
            dups[dups_n].dup_idx  = (int)i;
            dups_n++;
        }
    }

    if (dups_n == 0) {
        printf("No duplicates found.\n");
    } else {
        for (size_t k = 0; k < dups_n; ++k) {
            FileEntry *orig = &list.a[dups[k].orig_idx];
            FileEntry *dup  = &list.a[dups[k].dup_idx];

            printf("Duplicate Found:\n");
            printf("Duplicate: %s (mtime: %lld seconds)\n",
                   dup->path, (long long)dup->mtime);
            printf("Original:  %s (mtime: %lld seconds)\n\n",
                   orig->path, (long long)orig->mtime);
        }

        printf("Do you want to delete duplicate files? (y/n): ");
        fflush(stdout);
        char ans[8];
        if (fgets(ans, sizeof(ans), stdin) &&
            (ans[0] == 'y' || ans[0] == 'Y')) {

            for (size_t k = 0; k < dups_n; ++k) {
                FileEntry *dup = &list.a[dups[k].dup_idx];
                pid_t pid = fork();
                if (pid == 0) {
                    execlp("rm", "rm", "-f", dup->path, (char *)NULL);
                    // fallback if execlp fails
                    unlink(dup->path);
                    _exit(0);
                } else if (pid > 0) {
                    waitpid(pid, NULL, 0);
                    printf("Deleted: %s\n", dup->path);
                } else {
                    perror("fork");
                }
            }
            printf("\nAll duplicates deleted.\n");
        } else {
            printf("No files deleted.\n");
        }
    }

    free(dups);
    free_entrylist(&list);
    return 0;
}
